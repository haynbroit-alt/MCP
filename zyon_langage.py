"""ZML — le langage des mandats Zyon. « Ce que tu lis est exactement ce que tu signes. »

Un mandat s'écrit en quelques lignes lisibles par un humain non développeur :

    mandat
    agent    zyon:AbC...
    service  zyon:XyZ...
    autorise payer_facture, rembourser
    plafond  250
    duree    2h
    verrou   iban = "FR7612345678901234567890123"
    verrou   facture = "F-2026-042"

Règles (volontairement strictes : un mandat est un engagement, pas un script) :
  - une directive par ligne ; `#` commence un commentaire ; lignes vides ignorées ;
  - première ligne utile : `mandat` ;
  - `agent`, `service`, `autorise`, `plafond`, `duree` : obligatoires, UNE seule fois chacun ;
  - `plafond` : nombre >= 0, fini (pas de NaN, d'infini, de booléen) ; il vaut pour CE paiement unique ;
  - `duree` : entier + unité s, m, h ou j (ex. 90s, 15m, 2h, 7j), de 1 s à 30 jours ;
  - `laisse N x PERIODE` (optionnel) : l'agent n'agit que s'il présente le battement de la période en cours,
    que seul l'humain peut produire ; sans battement, le mandat meurt seul (voir zyon.new_leash) ;
  - `verrou champ = valeur` : valeur au format JSON (texte entre guillemets, nombre, true/false) ;
    le TYPE compte : "42" (texte) et 42 (nombre) sont deux verrous différents ;
  - tout mot inconnu, doublon, caractère de contrôle ou lettre non ASCII dans un mot-clé = refus.

Le sens inverse existe : `explain(mandat)` vérifie d'abord la signature, puis réécrit le mandat SIGNÉ en ZML.
C'est ce texte-là, et jamais celui fourni par l'agent, qu'il faut montrer à l'humain.
"""
import json, math, re
from zyon import ZyonError, make_mandate, verify, zyon_id

MAX_TTL_S = 30 * 86400
_UNITS = {"s": 1, "m": 60, "h": 3600, "j": 86400}
_KEYWORDS = ("agent", "service", "autorise", "plafond", "duree", "verrou", "laisse")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
_ID = re.compile(r"zyon5?:[A-Za-z0-9_\-]{10,100}\Z")


def _err(code, line=None):
    return ZyonError(f"zml_{code}" + (f"@{line}" if line else ""))


def _amount(s, n):
    if not re.fullmatch(r"[0-9]+(\.[0-9]+)?", s): raise _err("plafond_invalide", n)
    v = float(s)
    if not math.isfinite(v): raise _err("plafond_invalide", n)
    return v


def _duration(s, n):
    m = re.fullmatch(r"([0-9]{1,7})([smhj])", s)
    if not m: raise _err("duree_invalide", n)
    t = int(m.group(1)) * _UNITS[m.group(2)]
    if not (1 <= t <= MAX_TTL_S): raise _err("duree_hors_limites", n)
    return t


def _lock_value(s, n):
    try: v = json.loads(s, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
    except (ValueError, RecursionError): raise _err("verrou_valeur_invalide", n)
    if isinstance(v, float) and not math.isfinite(v): raise _err("verrou_valeur_invalide", n)
    if v is None or isinstance(v, (dict, list)): raise _err("verrou_valeur_invalide", n)
    return v


def parse(text: str) -> dict:
    """Texte ZML -> {"agent", "service", "scope", "max_amount", "ttl_s", "bind"}. Lève ZyonError sinon."""
    if not isinstance(text, str) or len(text) > 20_000: raise _err("texte_invalide")
    out, bind, started, seen = {}, {}, False, set()
    for n, raw in enumerate(text.split("\n"), 1):
        if any((ord(c) < 32 and c not in "\t\r") or c in "\u2028\u2029\u200b\u202e\ufeff" for c in raw):
            raise _err("caractere_interdit", n)
        # un « # » dans la valeur d'un verrou fait partie de la valeur : pas de commentaire sur ces lignes
        line = raw.strip() if re.match(r"[ \t]*verrou[ \t]", raw) else raw.split("#", 1)[0].strip()
        if not line: continue
        if not started:
            if line != "mandat": raise _err("entete_manquante", n)
            started = True; continue
        parts = re.split(r"[ \t]+", line, maxsplit=1)
        kw, rest = parts[0], (parts[1].strip() if len(parts) > 1 else "")
        if kw not in _KEYWORDS: raise _err("directive_inconnue", n)
        if kw == "verrou":
            name, eq, value = rest.partition("=")
            name = name.strip()
            if not eq or not _NAME.match(name): raise _err("verrou_invalide", n)
            if name in bind: raise _err("verrou_double", n)
            bind[name] = _lock_value(value.strip(), n)
            continue
        if kw in seen: raise _err("directive_double", n)   # jamais d'écrasement silencieux
        seen.add(kw)
        if kw in ("agent", "service"):
            if not _ID.match(rest): raise _err(f"{kw}_invalide", n)
            out[kw] = rest
        elif kw == "autorise":
            caps = [c.strip() for c in rest.split(",")]
            if not caps or not all(_NAME.match(c) for c in caps) or len(set(caps)) != len(caps):
                raise _err("autorise_invalide", n)
            out["scope"] = sorted(caps)
        elif kw == "plafond":
            out["max_amount"] = _amount(rest, n)
        elif kw == "duree":
            out["ttl_s"] = _duration(rest, n)
        elif kw == "laisse":                                   # laisse 30 x 1j : 30 battements, un par jour
            mm = re.fullmatch(r"([0-9]{1,4})[ \t]*x[ \t]*(\S+)", rest)
            if not mm: raise _err("laisse_invalide", n)
            periods, period = int(mm.group(1)), _duration(mm.group(2), n)
            if not (1 <= periods <= 3650) or period < 60:     raise _err("laisse_invalide", n)
            out["leash"] = (periods, period)
    if not started: raise _err("entete_manquante")
    for k, need in (("agent", "agent"), ("service", "service"), ("scope", "autorise"),
                    ("max_amount", "plafond"), ("ttl_s", "duree")):
        if k not in out: raise _err(f"{need}_manquant")
    out["bind"] = bind
    return out


def compile_mandate(text: str, user, leash_seed: bytes | None = None) -> dict:
    """Texte ZML -> mandat signé par `user`. Si le texte contient `laisse`, il faut fournir la graine
    secrète de 32 octets (gardée par l'humain : c'est elle qui produit les battements)."""
    from zyon import new_leash
    p = parse(text)
    leash = None
    if "leash" in p:
        if leash_seed is None: raise _err("laisse_graine_manquante")
        leash = new_leash(p["leash"][0], p["leash"][1], seed=leash_seed)[0]
    return make_mandate(user, p["agent"], p["service"], p["scope"], p["max_amount"], p["ttl_s"], p["bind"] or None, leash)


def _fmt_amount(v: float) -> str:
    return str(int(v)) if v == int(v) else repr(v)


def _fmt_duration(s: float) -> str:
    s = max(1, int(round(s)))
    for u in ("j", "h", "m"):
        if s % _UNITS[u] == 0: return f"{s // _UNITS[u]}{u}"
    return f"{s}s"


def render(body: dict) -> str:
    """Corps de mandat -> texte ZML canonique (ordre et format fixes)."""
    lines = ["mandat", f"agent    {body['sub']}", f"service  {body['aud']}",
             f"autorise {', '.join(sorted(body['scope']))}", f"plafond  {_fmt_amount(body['max_amount'])}",
             f"duree    {_fmt_duration(body['exp'] - body['iat'])}"]
    if "leash" in body:
        import datetime
        L = body["leash"]
        debut = datetime.datetime.fromtimestamp(L["t0"], datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        lines.append(f"laisse   {L['n']} x {_fmt_duration(L['period'])}   # un battement par période, depuis {debut}")
    for k in sorted(body.get("bind", {})):
        lines.append(f"verrou   {k} = {json.dumps(body['bind'][k], ensure_ascii=False)}")
    return "\n".join(lines) + "\n"


def explain(mandate: dict) -> str:
    """Vérifie la signature PUIS réécrit le mandat signé en ZML, avec l'émetteur en commentaire.
    Si la signature ne tient pas, rien n'est affiché : on ne montre jamais à l'humain un texte non signé."""
    try:
        b = mandate["body"]
        ok = zyon_id(b["iss_pub"]) == b["iss"] and verify(b["iss_pub"], b, mandate["sig"])
    except (KeyError, TypeError, ZyonError):
        ok = False
    if not ok: raise _err("signature_invalide")
    return f"# signé par {b['iss']}\n" + render(b)
