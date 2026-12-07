"""ZYON Q (v0.4) - prototype. Couche "agent-native" au-dessus de HTTP.

  1. Zyon ID      : identité auto-certifiée = hash de la clé publique (pas de domaine/CA)
  2. Discovery    : /.well-known/zyon.json, manifeste signé
  3. Mandate      : délégation signée humain -> UNE clé d'agent précise (portée, plafond, expiration, usage unique)
  4. PoP          : à chaque appel, l'agent prouve qu'il détient la clé nommée dans le mandat
  5. Revocation   : l'humain peut annuler un mandat avant usage (POST /zyon/revoke, signé)
  6. Receipt      : preuve signée de ce que le service a exécuté
  7. Gateway      : page HTTP classique -> document structuré, marqué NON vérifié
v0.2 : nonces et révocations persistés sur disque (survivent au redémarrage).
v0.3 : signatures HYBRIDES Ed25519 + ML-DSA-65 (FIPS 204, post-quantique) : un faux exige de casser LES DEUX.
       Journal de reçus chaîné par hash (SHA-256) : suppression, réécriture et double version détectables.
v0.4 : identité ROTATIVE à pré-rotation (journal d'événements de clé). L'ID ne change jamais ; chaque rotation
       révèle la clé dont le hash avait été engagé. Migration classique -> post-quantique sans changer d'identité.
v0.6 : niveau ML-DSA-87 en option (préfixe hyb2:, NIST niveau 5) et politique min_pq_level=87 pour les
       clients défense (algorithme de signature de la NSA CNSA 2.0). Le niveau 65 reste le défaut.
"""
import base64, hashlib, inspect, json, math, os, secrets, threading, time, urllib.request
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import (MLDSA65PrivateKey, MLDSA65PublicKey,
                                                            MLDSA87PrivateKey, MLDSA87PublicKey)

CLOCK_SKEW_S = 60   # tolérance d'horloge entre machines
HYB = "hyb1:"       # préfixe des clés/signatures hybrides Ed25519 + ML-DSA-65 (NIST niveau 3)
HYB87 = "hyb2:"     # Ed25519 + ML-DSA-87 (NIST niveau 5, exigé par la NSA CNSA 2.0 pour la défense)
CNSA = "cnsa2:"     # profil STRICT CNSA 2.0 : ML-DSA-87 SEUL (pas d'Ed25519) et SHA-384 pour ID, arguments et reçus
_PQ = {HYB: (65, MLDSA65PrivateKey, MLDSA65PublicKey), HYB87: (87, MLDSA87PrivateKey, MLDSA87PublicKey),
       CNSA: (87, MLDSA87PrivateKey, MLDSA87PublicKey)}
_LEVEL_PREFIX = {65: HYB, 87: HYB87, "cnsa": CNSA}

def is_cnsa_key(pub) -> bool:
    return isinstance(pub, str) and pub.startswith(CNSA)

def _hfn(pub=None):
    """Fonction de hachage du protocole selon la clé du service : SHA-384 en profil CNSA, SHA-256 sinon."""
    return hashlib.sha384 if is_cnsa_key(pub) else hashlib.sha256

def _prefix(s):
    return next((p for p in _PQ if isinstance(s, str) and s.startswith(p)), None)


# ---------- primitives ----------
def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")

def unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def args_hash(args, service_pub=None) -> str:
    return _hfn(service_pub)(canon(args)).hexdigest()

class Identity:
    """pq=True (défaut) : paire Ed25519 + ML-DSA. level=65 (défaut, NIST niveau 3) ou 87 (niveau 5).
    level="cnsa" : profil strict CNSA 2.0, ML-DSA-87 SEUL (aucune clé Ed25519), identifiant SHA-384.
    pq=False : Ed25519 seul (ancien format v0.2)."""
    def __init__(self, sk: Ed25519PrivateKey = None, pq_sk=None, pq: bool = True, level: int = 65):
        if level not in _LEVEL_PREFIX: raise ZyonError("pq_level_unknown")
        if level == "cnsa":
            if sk is not None or not pq: raise ZyonError("cnsa_no_classical_key")
            self._sk, self._prefix = None, CNSA
            self._pq = pq_sk or MLDSA87PrivateKey.generate()
            self.pub = CNSA + b64(self._pq.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
            self.id = zyon_id(self.pub)
            return
        if isinstance(pq_sk, MLDSA87PrivateKey): level = 87
        elif isinstance(pq_sk, MLDSA65PrivateKey): level = 65
        self._sk = sk or Ed25519PrivateKey.generate()
        self._prefix = _LEVEL_PREFIX[level]
        self._pq = pq_sk or (_PQ[self._prefix][1].generate() if pq else None)
        ed = b64(self._sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        if self._pq:
            ml = b64(self._pq.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
            self.pub = self._prefix + ed + "." + ml
        else:
            self.pub = ed
        self.id = zyon_id(self.pub)

    @property
    def is_pq(self): return self._pq is not None

    @property
    def pq_level(self): return _PQ[self._prefix][0] if self._pq else 0

    def sign(self, obj) -> str:
        msg = canon(obj)
        if self._prefix == CNSA: return CNSA + b64(self._pq.sign(msg))
        ed = b64(self._sk.sign(msg))
        return self._prefix + ed + "." + b64(self._pq.sign(msg)) if self._pq else ed

    def secret(self) -> str:
        raw = lambda k: b64(k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                            serialization.NoEncryption()))
        if self._prefix == CNSA: return CNSA + raw(self._pq)
        return self._prefix + raw(self._sk) + "." + raw(self._pq) if self._pq else raw(self._sk)

    @classmethod
    def from_secret(cls, data: str):
        if data.startswith(CNSA):
            return cls(pq_sk=MLDSA87PrivateKey.from_seed_bytes(unb64(data[len(CNSA):])), level="cnsa")
        p = _prefix(data)
        if p:
            ed, ml = data[len(p):].split(".")
            return cls(Ed25519PrivateKey.from_private_bytes(unb64(ed)), _PQ[p][1].from_seed_bytes(unb64(ml)))
        return cls(Ed25519PrivateKey.from_private_bytes(unb64(data)), pq=False)   # ancienne clé v0.2

    def save(self, path):
        _write_private(path, self.secret())

    @classmethod
    def load_or_create(cls, path, pq=True, level=65):   # level : 65, 87 ou "cnsa"
        if os.path.exists(path):
            with open(path) as f: return cls.from_secret(f.read().strip())
        i = cls(pq=pq, level=level); i.save(path); return i

def _restrict_owner(path):
    """Windows ignore le mode 600 : on retire l'héritage des droits et on ne garde que l'utilisateur courant.
    Fermé par défaut : si la restriction échoue, une exception empêche d'écrire le secret."""
    import getpass, subprocess
    subprocess.run(["icacls", path, "/inheritance:r", "/grant:r", f"{getpass.getuser()}:F"],
                   check=True, capture_output=True)
    # retire aussi les droits EXPLICITES des groupes larges : Tout le monde, Utilisateurs authentifiés, Utilisateurs
    subprocess.run(["icacls", path, "/remove:g", "*S-1-1-0", "*S-1-5-11", "*S-1-5-32-545"],
                   check=True, capture_output=True)

def _write_private(path, data: str):
    """Écriture atomique d'un fichier privé : fichier temporaire protégé, puis remplacement.
    Une coupure en plein milieu laisse l'ancienne version intacte, jamais un fichier tronqué."""
    tmp = path + ".tmp"
    if os.path.exists(tmp): os.remove(tmp)
    if os.name == "nt":                       # restreindre AVANT d'écrire le secret (pas de fenêtre lisible)
        open(tmp, "a").close(); _restrict_owner(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)    # lisible par le seul propriétaire
    with os.fdopen(fd, "w") as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, path)

def is_pq_key(pub: str) -> bool:
    return _prefix(pub) is not None

def pq_level(pub: str) -> int:
    """65 ou 87 pour une clé hybride, 0 pour une clé classique seule."""
    p = _prefix(pub)
    return _PQ[p][0] if p else 0

def zyon_id(pub: str) -> str:
    # l'ID engage la clé ENTIÈRE : retirer la moitié post-quantique change l'ID (anti-dégradation)
    if is_cnsa_key(pub):                                     # CNSA 2.0 : SHA-384, préfixe distinct
        return "zyon5:" + b64(hashlib.sha384(pub.encode()).digest())
    material = pub.encode() if is_pq_key(pub) else unb64(pub)
    return "zyon:" + b64(hashlib.sha256(material).digest())   # 256 bits : 2^128 même face à Grover

def verify(pub: str, obj, sig: str) -> bool:
    try:
        msg = canon(obj)
        if is_cnsa_key(pub):                                    # ML-DSA-87 seul
            if not is_cnsa_key(sig): return False
            MLDSA87PublicKey.from_public_bytes(unb64(pub[len(CNSA):])).verify(unb64(sig[len(CNSA):]), msg)
            return True
        p = _prefix(pub)
        if p:
            if _prefix(sig) != p: return False                          # même famille et même niveau que la clé
            ed_pub, ml_pub = pub[len(p):].split(".")
            ed_sig, ml_sig = sig[len(p):].split(".")
            Ed25519PublicKey.from_public_bytes(unb64(ed_pub)).verify(unb64(ed_sig), msg)
            _PQ[p][2].from_public_bytes(unb64(ml_pub)).verify(unb64(ml_sig), msg)   # LES DEUX doivent passer
            return True
        if _prefix(sig): return False
        Ed25519PublicKey.from_public_bytes(unb64(pub)).verify(unb64(sig), msg)
        return True
    except (InvalidSignature, ValueError, TypeError, AttributeError):
        return False

class ZyonError(Exception):
    pass


# ---------- identité rotative à pré-rotation (journal d'événements de clé, « KEL ») ----------
ROT = "zyonr:"

def key_digest(pub: str) -> str:
    return hashlib.sha256(pub.encode()).hexdigest()

def event_hash(ev) -> str:
    return hashlib.sha256(canon(ev["body"])).hexdigest()

def verify_kel(kel):
    """Valide un journal d'événements de clé. Renvoie (identité, clé publique courante).
    Règle de pré-rotation : chaque nouvelle clé doit avoir pour hash l'engagement « n » de l'événement précédent,
    et l'événement est signé par cette NOUVELLE clé. Voler la clé courante ne permet donc pas de tourner."""
    if not isinstance(kel, list) or not kel: raise ZyonError("kel_invalid")
    icp = kel[0]; b = icp.get("body") or {}
    if b.get("t") != "icp" or b.get("s") != 0 or not verify(b.get("k", ""), b, icp.get("sig", "")):
        raise ZyonError("kel_invalid")
    aid = ROT + b64(hashlib.sha256(canon(b)).digest())   # 256 bits
    prev = icp
    for i, ev in enumerate(kel[1:], start=1):
        e = ev.get("body") or {}
        if (e.get("t") != "rot" or e.get("aid") != aid or e.get("s") != i or e.get("p") != event_hash(prev)
                or key_digest(e.get("k", "")) != prev["body"]["n"] or not verify(e["k"], e, ev.get("sig", ""))):
            raise ZyonError("kel_invalid")
        prev = ev
    return aid, prev["body"]["k"]

class RotatingIdentity:
    """Identité stable (zyonr:...) dont la clé peut changer, y compris d'algorithme (classique -> hybride PQ)."""
    def __init__(self, pq=True, next_pq=True, _state=None):
        if _state:
            self.cur, self.nxt, self.kel = (Identity.from_secret(_state["cur"]), Identity.from_secret(_state["nxt"]),
                                            _state["kel"])
        else:
            self.cur, self.nxt = Identity(pq=pq), Identity(pq=next_pq)
            body = {"t": "icp", "s": 0, "k": self.cur.pub, "n": key_digest(self.nxt.pub)}
            self.kel = [{"body": body, "sig": self.cur.sign(body)}]
        self.id, _ = verify_kel(self.kel)

    @property
    def pub(self): return self.cur.pub

    @property
    def is_pq(self): return self.cur.is_pq

    def sign(self, obj) -> str:
        return self.cur.sign(obj)

    def rotate(self, next_pq=True):
        new_next = Identity(pq=next_pq)
        body = {"t": "rot", "aid": self.id, "s": len(self.kel), "p": event_hash(self.kel[-1]),
                "k": self.nxt.pub, "n": key_digest(new_next.pub)}
        self.kel.append({"body": body, "sig": self.nxt.sign(body)})      # signé par la clé pré-engagée
        self.cur, self.nxt = self.nxt, new_next
        return self.kel[-1]

    def save(self, path):
        _write_private(path, json.dumps({"cur": self.cur.secret(), "nxt": self.nxt.secret(), "kel": self.kel}))

    @classmethod
    def load(cls, path):
        with open(path) as f: return cls(_state=json.load(f))


# ---------- mandat (humain -> clé d'agent) ----------
def make_mandate(user: Identity, agent_id: str, service_id: str, scope, max_amount: float, ttl_s: int,
                 bind: dict | None = None, leash: dict | None = None):
    """Mandat signé par l'humain `user` : l'agent `agent_id` peut appeler UNE fois, chez `service_id`,
    une capacité de la liste `scope` (noms de capacités), pour un montant <= `max_amount`, pendant `ttl_s` secondes.
    Le plafond vaut pour CE paiement unique, pas pour un budget cumulé.
    `bind` (optionnel) verrouille des arguments exacts, ex. {"iban": "FR76...", "invoice": "F-42"} :
    l'agent ne peut alors payer que ce bénéficiaire / cette facture."""
    body = {"v": 2, "iss": user.id, "iss_pub": user.pub, "sub": agent_id, "aud": service_id,
            "scope": sorted(scope), "max_amount": float(max_amount),
            "iat": time.time(), "exp": time.time() + ttl_s, "nonce": secrets.token_urlsafe(16)}
    if bind:
        if not isinstance(bind, dict): raise ZyonError("bind_invalid")
        body["bind"] = dict(bind)
    if leash is not None:
        _leash_struct(leash)
        body["leash"] = dict(leash)
    return {"body": body, "sig": user.sign(body)}

# ---------- laisse : l'agent n'agit que tant que l'humain « bat » (chaîne de hachage, post-quantique) ----------
LEASH_MAX_PERIODS, LEASH_MIN_PERIOD_S = 3650, 60

def _h384(x: bytes) -> bytes: return hashlib.sha384(x).digest()

def _chain(v: bytes, k: int) -> bytes:
    for _ in range(k): v = _h384(b"zyon-laisse" + v)
    return v

def new_leash(periods: int, period_s: int, t0: float | None = None, seed: bytes | None = None):
    """Crée une laisse : renvoie (laisse publique à mettre dans le mandat, secret à garder par l'HUMAIN).
    Chaque période i, l'humain donne à l'agent le battement pulse(secret, laisse, i). Sans battement frais,
    le mandat ne vaut plus rien, chez tous les services, sans les contacter."""
    if isinstance(periods, bool) or not (isinstance(periods, int) and 1 <= periods <= LEASH_MAX_PERIODS): raise ZyonError("leash_invalid")
    if isinstance(period_s, bool) or not (isinstance(period_s, int) and period_s >= LEASH_MIN_PERIOD_S):  raise ZyonError("leash_invalid")
    seed = seed if seed is not None else secrets.token_bytes(32)
    if not isinstance(seed, bytes) or len(seed) != 32:                        raise ZyonError("leash_invalid")
    # v2 : ancre = H^(n+1)(graine). Le battement de la période 0 vaut H^n(graine), jamais l'ancre publique.
    leash = {"anchor": _chain(seed, periods + 1).hex(), "t0": float(t0 if t0 is not None else time.time()),
             "period": period_s, "n": periods, "h": "sha384", "v": 2}
    return leash, seed

def leash_period(leash: dict, now: float | None = None) -> int:
    return math.floor(((now if now is not None else time.time()) - leash["t0"]) / leash["period"])

def pulse(seed: bytes, leash: dict, i: int | None = None) -> str:
    """Battement de la période i (défaut : maintenant). Seul le détenteur du secret peut le calculer."""
    i = leash_period(leash) if i is None else i
    if not (0 <= i < leash["n"]): raise ZyonError("leash_expired")
    if i == 0 and leash.get("v") != 2: raise ZyonError("leash_first_period_public")
    return _chain(seed, leash["n"] - i).hex()

def _leash_struct(leash) -> None:
    # v1 (ancienne, 5 champs) : ancre = H^n(graine), donc battement de la période 0 = ancre PUBLIQUE -> refusé.
    # v2 (6 champs, "v": 2)   : ancre = H^(n+1)(graine), aucune période n'est publique.
    if not isinstance(leash, dict) or leash.get("h") != "sha384": raise ZyonError("leash_invalid")
    if set(leash) == {"anchor", "t0", "period", "n", "h", "v"}:
        if type(leash["v"]) is not int or leash["v"] != 2: raise ZyonError("leash_invalid")
    elif set(leash) != {"anchor", "t0", "period", "n", "h"}:
        raise ZyonError("leash_invalid")
    n, p = leash["n"], leash["period"]
    if not (isinstance(n, int) and not isinstance(n, bool) and 1 <= n <= LEASH_MAX_PERIODS): raise ZyonError("leash_invalid")
    if not (isinstance(p, int) and not isinstance(p, bool) and p >= LEASH_MIN_PERIOD_S):     raise ZyonError("leash_invalid")
    if isinstance(leash["t0"], bool) or not isinstance(leash["t0"], (int, float)) or not math.isfinite(leash["t0"]):
        raise ZyonError("leash_invalid")
    a = leash["anchor"]
    if not (isinstance(a, str) and len(a) == 96 and all(c in "0123456789abcdef" for c in a)): raise ZyonError("leash_invalid")

def check_leash(leash, pulse_hex, now: float | None = None) -> None:
    """Lève ZyonError si le battement n'est pas celui de la période en cours."""
    _leash_struct(leash)
    n = leash["n"]
    i = leash_period(leash, now)
    if i < 0 or i >= n:                                            raise ZyonError("leash_expired")
    try: v = bytes.fromhex(pulse_hex) if isinstance(pulse_hex, str) else None
    except ValueError: v = None
    if v is None or len(v) != 48:                                  raise ZyonError("leash_pulse_missing")
    v2 = leash.get("v") == 2
    # v1, période 0 : le battement attendu EST l'ancre, lisible par l'agent dans le mandat -> jamais accepté
    if not v2 and i == 0:                                          raise ZyonError("leash_first_period_public")
    # battement d'il y a une période ou plus : n'atteint pas l'ancre -> refus (pas de délai de grâce)
    if not secrets.compare_digest(_chain(v, i + 1 if v2 else i).hex(), leash["anchor"]): raise ZyonError("leash_pulse_stale")


def make_revocation(user: Identity, service_id: str, nonce: str):
    body = {"revoke": nonce, "aud": service_id, "iss": user.id, "iss_pub": user.pub, "ts": time.time()}
    return {"body": body, "sig": user.sign(body)}


# ---------- état persistant (anti-rejeu + révocations) ----------
class State:
    def __init__(self, path=None):
        self.path, self.lock = path, threading.Lock()
        self.used, self.revoked = {}, {}            # nonce -> exp (purgé après expiration)
        if path and os.path.exists(path):
            with open(path) as f: d = json.load(f)
            self.used, self.revoked = d.get("used", {}), d.get("revoked", {})

    def _save(self):
        now = time.time() - CLOCK_SKEW_S
        self.used = {n: e for n, e in self.used.items() if e > now}
        self.revoked = {n: e for n, e in self.revoked.items() if e > now}
        if self.path:
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f: json.dump({"used": self.used, "revoked": self.revoked}, f)
            os.replace(tmp, self.path)              # écriture atomique

    def consume(self, nonce, exp):
        with self.lock:
            if nonce in self.revoked: raise ZyonError("mandate_revoked")
            if nonce in self.used:    raise ZyonError("mandate_replayed")
            self.used[nonce] = exp; self._save()

    def revoke(self, nonce, exp):
        with self.lock:
            self.revoked[nonce] = exp; self._save()


# ---------- service ----------
GENESIS = "0" * 64

def receipt_hash(rec, service_pub=None) -> str:
    return _hfn(service_pub)(canon(rec)).hexdigest()

def verify_chain(service_pub: str, signed_receipts) -> bool:
    """Vérifie une suite CONTIGUË de reçus : signatures + numéros consécutifs + chaînage par hash."""
    prev = None
    for item in signed_receipts:
        rec = item["receipt"]
        if not verify(service_pub, rec, item["sig"]): return False
        if prev is not None and (rec["seq"] != prev["seq"] + 1 or rec["prev"] != receipt_hash(prev, service_pub)): return False
        if prev is None and rec["seq"] == 0 and rec["prev"] != GENESIS: return False
        prev = rec
    return True

def detect_equivocation(service_pub: str, a, b) -> bool:
    """Deux reçus valides, même service, même numéro, contenus différents = preuve que le service a menti."""
    return (verify(service_pub, a["receipt"], a["sig"]) and verify(service_pub, b["receipt"], b["sig"])
            and a["receipt"]["service"] == b["receipt"]["service"]
            and a["receipt"]["seq"] == b["receipt"]["seq"]
            and receipt_hash(a["receipt"], service_pub) != receipt_hash(b["receipt"], service_pub))


class ZyonService:
    """Service Zyon. capabilities = {nom: {"fn": fonction, "risk": "read" | "write", "description": texte,
    "amount_field": nom du champ montant pour le plafond (défaut "amount" ; None = capacité sans montant)}}.
    trusted_users = IDs des humains autorisés à émettre des mandats. serve() démarre le serveur et renvoie son URL."""
    def __init__(self, name, capabilities, trusted_users, identity=None, state_path=None, require_pq=True,
                 min_pq_level=65, cnsa_strict=False):
        self.ident = identity or Identity()
        self.name, self.caps, self.trusted = name, capabilities, set(trusted_users)
        self.state = State(state_path)
        self.require_pq = require_pq                 # refuse toute signature classique seule (anti-dégradation)
        self.min_pq_level = min_pq_level             # 87 = niveau de signature de CNSA 2.0
        self.cnsa_strict = cnsa_strict               # True = TOUTES les clés en profil CNSA (ML-DSA-87 seul, SHA-384)
        self.log_path = state_path + ".log.jsonl" if state_path else None
        self.log, self.log_lock = [], threading.Lock()
        self.kel_path = state_path + ".kels.json" if state_path else None
        self.kels, self.kel_lock, self.duplicity = {}, threading.Lock(), []
        if self.kel_path and os.path.exists(self.kel_path):
            with open(self.kel_path) as f: self.kels = json.load(f)
        if self.log_path and os.path.exists(self.log_path):
            with open(self.log_path) as f: self.log = [json.loads(l) for l in f if l.strip()]

    def _append_receipt(self, rec_body):
        with self.log_lock:                          # numéros uniques et chaînage, même en concurrence
            seq = len(self.log)
            prev = receipt_hash(self.log[-1]["receipt"], self.ident.pub) if self.log else GENESIS
            rec = {**rec_body, "seq": seq, "prev": prev}
            item = {"receipt": rec, "sig": self.ident.sign(rec)}
            self.log.append(item)
            if self.log_path:
                with open(self.log_path, "a") as f: f.write(json.dumps(item) + "\n")
            return item

    def register_kel(self, req):
        """Accepte un journal de clés auto-vérifiant. Il ne peut que s'ALLONGER ; deux versions divergentes
        d'un même événement sont une preuve de compromission conservée (duplicity)."""
        kel = req.get("kel")
        aid, cur = verify_kel(kel)
        with self.kel_lock:
            old = self.kels.get(aid)
            if old:
                n = min(len(old), len(kel))
                if [event_hash(e) for e in old[:n]] != [event_hash(e) for e in kel[:n]]:
                    self.duplicity.append({"aid": aid, "known": old, "presented": kel})
                    raise ZyonError("kel_duplicity")
                if len(kel) < len(old): raise ZyonError("kel_stale")
            self.kels[aid] = kel
            if self.kel_path:
                tmp = self.kel_path + ".tmp"
                with open(tmp, "w") as f: json.dump(self.kels, f)
                os.replace(tmp, self.kel_path)
        return {"aid": aid, "seq": len(kel) - 1, "current_key_digest": key_digest(cur)}

    def log_head(self):
        with self.log_lock:
            body = {"service": self.ident.id, "size": len(self.log),
                    "head": receipt_hash(self.log[-1]["receipt"], self.ident.pub) if self.log else GENESIS, "ts": time.time()}
        return {"body": body, "sig": self.ident.sign(body)}

    def manifest(self):
        body = {"zyon": "0.3", "id": self.ident.id, "pub": self.ident.pub, "name": self.name,
                "alg": ("ml-dsa-87" if is_cnsa_key(self.ident.pub) else f"ed25519+ml-dsa-{self.ident.pq_level}") if self.ident.is_pq else "ed25519",
                "hash": "sha384" if is_cnsa_key(self.ident.pub) else "sha256", "require_pq": self.require_pq,
                "min_pq_level": self.min_pq_level if self.require_pq else 0, "cnsa_strict": self.cnsa_strict,
                "capabilities": [{"name": n, "risk": c["risk"], "description": c["description"]}
                                 for n, c in self.caps.items()]}
        return {"body": body, "sig": self.ident.sign(body)}

    def _check_issuer(self, b, sig):
        if not isinstance(b, dict) or not verify(b.get("iss_pub", ""), b, sig): raise ZyonError("bad_signature")
        if str(b.get("iss", "")).startswith(ROT):                              # identité rotative
            with self.kel_lock: kel = self.kels.get(b["iss"])
            if not kel:                                                        raise ZyonError("issuer_kel_unknown")
            if verify_kel(kel)[1] != b["iss_pub"]:                              raise ZyonError("issuer_key_rotated_out")
        elif zyon_id(b["iss_pub"]) != b.get("iss"):                            raise ZyonError("issuer_id_mismatch")
        if self.require_pq and not is_pq_key(b["iss_pub"]):                     raise ZyonError("issuer_not_post_quantum")
        if self.require_pq and pq_level(b["iss_pub"]) < self.min_pq_level:       raise ZyonError("issuer_pq_level_too_low")
        if self.cnsa_strict and not is_cnsa_key(b["iss_pub"]):                  raise ZyonError("issuer_not_cnsa")
        if b["iss"] not in self.trusted:                                       raise ZyonError("issuer_untrusted")
        if b.get("aud") != self.ident.id:                                      raise ZyonError("wrong_audience")

    def handle_revoke(self, req):
        b = req.get("body", {})
        self._check_issuer(b, req.get("sig", ""))
        if abs(time.time() - b.get("ts", 0)) > CLOCK_SKEW_S * 5: raise ZyonError("revocation_stale")
        self.state.revoke(b["revoke"], time.time() + 365 * 86400)
        return {"revoked": b["revoke"]}

    def handle_call(self, req):
        cap, args = req.get("capability"), req.get("args", {})
        if cap not in self.caps: raise ZyonError("capability_unknown")
        c = self.caps[cap]
        # arguments vérifiés AVANT toute consommation de mandat : une erreur ne brûle pas le mandat
        if not isinstance(args, dict): raise ZyonError("bad_args")
        try: inspect.signature(c["fn"]).bind(**args)
        except TypeError: raise ZyonError("bad_args")
        if c["risk"] == "write":                                   # lecture libre, écriture sous mandat
            m = req.get("mandate")
            if not m: raise ZyonError("mandate_missing")            # oubli, pas attaque : message distinct
            b = (m.get("body") or {}) if isinstance(m, dict) else {}
            try: self._check_issuer(b, m.get("sig", ""))
            except ZyonError as e: raise ZyonError("mandate_" + str(e))
            now = time.time()
            if b["exp"] + CLOCK_SKEW_S < now:                      raise ZyonError("mandate_expired")
            if cap not in b["scope"]:                              raise ZyonError("mandate_scope")
            if "leash" in b: check_leash(b["leash"], req.get("pulse"), now)   # laisse : battement frais exigé
            # le plafond porte sur le champ déclaré par le service (défaut "amount") ; absent ou douteux = refus.
            # Un service sans montant doit le dire explicitement : "amount_field": None.
            field = c.get("amount_field", "amount")
            if field is not None:
                if field not in args:                              raise ZyonError("amount_missing")
                v = args[field]
                if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0:
                    raise ZyonError("amount_invalid")              # NaN, infini, négatif, texte, booléen
                if v > b["max_amount"]:                            raise ZyonError("mandate_amount_exceeded")
            # arguments verrouillés par l'humain (bénéficiaire, facture...) : égalité exacte exigée
            bind = b.get("bind", {})
            if not isinstance(bind, dict):                         raise ZyonError("mandate_bind_invalid")
            for k, want in bind.items():
                if k not in args or args[k] != want or type(args[k]) is not type(want):
                    raise ZyonError("mandate_bind_mismatch")
            # preuve de possession : l'appelant détient la clé nommée dans le mandat (sub)
            pop, agent_pub = req.get("pop", ""), req.get("agent_pub", "")
            if not agent_pub or zyon_id(agent_pub) != b["sub"]:    raise ZyonError("agent_not_mandate_holder")
            if self.require_pq and not is_pq_key(agent_pub):       raise ZyonError("agent_not_post_quantum")
            if self.require_pq and pq_level(agent_pub) < self.min_pq_level: raise ZyonError("agent_pq_level_too_low")
            if self.cnsa_strict and not is_cnsa_key(agent_pub):     raise ZyonError("agent_not_cnsa")
            pop_body = {"nonce": b["nonce"], "capability": cap, "args_hash": args_hash(args, self.ident.pub)}
            if not verify(agent_pub, pop_body, pop):               raise ZyonError("agent_bad_pop")
            self.state.consume(b["nonce"], b["exp"])
        result = c["fn"](**args)
        return self._append_receipt({"service": self.ident.id, "capability": cap, "args_hash": args_hash(args, self.ident.pub),
                                     "result": result, "ts": time.time()})

    def serve(self, port=0, host="127.0.0.1"):
        svc = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _send(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
            def do_GET(self):
                if self.path == "/.well-known/zyon.json": self._send(200, svc.manifest())
                elif self.path == "/zyon/log/head": self._send(200, svc.log_head())
                else: self._send(404, {"error": "not_found"})
            def do_POST(self):
                route = {"/zyon/call": svc.handle_call, "/zyon/revoke": svc.handle_revoke,
                         "/zyon/kel": svc.register_kel}.get(self.path)
                if not route: return self._send(404, {"error": "not_found"})
                try:
                    n = int(self.headers.get("Content-Length", 0))
                    if n > 1_000_000: return self._send(413, {"error": "too_large"})
                    self._send(200, route(json.loads(self.rfile.read(n))))
                except ZyonError as e: self._send(403, {"error": str(e)})
                except Exception as e: self._send(400, {"error": "bad_request", "detail": type(e).__name__})
        class Server(ThreadingHTTPServer):
            request_queue_size = 1024      # file d'attente par défaut = 5 : connexions coupées sous charge
            daemon_threads = True
        self.httpd = Server((host, port), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return f"http://{host}:{self.httpd.server_address[1]}"


# ---------- client (agent) ----------
def _post(url, obj):
    req = urllib.request.Request(url, data=json.dumps(obj).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r: return json.load(r)
    except urllib.error.HTTPError as e:
        raise ZyonError(json.load(e).get("error", "http_error"))

class ZyonClient:
    def __init__(self, identity=None, require_pq=True, min_pq_level=65, cnsa_strict=False):
        self.ident = identity or Identity()
        self.require_pq, self.last_signed_receipt = require_pq, None
        self.min_pq_level, self.cnsa_strict = min_pq_level, cnsa_strict

    def discover(self, base_url, expect_id=None):
        with urllib.request.urlopen(base_url + "/.well-known/zyon.json", timeout=5) as r:
            m = json.load(r)
        b = m["body"]
        if not verify(b["pub"], b, m["sig"]):  raise ZyonError("manifest_bad_signature")
        if self.require_pq and not is_pq_key(b["pub"]): raise ZyonError("service_not_post_quantum")
        if self.require_pq and pq_level(b["pub"]) < self.min_pq_level: raise ZyonError("service_pq_level_too_low")
        if self.cnsa_strict and not is_cnsa_key(b["pub"]): raise ZyonError("service_not_cnsa")
        if zyon_id(b["pub"]) != b["id"]:       raise ZyonError("manifest_id_mismatch")
        if expect_id and b["id"] != expect_id: raise ZyonError("service_id_unexpected")  # anti-usurpation
        return b

    def call(self, base_url, manifest, capability, args, mandate=None, pulse=None):
        """Appelle une capacité (avec mandat si elle est "write"). Renvoie le reçu vérifié ;
        sa signature est dans self.last_signed_receipt."""
        req = {"capability": capability, "args": args, "mandate": mandate or {}}
        if pulse is not None: req["pulse"] = pulse        # battement de laisse fourni par l'humain
        if mandate:
            req["agent_pub"] = self.ident.pub
            req["pop"] = self.ident.sign({"nonce": mandate["body"]["nonce"], "capability": capability,
                                          "args_hash": args_hash(args, manifest["pub"])})
        out = _post(base_url + "/zyon/call", req)
        rec = out["receipt"]
        if not verify(manifest["pub"], rec, out["sig"]):  raise ZyonError("receipt_bad_signature")
        if rec["args_hash"] != args_hash(args, manifest["pub"]): raise ZyonError("receipt_args_mismatch")
        if rec["service"] != manifest["id"]:              raise ZyonError("receipt_wrong_service")
        self.last_signed_receipt = out                    # gardé pour l'audit (verify_chain / detect_equivocation)
        return rec

    def log_head(self, base_url, manifest):
        with urllib.request.urlopen(base_url + "/zyon/log/head", timeout=5) as r: h = json.load(r)
        if not verify(manifest["pub"], h["body"], h["sig"]): raise ZyonError("log_head_bad_signature")
        return h["body"]

def publish_kel(base_url, ident: "RotatingIdentity"):
    return _post(base_url + "/zyon/kel", {"kel": ident.kel})

def revoke(base_url, user: Identity, service_id: str, nonce: str):
    return _post(base_url + "/zyon/revoke", make_revocation(user, service_id, nonce))


# ---------- gateway HTTP -> Zyon (non vérifié) ----------
class _P(HTMLParser):
    def __init__(self): super().__init__(); self.title = ""; self.text = []; self.links = []; self._t = False; self._skip = 0
    def handle_starttag(self, tag, a):
        if tag == "title": self._t = True
        if tag in ("script", "style"): self._skip += 1
        if tag == "a" and dict(a).get("href"): self.links.append(dict(a)["href"])
    def handle_endtag(self, tag):
        if tag == "title": self._t = False
        if tag in ("script", "style"): self._skip = max(0, self._skip - 1)
    def handle_data(self, d):
        if self._t: self.title += d
        elif not self._skip and d.strip(): self.text.append(d.strip())

def gateway_fetch(url):
    if not url.startswith(("http://", "https://")): raise ZyonError("gateway_bad_scheme")
    with urllib.request.urlopen(url, timeout=5) as r: html = r.read(2_000_000).decode("utf-8", "replace")
    p = _P(); p.feed(html)
    return {"verified": False, "source": url, "title": p.title.strip(), "text": " ".join(p.text), "links": p.links}
