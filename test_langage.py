"""Tests du langage ZML (zyon_langage) : syntaxe stricte, aller-retour, attaques."""
import json, sys
from zyon import Identity, ZyonService, ZyonClient, ZyonError
from zyon_langage import parse, compile_mandate, render, explain

PASS = FAIL = 0
def check(name, cond):
    global PASS, FAIL
    PASS += bool(cond); FAIL += (not cond)
    print(("OK   " if cond else "ECHEC"), name)
def code(fn):
    try: fn(); return None
    except ZyonError as e: return str(e)

humain, agent = Identity(), ZyonClient()
def payer(iban, facture, amount): return {"payé": facture}
svc = ZyonService("factures", {"payer": {"fn": payer, "risk": "write", "description": "paie une facture"}}, [humain.id])
url = svc.serve(); mf = agent.discover(url)

def zml(extra=(), **kw):
    d = {"agent": agent.ident.id, "service": mf["id"], "autorise": "payer", "plafond": "100", "duree": "1h"}
    d.update(kw)
    return "\n".join(["mandat"] + [f"{k} {v}" for k, v in d.items() if v is not None] + list(extra)) + "\n"

base = zml(['verrou iban = "FR7612345"', 'verrou facture = "F-42"'])
p = parse(base)
check("lecture : champs, plafond, durée, verrous", p["scope"] == ["payer"] and p["max_amount"] == 100.0 and p["ttl_s"] == 3600
      and p["bind"] == {"iban": "FR7612345", "facture": "F-42"})
m = compile_mandate(base, humain)
r = agent.call(url, mf, "payer", {"iban": "FR7612345", "facture": "F-42", "amount": 80}, m)
check("bout en bout : mandat écrit en ZML accepté par le service", r["result"] == {"payé": "F-42"})
m2 = compile_mandate(base, humain)
check("bout en bout : le verrou ZML bloque un autre bénéficiaire",
      code(lambda: agent.call(url, mf, "payer", {"iban": "FR76PIRATE", "facture": "F-42", "amount": 80}, m2)) == "mandate_bind_mismatch")
check("aller-retour : parse(render(mandat signé)) = intention d'origine", parse(render(m["body"])) == {**p, "ttl_s": 3600})
check("explain : texte affiché issu du mandat SIGNÉ", explain(m).splitlines()[0] == f"# signé par {humain.id}" and "verrou   iban = \"FR7612345\"" in explain(m))
check("commentaires et lignes vides ignorés", parse("# mon mandat\n\n" + zml(["# fin"]))["max_amount"] == 100.0)
check("tabulations acceptées comme espaces", parse(zml().replace("plafond 100", "plafond\t100"))["max_amount"] == 100.0)
check("un « # » dans un verrou fait partie de la valeur", parse(zml(['verrou ref = "A#1"']))["bind"] == {"ref": "A#1"})
check("unités de durée s/m/h/j", [parse(zml(duree=d))["ttl_s"] for d in ("90s", "15m", "2h", "7j")] == [90, 900, 7200, 604800])

# ---------- attaques et erreurs ----------
check("adversarial : directive en double (deux plafonds) refusée", (code(lambda: parse(zml(["plafond 999999"]))) or "").startswith("zml_directive_double@"))
check("adversarial : verrou en double refusé", code(lambda: parse(zml(['verrou a = "1"', 'verrou a = "2"']))) == "zml_verrou_double@8")
check("adversarial : directive inconnue refusée", code(lambda: parse(zml(["illimite oui"]))) == "zml_directive_inconnue@7")
check("adversarial : mot-clé en lettres cyrilliques (a cyrillique) refusé", code(lambda: parse(zml(plafond=None, extra=["pl\u0430fond 100"]))).startswith("zml_directive_inconnue"))
check("adversarial : caractère invisible / inversion de sens refusé", code(lambda: parse(zml(['verrou iban = "FR76‮321"']))).startswith("zml_caractere_interdit"))
for v in ("-5", "1e999", "NaN", "inf", "true", "1,5", "0x10", ""):
    check(f"adversarial : plafond « {v} » refusé", code(lambda: parse(zml(plafond=v)))  in ("zml_plafond_invalide@5", "zml_plafond_manquant"))
for d in ("0s", "31j", "1h30", "-1h", "1H", "999999999s", ""):
    check(f"adversarial : durée « {d} » refusée", (code(lambda: parse(zml(duree=d))) or "").startswith(("zml_duree", "zml_duree_manquant")))
for v in ("null", "{\"a\":1}", "[1]", "NaN", "Infinity", "'texte'", "texte", ""):
    check(f"adversarial : valeur de verrou « {v} » refusée", code(lambda: parse(zml([f"verrou x = {v}"]))) == "zml_verrou_valeur_invalide@7")
check("type conservé : \"42\" (texte) et 42 (nombre) sont différents",
      parse(zml(['verrou n = "42"']))["bind"]["n"] == "42" and parse(zml(["verrou n = 42"]))["bind"]["n"] == 42)
check("adversarial : en-tête « mandat » absente refusée", code(lambda: parse(zml().replace("mandat\n", "", 1))) == "zml_entete_manquante@1")
for champ in ("agent", "service", "autorise", "plafond", "duree"):
    check(f"adversarial : « {champ} » manquant refusé", code(lambda: parse(zml(**{champ: None}))) == f"zml_{champ}_manquant")
check("adversarial : identifiant d'agent mal formé refusé", code(lambda: parse(zml(agent="zyon:../../etc"))) == "zml_agent_invalide@2")
check("adversarial : capacité en double ou vide refusée", code(lambda: parse(zml(autorise="payer, payer"))) == "zml_autorise_invalide@4"
      and code(lambda: parse(zml(autorise="payer,"))) == "zml_autorise_invalide@4")
check("adversarial : texte géant refusé", code(lambda: parse("mandat\n" + "# x\n" * 6000)) == "zml_texte_invalide")
faux = json.loads(json.dumps(m)); faux["body"]["max_amount"] = 1e9
check("adversarial : explain refuse un mandat modifié après signature", code(lambda: explain(faux)) == "zml_signature_invalide")
autre = json.loads(json.dumps(m)); autre["body"]["iss"] = Identity().id
check("adversarial : explain refuse un émetteur qui ne correspond pas à la clé", code(lambda: explain(autre)) == "zml_signature_invalide")
check("adversarial : explain refuse un objet quelconque", code(lambda: explain({"body": 1})) == "zml_signature_invalide")

# ---------- laisse dans ZML ----------
import os as _os
from zyon import pulse as _pulse
pl = parse(zml(["laisse 30 x 1j"]))
check("laisse : lue (30 périodes d'un jour)", pl["leash"] == (30, 86400))
g = _os.urandom(32); ml = compile_mandate(zml(["laisse 30 x 1j"]), humain, leash_seed=g)
check("laisse : affichée par explain (ce que tu lis = ce que tu signes)", "laisse   30 x 1j" in explain(ml))
check("laisse : aller-retour parse(render) conserve la laisse", parse(render(ml["body"]))["leash"] == (30, 86400))
check("laisse : mandat ZML avec laisse accepté avec le battement",
      agent.call(url, mf, "payer", {"iban": "x", "facture": "y", "amount": 1}, ml, pulse=_pulse(g, ml["body"]["leash"]))["result"] == {"payé": "y"})
check("adversarial : laisse sans graine refusée", code(lambda: compile_mandate(zml(["laisse 3 x 1j"]), humain)) == "zml_laisse_graine_manquante")
for v in ("0 x 1j", "3651 x 1j", "3 x 30s", "trois x 1j", "3x", "3 x 1j x 2"):
    check(f"adversarial : laisse « {v} » refusée", (code(lambda: parse(zml([f"laisse {v}"]))) or "").startswith("zml_"))
check("adversarial : deux laisses refusées", (code(lambda: parse(zml(["laisse 3 x 1j", "laisse 300 x 1j"]))) or "").startswith("zml_directive_double"))

print(f"\n{PASS} OK / {FAIL} ECHEC"); sys.exit(1 if FAIL else 0)
