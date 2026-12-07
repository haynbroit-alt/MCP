"""Tests de la laisse (battement humain obligatoire) et de l'anonymat de l'agent."""
import json, os, sys, time
from zyon import (Identity, ZyonService, ZyonClient, ZyonError, make_mandate, new_leash, pulse, check_leash,
                  leash_period)
from zyon_anonyme import MasterSecret, PseudonymousAgent, leash_seed

PASS = FAIL = 0
def check(name, cond):
    global PASS, FAIL
    PASS += bool(cond); FAIL += (not cond)
    print(("OK   " if cond else "ECHEC"), name)
def code(fn):
    try: fn(); return None
    except ZyonError as e: return str(e)

JOUR = 86400
humain, agent = Identity(), ZyonClient()
def achat(item, amount): return {"ok": item}
caps = {"buy": {"fn": achat, "risk": "write", "description": "achat"}}
svc = ZyonService("boutique", caps, [humain.id]); url = svc.serve(); mf = agent.discover(url)
args = {"item": "x", "amount": 5}

# laisse de 30 jours démarrée il y a 3 jours et 1 heure : on est dans la période 3
L, graine = new_leash(30, JOUR, t0=time.time() - 3 * JOUR - 3600)
def mandat(leash=L): return make_mandate(humain, agent.ident.id, mf["id"], ["buy"], 10, 3600, leash=leash)
check("période courante calculée (3)", leash_period(L) == 3)
check("cas normal : battement du jour -> action acceptée", agent.call(url, mf, "buy", args, mandat(), pulse=pulse(graine, L))["result"] == {"ok": "x"})
m = mandat()
check("adversarial : sans battement -> refus", code(lambda: agent.call(url, mf, "buy", args, m)) == "leash_pulse_missing")
check("le refus ne brûle pas le mandat (battement ajouté -> accepté)", agent.call(url, mf, "buy", args, m, pulse=pulse(graine, L))["result"] == {"ok": "x"})
check("adversarial : battement d'hier -> refus (pas de délai de grâce)", code(lambda: agent.call(url, mf, "buy", args, mandat(), pulse=pulse(graine, L, 2))) == "leash_pulse_stale")
check("adversarial : battement inventé -> refus", code(lambda: agent.call(url, mf, "buy", args, mandat(), pulse=os.urandom(48).hex())) == "leash_pulse_stale")
L2, g2 = new_leash(30, JOUR, t0=L["t0"])
check("adversarial : battement d'une autre laisse -> refus", code(lambda: agent.call(url, mf, "buy", args, mandat(), pulse=pulse(g2, L2))) == "leash_pulse_stale")
for mauvais in (123, ["aa"], "zz" * 48, "ab" * 10, "", None):
    check(f"adversarial : battement mal formé {str(mauvais)[:12]!r} -> refus", code(lambda: check_leash(L, mauvais)) == "leash_pulse_missing")

# l'agent ne peut pas fabriquer le battement de demain à partir de celui d'aujourd'hui
auj = pulse(graine, L)
demain = L["t0"] + 4 * JOUR + 10
check("adversarial : battement d'aujourd'hui présenté demain -> refus", code(lambda: check_leash(L, auj, now=demain)) == "leash_pulse_stale")
check("le battement de demain, donné par l'humain, sera accepté demain", code(lambda: check_leash(L, pulse(graine, L, 4), now=demain)) is None)

# fin et début de laisse
vieux, gv = new_leash(5, JOUR, t0=time.time() - 6 * JOUR)
check("adversarial : laisse terminée -> refus", code(lambda: agent.call(url, mf, "buy", args, mandat(vieux), pulse="00" * 48)) == "leash_expired")
futur, gf = new_leash(5, JOUR, t0=time.time() + JOUR)
check("adversarial : laisse pas encore commencée -> refus", code(lambda: agent.call(url, mf, "buy", args, mandat(futur), pulse=pulse(gf, futur, 0))) == "leash_expired")
check("l'humain ne peut pas émettre de battement hors laisse", code(lambda: pulse(gv, vieux)) == "leash_expired")

# falsification du mandat
m = mandat(); m["body"]["leash"] = new_leash(30, JOUR, t0=L["t0"])[0]
check("adversarial : laisse remplacée dans le mandat -> signature invalide", code(lambda: agent.call(url, mf, "buy", args, m, pulse=pulse(graine, L))) == "mandate_bad_signature")
m = mandat(); del m["body"]["leash"]
check("adversarial : laisse retirée du mandat -> signature invalide", code(lambda: agent.call(url, mf, "buy", args, m)) == "mandate_bad_signature")

# laisses mal formées refusées dès la création
for nom, mauvais in (("0 période", lambda: new_leash(0, JOUR)), ("3651 périodes", lambda: new_leash(3651, JOUR)),
                     ("période de 59 s", lambda: new_leash(5, 59)), ("graine courte", lambda: new_leash(5, JOUR, seed=b"x")),
                     ("périodes = True", lambda: new_leash(True, JOUR))):
    check(f"adversarial : laisse « {nom} » refusée", code(mauvais) == "leash_invalid")
for nom, champ, val in (("n booléen", "n", True), ("t0 infini", "t0", float("inf")), ("ancre courte", "anchor", "ab"),
                        ("hachage sha256", "h", "sha256"), ("champ en plus", "x", 1)):
    bad = dict(L); bad[champ] = val
    check(f"adversarial : mandat avec laisse « {nom} » refusé", code(lambda: mandat(bad)) == "leash_invalid")

# profil CNSA strict + laisse
hc, ac = Identity(level="cnsa"), ZyonClient(Identity(level="cnsa"), min_pq_level=87, cnsa_strict=True)
s5 = ZyonService("cnsa", caps, [hc.id], Identity(level="cnsa"), min_pq_level=87, cnsa_strict=True); u5 = s5.serve(); m5 = ac.discover(u5)
L5, g5 = new_leash(10, 3600)
check("profil CNSA strict + laisse (SHA-384) accepté", ac.call(u5, m5, "buy", args, make_mandate(hc, ac.ident.id, m5["id"], ["buy"], 10, 600, leash=L5), pulse=pulse(g5, L5))["result"] == {"ok": "x"})

t = time.time(); Lmax, gmax = new_leash(3650, 60, t0=time.time() - 3649 * 60 - 1)
p = pulse(gmax, Lmax); check_leash(Lmax, p)
check(f"coût maximal de vérification raisonnable ({(time.time() - t) * 1000:.0f} ms pour 3650 périodes)", time.time() - t < 1.0)

# ---------- faille de la période 0 (trouvée en test réel, 7 déc. 2026) ----------
# v1 : ancre = H^n(graine), donc battement de la période 0 = ancre, que l'agent lit dans son propre mandat.
J1, gj = new_leash(30, JOUR, t0=time.time() - 3600)
check("v2 : nouvelle laisse marquée v=2", J1.get("v") == 2)
check("adversarial : ancre publique présentée comme battement du jour 1 -> refus",
      code(lambda: check_leash(J1, J1["anchor"])) == "leash_pulse_stale")
check("v2 : battement du jour 1 différent de l'ancre", pulse(gj, J1) != J1["anchor"])
check("v2 : battement du jour 1 accepté", code(lambda: check_leash(J1, pulse(gj, J1))) is None)
check("v2 : battement du jour 1 accepté par le service",
      agent.call(url, mf, "buy", args, make_mandate(humain, agent.ident.id, mf["id"], ["buy"], 10, 3600, leash=J1), pulse=pulse(gj, J1))["result"] == {"ok": "x"})
from zyon import _chain
V1 = {"anchor": _chain(gj, 30).hex(), "t0": J1["t0"], "period": JOUR, "n": 30, "h": "sha384"}   # ancien format
check("adversarial : laisse v1, période 0, ancre comme battement -> refus",
      code(lambda: check_leash(V1, V1["anchor"])) == "leash_first_period_public")
check("laisse v1 : l'humain ne peut pas émettre le battement public de la période 0", code(lambda: pulse(gj, V1)) == "leash_first_period_public")
check("laisse v1 : encore acceptée à partir de la période 1",
      code(lambda: check_leash(V1, pulse(gj, V1, 1), now=V1["t0"] + JOUR + 5)) is None)
check("adversarial : laisse v1, ancre présentée en période 1 -> refus",
      code(lambda: check_leash(V1, V1["anchor"], now=V1["t0"] + JOUR + 5)) == "leash_pulse_stale")
for nom, val in (("v=1", 1), ("v=3", 3), ("v=True", True), ("v=\"2\"", "2"), ("v=2.0", 2.0)):
    bad = dict(J1); bad["v"] = val
    check(f"adversarial : laisse « {nom} » refusée", code(lambda: check_leash(bad, pulse(gj, J1))) == "leash_invalid")
check("adversarial : retirer v d'une laisse v2 la fait basculer en v1 -> battement refusé",
      code(lambda: check_leash({k: x for k, x in J1.items() if k != "v"}, pulse(gj, J1))) in ("leash_first_period_public", "leash_pulse_stale"))

# ---------- anonymat de l'agent ----------
cerveau, moi = MasterSecret(), MasterSecret()
A = ZyonService("A", caps, []); B = ZyonService("B", caps, []); ua, ub = A.serve(), B.serve()
ag = PseudonymousAgent(cerveau); ma, mb = ag.discover(ua), ag.discover(ub)
check("l'agent a un ID différent chez chaque service", ag.id_for(ma) != ag.id_for(mb))
check("ID de l'agent stable pour un même service", ag.id_for(ma) == PseudonymousAgent(cerveau).id_for(ma))
check("séparation : l'ID agent n'est pas l'ID humain dérivé du même secret", ag.id_for(ma) != cerveau.pseudonym(ma["id"]).id)
ha, hb = moi.pseudonym(ma["id"]), moi.pseudonym(mb["id"]); A.trusted.add(ha.id); B.trusted.add(hb.id)
La, ga = new_leash(30, JOUR, seed=leash_seed(moi, ma["id"])); Lb, gb = new_leash(30, JOUR, seed=leash_seed(moi, mb["id"]))
check("laisses par service : ancres et battements sans lien", La["anchor"] != Lb["anchor"] and pulse(ga, La) != pulse(gb, Lb))
mA = make_mandate(ha, ag.id_for(ma), ma["id"], ["buy"], 10, 600, leash=La)
check("bout en bout anonyme : humain, agent et laisse pseudonymes -> accepté", ag.call(ua, ma, "buy", args, mA, pulse=pulse(ga, La))["result"] == {"ok": "x"})
mA2 = make_mandate(ha, ag.id_for(ma), ma["id"], ["buy"], 10, 600)
check("adversarial : mandat pour l'agent-chez-A présenté par l'agent-chez-B -> refus",
      code(lambda: ag.client_for(mb).call(ua, ma, "buy", args, mA2)) == "agent_not_mandate_holder")
vu_par_A = json.dumps(mA)
check("ce que voit A ne contient aucun ID utilisé chez B", ag.id_for(mb) not in vu_par_A and hb.id not in vu_par_A and Lb["anchor"] not in vu_par_A)

print(f"\n{PASS} OK / {FAIL} ECHEC"); sys.exit(1 if FAIL else 0)
