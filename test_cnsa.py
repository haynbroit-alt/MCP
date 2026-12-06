"""Tests du niveau ML-DSA-87 (NIST niveau 5, NSA CNSA 2.0) et de la politique de niveau minimal."""
import json, os, sys, tempfile, time
from zyon import (Identity, ZyonService, ZyonClient, ZyonError, make_mandate, verify, pq_level, is_pq_key)

PASS = FAIL = 0
def check(name, cond):
    global PASS, FAIL
    PASS += bool(cond); FAIL += (not cond)
    print(("OK   " if cond else "ECHEC"), name)
def raises(fn, code):
    try: fn()
    except ZyonError as e: return str(e) == code
    return False

i87, i65 = Identity(level=87), Identity()
msg = {"a": 1}
check("clé ML-DSA-87 : préfixe hyb2, niveau 87", i87.pub.startswith("hyb2:") and pq_level(i87.pub) == 87 and i87.pq_level == 87)
check("clé par défaut inchangée : hyb1, niveau 65", i65.pub.startswith("hyb1:") and pq_level(i65.pub) == 65)
check("signature 87 vérifiée", verify(i87.pub, msg, i87.sign(msg)))
check("niveau classique = 0", pq_level(Identity(pq=False).pub) == 0 and not is_pq_key(Identity(pq=False).pub))
check("niveau inconnu refusé", raises(lambda: Identity(level=99), "pq_level_unknown"))

# anti-dégradation entre niveaux
s87 = i87.sign(msg)
check("adversarial : signature de niveau 87 relabellisée hyb1 refusée", not verify(i87.pub, msg, "hyb1:" + s87[5:]))
autre65 = Identity(); fausse = i87.sign(msg).split(".")[0] + "." + autre65.sign(msg).split(".")[1]
check("adversarial : moitié ML-DSA-65 glissée sous une clé 87 refusée", not verify(i87.pub, msg, "hyb2:" + fausse[5:]))
from zyon import zyon_id
check("adversarial : clé 87 relabellisée hyb1 -> ID différent", zyon_id("hyb1:" + i87.pub[5:]) != i87.id)
check("adversarial : signature 65 présentée pour une clé 87 refusée", not verify(i87.pub, msg, i65.sign(msg)))

# sauvegarde / rechargement
d = tempfile.mkdtemp(); p = os.path.join(d, "k87.key")
k = Identity.load_or_create(p, level=87); k2 = Identity.load_or_create(p)
check("clé 87 sauvegardée et rechargée à l'identique", k.id == k2.id and k2.pq_level == 87)

# politique CNSA côté service : niveau minimal 87
humain87, humain65 = Identity(level=87), Identity()
def achat(item, amount): return {"ok": item}
svc = ZyonService("défense", {"buy": {"fn": achat, "risk": "write", "description": "achat"}},
                  [humain87.id, humain65.id], Identity(level=87), min_pq_level=87)
url = svc.serve()
agent87, agent65 = ZyonClient(Identity(level=87), min_pq_level=87), ZyonClient()
mf = agent87.discover(url)
check("manifeste annonce ml-dsa-87 et niveau minimal 87", mf["alg"] == "ed25519+ml-dsa-87" and mf["min_pq_level"] == 87)
m = make_mandate(humain87, agent87.ident.id, mf["id"], ["buy"], 10, 60)
check("chaîne complète en ML-DSA-87 acceptée", agent87.call(url, mf, "buy", {"item": "x", "amount": 5}, m)["result"] == {"ok": "x"})
m = make_mandate(humain65, agent87.ident.id, mf["id"], ["buy"], 10, 60)
check("adversarial : humain de niveau 65 refusé par un service CNSA", raises(lambda: agent87.call(url, mf, "buy", {"item": "x", "amount": 5}, m), "mandate_issuer_pq_level_too_low"))
mf65 = agent65.discover(url)
m = make_mandate(humain87, agent65.ident.id, mf65["id"], ["buy"], 10, 60)
check("adversarial : agent de niveau 65 refusé par un service CNSA", raises(lambda: agent65.call(url, mf65, "buy", {"item": "x", "amount": 5}, m), "agent_pq_level_too_low"))
svc65 = ZyonService("civil", {"buy": {"fn": achat, "risk": "write", "description": "achat"}}, [humain65.id]); u65 = svc65.serve()
check("adversarial : client CNSA refuse un service de niveau 65", raises(lambda: agent87.discover(u65), "service_pq_level_too_low"))
mfc = agent65.discover(u65); m = make_mandate(humain65, agent65.ident.id, mfc["id"], ["buy"], 10, 60)
check("compatibilité : service et agent par défaut (65) inchangés", agent65.call(u65, mfc, "buy", {"item": "y", "amount": 1}, m)["result"] == {"ok": "y"})

# mesures (affichées, pour la doc)
def mesure(ident):
    mm = make_mandate(ident, agent87.ident.id, "zyon:x", ["buy"], 10, 60)
    t = time.time()
    for _ in range(30): ident.sign(mm["body"])
    ts = (time.time() - t) / 30 * 1000; sig = ident.sign(mm["body"])
    t = time.time()
    for _ in range(30): verify(ident.pub, mm["body"], sig)
    return len(json.dumps(mm)), ts, (time.time() - t) / 30 * 1000, len(ident.pub), len(sig)
for nom, ident in (("ML-DSA-65", Identity()), ("ML-DSA-87", Identity(level=87))):
    taille, ts, tv, tp, tsg = mesure(ident)
    print(f"     mesure {nom}: mandat {taille} o, clé publique {tp} car., signature {tsg} car., signer {ts:.2f} ms, vérifier {tv:.2f} ms")

print(f"\n{PASS} OK / {FAIL} ECHEC"); sys.exit(1 if FAIL else 0)
