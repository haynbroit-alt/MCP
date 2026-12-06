import json, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from zyon import *

PASS = FAIL = 0

def private_ok(path):
    """Le fichier n'est lisible que par son propriétaire : mode 600 (POSIX) ; sous Windows, chaque entrée
    d'accès (ACE) doit désigner l'utilisateur, son « OWNER RIGHTS », SYSTEM ou Administrators (l'équivalent de root), aucune héritée."""
    import os, subprocess, getpass
    if os.name != "nt":
        return oct(os.stat(path).st_mode & 0o777) == "0o600"
    out = subprocess.run(["icacls", path], capture_output=True, text=True).stdout
    lignes = [l.replace(path, "", 1).strip() for l in out.splitlines()]
    aces = [l.split(":(")[0].strip().lower() for l in lignes if ":(" in l]
    me = getpass.getuser().lower()
    permis = {"nt authority\\system", "builtin\\administrators", "owner rights"}   # équivalent du mode 600 (root)
    ok = bool(aces) and all(a in permis or a.split("\\")[-1] == me for a in aces) and "(I)" not in out
    if not ok: print("   icacls:", out.strip().replace("\n", " | "))
    return ok

def check(name, cond):
    global PASS, FAIL
    PASS += cond; FAIL += (not cond)
    print(("OK   " if cond else "ECHEC"), name)

def raises(fn, code):
    try: fn(); return False
    except ZyonError as e: return str(e) == code

# --- mise en place : un humain, un agent, un service "boutique"
human = Identity()
agent = ZyonClient()
stock = {"casque": 100}
def search(query): return [k for k in stock if query in k]
def buy(item, amount):
    
    if stock[item] <= 0: raise ZyonError("out_of_stock")
    stock[item] -= 1; return {"order": f"CMD-{item}", "charged": amount}
shop = ZyonService("Boutique démo", {
    "search": {"fn": search, "risk": "read", "description": "chercher un produit"},
    "buy":    {"fn": buy,    "risk": "write", "description": "acheter un produit"}},
    trusted_users=[human.id])
url = shop.serve()
mf = agent.discover(url, expect_id=shop.ident.id)

# --- NORMAL
check("découverte: manifeste signé + ID auto-certifié", mf["id"] == shop.ident.id)
check("lecture sans mandat", agent.call(url, mf, "search", {"query": "cas"})["result"] == ["casque"])
m = make_mandate(human, agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
rec = agent.call(url, mf, "buy", {"item": "casque", "amount": 40.0}, m)
check("achat avec mandat -> reçu signé vérifié", rec["result"]["charged"] == 40.0 and stock["casque"] == 99)

# --- ADVERSARIAL
check("rejeu du même mandat refusé", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, m), "mandate_replayed"))
check("achat sans mandat refusé", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}), "mandate_missing"))
m2 = make_mandate(human, agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
check("montant > plafond refusé", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 500.0}, m2), "mandate_amount_exceeded"))
m3 = make_mandate(human, agent.ident.id, shop.ident.id, ["search"], 50.0, 60)
check("portée insuffisante refusée", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, m3), "mandate_scope"))
m4 = make_mandate(human, agent.ident.id, shop.ident.id, ["buy"], 50.0, -120)
check("mandat expiré refusé", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, m4), "mandate_expired"))
m5 = make_mandate(human, agent.ident.id, "zyon:autreservice", ["buy"], 50.0, 60)
check("mandat pour un autre service refusé", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, m5), "mandate_wrong_audience"))
m6 = make_mandate(human, agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
m6["body"]["max_amount"] = 9999.0   # falsification du plafond
check("mandat falsifié refusé", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 900.0}, m6), "mandate_bad_signature"))
intrus = Identity()
m7 = make_mandate(intrus, agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
check("émetteur inconnu refusé", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, m7), "mandate_issuer_untrusted"))
check("usurpation du service détectée (ID attendu différent)", raises(lambda: agent.discover(url, expect_id="zyon:faux"), "service_id_unexpected"))

# reçu falsifié par un intermédiaire
orig = agent.call
import urllib.request as ur
real = ur.urlopen
class Fake:
    def __init__(s, r): s.r = r
    def __enter__(s): return s
    def __exit__(s, *a): pass
    def read(s, *a): d = json.loads(s.r.read()); d["receipt"]["result"] = {"charged": 0}; return json.dumps(d).encode()
import zyon
def tamper(req, timeout=None): return Fake(real(req, timeout=timeout))
zyon.urllib.request.urlopen = tamper
m8 = make_mandate(human, agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
check("reçu modifié en transit détecté", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 5.0}, m8), "receipt_bad_signature"))
zyon.urllib.request.urlopen = real

# --- pièges signalés par le test « nouveau développeur » (v0.4.1)
appels = []
def note(text, amount): appels.append(text); return {"ok": text}
def payer(dest, price): return {"paid": price}
def effacer(id): return {"deleted": id}
svc2 = ZyonService("Pièges", {
    "note":    {"fn": note, "risk": "write", "description": "note"},
    "payer":   {"fn": payer, "risk": "write", "description": "paiement", "amount_field": "price"},
    "payer_x": {"fn": payer, "risk": "write", "description": "plafond oublié"},
    "effacer": {"fn": effacer, "risk": "write", "description": "sans montant", "amount_field": None}},
    trusted_users=[human.id])
u2_ = svc2.serve(); mf2_ = agent.discover(u2_)
mp = make_mandate(human, agent.ident.id, svc2.ident.id, ["note", "payer", "payer_x", "effacer"], 10.0, 60)
call2 = lambda cap, a: agent.call(u2_, mf2_, cap, a, mp)
check("adversarial : mauvais arguments -> bad_args", raises(lambda: call2("note", {"txt": "x", "amount": 1}), "bad_args"))
check("... et le mandat n'est PAS brûlé par cette erreur", call2("note", {"text": "x", "amount": 1})["result"] == {"ok": "x"})
mp = make_mandate(human, agent.ident.id, svc2.ident.id, ["note", "payer", "payer_x", "effacer"], 10.0, 60)
check("adversarial : plafond contourné via un autre champ (price: 9999) refusé", raises(lambda: call2("payer", {"dest": "x", "price": 9999}), "mandate_amount_exceeded"))
check("adversarial : capacité write sans champ montant -> amount_missing", raises(lambda: call2("payer_x", {"dest": "x", "price": 9999}), "amount_missing"))
for nom, v in (("NaN", float("nan")), ("infini", float("inf")), ("négatif", -5), ("texte", "1"), ("booléen", True)):
    check(f"adversarial : montant {nom} refusé", raises(lambda v=v: call2("note", {"text": "x", "amount": v}), "amount_invalid"))
check("montant valide via le champ déclaré (price) accepté", call2("payer", {"dest": "x", "price": 9.5})["result"] == {"paid": 9.5})
mp = make_mandate(human, agent.ident.id, svc2.ident.id, ["effacer"], 0.0, 60)
check("capacité déclarée sans montant (amount_field None) acceptée", call2("effacer", {"id": "7"})["result"] == {"deleted": "7"})
check("appel write sans mandat -> mandate_missing (message clair, pas 'signature')", raises(lambda: agent.call(u2_, mf2_, "effacer", {"id": "8"}), "mandate_missing"))
# bénéficiaire verrouillé par l'humain (bind)
mp = make_mandate(human, agent.ident.id, svc2.ident.id, ["payer"], 10.0, 60, bind={"dest": "FR76-FOURNISSEUR"})
check("adversarial : bind -> autre bénéficiaire refusé", raises(lambda: call2("payer", {"dest": "FR76-PIRATE", "price": 5}), "mandate_bind_mismatch"))
check("... et le mandat n'est PAS brûlé par ce refus", call2("payer", {"dest": "FR76-FOURNISSEUR", "price": 5})["result"] == {"paid": 5})
mp = make_mandate(human, agent.ident.id, svc2.ident.id, ["payer"], 10.0, 60, bind={"dest": "FR76-FOURNISSEUR"})
mp["body"]["bind"] = {"dest": "FR76-PIRATE"}
check("adversarial : bind modifié après signature -> signature invalide", raises(lambda: call2("payer", {"dest": "FR76-PIRATE", "price": 5}), "mandate_bad_signature"))

# --- v0.2 : mandat lié à la clé de l'agent
voleur = ZyonClient()
m9 = make_mandate(human, agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
check("mandat volé utilisé par un autre agent refusé",
      raises(lambda: voleur.call(url, mf, "buy", {"item": "casque", "amount": 5.0}, m9), "agent_not_mandate_holder"))
# le voleur annonce la clé publique du vrai agent mais ne peut pas signer la preuve
req = {"capability": "buy", "args": {"item": "casque", "amount": 5.0}, "mandate": m9,
       "agent_pub": agent.ident.pub, "pop": voleur.ident.sign({"nonce": m9["body"]["nonce"]})}
check("fausse preuve de possession refusée", raises(lambda: zyon._post(url + "/zyon/call", req), "agent_bad_pop"))
# preuve valide mais arguments modifiés en transit (montant changé)
pop = agent.ident.sign({"nonce": m9["body"]["nonce"], "capability": "buy", "args_hash": args_hash({"item": "casque", "amount": 5.0})})
req = {"capability": "buy", "args": {"item": "casque", "amount": 49.0}, "mandate": m9, "agent_pub": agent.ident.pub, "pop": pop}
check("arguments modifiés après signature refusés", raises(lambda: zyon._post(url + "/zyon/call", req), "agent_bad_pop"))
check("le mandat non consommé reste utilisable par son agent",
      agent.call(url, mf, "buy", {"item": "casque", "amount": 5.0}, m9)["result"]["charged"] == 5.0)

# --- v0.2 : révocation
m10 = make_mandate(human, agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
check("intrus ne peut pas révoquer", raises(lambda: revoke(url, intrus, shop.ident.id, m10["body"]["nonce"]), "issuer_untrusted"))
check("humain révoque son mandat", revoke(url, human, shop.ident.id, m10["body"]["nonce"])["revoked"] == m10["body"]["nonce"])
check("mandat révoqué refusé", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, m10), "mandate_revoked"))

# --- v0.2 : persistance (redémarrage du service)
import os, tempfile
d = tempfile.mkdtemp()
skey, spath = os.path.join(d, "svc.key"), os.path.join(d, "state.json")
s1 = ZyonService("Boutique", shop.caps, [human.id], Identity.load_or_create(skey), spath); u1 = s1.serve()
mf1 = agent.discover(u1)
m11 = make_mandate(human, agent.ident.id, mf1["id"], ["buy"], 50.0, 60)
m12 = make_mandate(human, agent.ident.id, mf1["id"], ["buy"], 50.0, 60)
agent.call(u1, mf1, "buy", {"item": "casque", "amount": 1.0}, m11)
revoke(u1, human, mf1["id"], m12["body"]["nonce"])
s1.httpd.shutdown(); s1.httpd.server_close()
s2 = ZyonService("Boutique", shop.caps, [human.id], Identity.load_or_create(skey), spath); u2 = s2.serve()
mf2 = agent.discover(u2, expect_id=mf1["id"])
check("après redémarrage : même identité de service", mf2["id"] == mf1["id"])
check("après redémarrage : rejeu toujours refusé", raises(lambda: agent.call(u2, mf2, "buy", {"item": "casque", "amount": 1.0}, m11), "mandate_replayed"))
check("après redémarrage : révocation conservée", raises(lambda: agent.call(u2, mf2, "buy", {"item": "casque", "amount": 1.0}, m12), "mandate_revoked"))
check("fichier de clé privée lisible par le seul propriétaire", private_ok(skey))
_ouvert = skey + ".ouvert"; open(_ouvert, "w").write("x")
if os.name != "nt": os.chmod(_ouvert, 0o644)
else: import subprocess as _sp; _sp.run(["icacls", _ouvert, "/grant", "*S-1-1-0:R"], check=True, capture_output=True)  # lisible par Tout le monde
check("adversarial : un fichier ordinaire (droits par défaut) est détecté comme NON protégé", not private_ok(_ouvert))
os.remove(_ouvert)

# --- robustesse
check("requête JSON invalide -> 400 propre", raises(lambda: zyon._post(url + "/zyon/call", ["pas", "un", "dict"]), "bad_request"))
check("gateway refuse file://", raises(lambda: gateway_fetch("file:///etc/passwd"), "gateway_bad_scheme"))

# --- v0.3 : post-quantique hybride (Ed25519 + ML-DSA-65)
check("manifeste annonce ed25519+ml-dsa-65", mf["alg"] == "ed25519+ml-dsa-65" and is_pq_key(mf["pub"]))
ed_sig, ml_sig = human.sign({"a": 1})[len(HYB):].split(".")
check("taille signature ML-DSA-65 = 3309 octets (FIPS 204)", len(unb64(ml_sig)) == 3309)
legacy_human = Identity(pq=False)
shop.trusted.add(legacy_human.id)
m13 = make_mandate(legacy_human, agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
check("dégradation : mandat signé en classique seul refusé", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, m13), "mandate_issuer_not_post_quantum"))
legacy_agent = ZyonClient(Identity(pq=False))
m14 = make_mandate(human, legacy_agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
check("dégradation : agent sans clé post-quantique refusé", raises(lambda: legacy_agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, m14), "agent_not_post_quantum"))
def forge(transform):
    m = make_mandate(human, agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
    m["sig"] = transform(m["sig"]); return m
ed_only = forge(lambda s: s[len(HYB):].split(".")[0])
check("signature amputée de sa moitié ML-DSA refusée", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, ed_only), "mandate_bad_signature"))
other = Identity()
bad_ml = forge(lambda s: s.split(".")[0] + "." + other.sign({"x": 1}).split(".")[1])
check("Ed25519 valide + ML-DSA faux refusé (casser l'un ne suffit pas)", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, bad_ml), "mandate_bad_signature"))
bad_ed = forge(lambda s: HYB + other.sign({"x": 1})[len(HYB):].split(".")[0] + "." + s.split(".")[1])
check("ML-DSA valide + Ed25519 faux refusé", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, bad_ed), "mandate_bad_signature"))
# un attaquant garde l'Ed25519 de l'humain mais y colle SA moitié ML-DSA : l'ID ne correspond plus
m15 = make_mandate(human, agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
frank = HYB + human.pub[len(HYB):].split(".")[0] + "." + other.pub.split(".")[1]
m15["body"]["iss_pub"] = frank
check("clé hybride bricolée (moitié ML-DSA substituée) refusée", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, m15), "mandate_bad_signature"))
legacy_shop = ZyonService("Vieille boutique", shop.caps, [human.id], Identity(pq=False), require_pq=False); lu = legacy_shop.serve()
check("le client refuse un service non post-quantique", raises(lambda: agent.discover(lu), "service_not_post_quantum"))
check("compatibilité v0.2 si on l'autorise explicitement", ZyonClient(require_pq=False).discover(lu)["alg"] == "ed25519")
import tempfile as _tf, os as _os
kp = _os.path.join(_tf.mkdtemp(), "old.key"); Identity(pq=False).save(kp)
check("ancienne clé v0.2 (Ed25519 seul) relue correctement", not Identity.load_or_create(kp).is_pq)

# --- v0.3 : journal de reçus chaîné (preuves d'exécution)
chain = []
for q in ("cas", "cl", "x"):
    agent.call(url, mf, "search", {"query": q}); chain.append(agent.last_signed_receipt)
check("3 reçus consécutifs forment une chaîne valide", verify_chain(mf["pub"], chain))
check("reçu supprimé au milieu détecté", not verify_chain(mf["pub"], [chain[0], chain[2]]))
altered = json.loads(json.dumps(chain)); altered[1]["receipt"]["result"] = ["falsifié"]
check("reçu réécrit détecté", not verify_chain(mf["pub"], altered))
head = agent.log_head(url, mf)
check("tête du journal signée = dernier reçu", head["head"] == receipt_hash(chain[-1]["receipt"]) and head["size"] == chain[-1]["receipt"]["seq"] + 1)
fork_rec = {**chain[-1]["receipt"], "result": ["autre version"]}
fork = {"receipt": fork_rec, "sig": shop.ident.sign(fork_rec)}   # le service signe deux versions du même numéro
check("double version (équivocation) prouvée", detect_equivocation(mf["pub"], chain[-1], fork))
check("pas de fausse alerte sur un même reçu", not detect_equivocation(mf["pub"], chain[-1], chain[-1]))
import threading as _th
before = len(shop.log)
ts = [_th.Thread(target=lambda: agent.call(url, mf, "search", {"query": "cas"})) for _ in range(20)]
[t.start() for t in ts]; [t.join() for t in ts]
check("20 appels simultanés : numéros uniques et chaîne intacte", len(shop.log) == before + 20 and verify_chain(mf["pub"], shop.log))
load_errs, before = [], len(shop.log)
def _hit():
    try: agent.call(url, mf, "search", {"query": "cas"})
    except Exception as e: load_errs.append(type(e).__name__)
ts = [_th.Thread(target=_hit) for _ in range(300)]
[t.start() for t in ts]; [t.join() for t in ts]
check(f"300 appels simultanés : aucune connexion perdue ({len(load_errs)} échec)", not load_errs and len(shop.log) == before + 300 and verify_chain(mf["pub"], shop.log))
d3 = _tf.mkdtemp(); k3, st3 = _os.path.join(d3, "s.key"), _os.path.join(d3, "st.json")
s3 = ZyonService("B", shop.caps, [human.id], Identity.load_or_create(k3), st3); u3 = s3.serve(); mf3 = agent.discover(u3)
agent.call(u3, mf3, "search", {"query": "cas"}); r_a = agent.last_signed_receipt
s3.httpd.shutdown(); s3.httpd.server_close()
s4 = ZyonService("B", shop.caps, [human.id], Identity.load_or_create(k3), st3); u4 = s4.serve(); mf4 = agent.discover(u4, expect_id=mf3["id"])
agent.call(u4, mf4, "search", {"query": "cas"}); r_b = agent.last_signed_receipt
check("après redémarrage : la chaîne continue sans trou", verify_chain(mf4["pub"], [r_a, r_b]))

# --- v0.4 ZYON Q : identité rotative à pré-rotation
import copy as _cp
def buy_with(ident, amount=1.0):
    m = make_mandate(ident, agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
    return agent.call(url, mf, "buy", {"item": "casque", "amount": amount}, m)
rot = RotatingIdentity()
shop.trusted.add(rot.id)
check("identité rotative zyonr: stable", rot.id.startswith("zyonr:") and verify_kel(rot.kel)[0] == rot.id)
check("KEL inconnu du service refusé", raises(lambda: buy_with(rot), "mandate_issuer_kel_unknown"))
publish_kel(url, rot)
check("après publication du KEL, mandat accepté", buy_with(rot)["result"]["charged"] == 1.0)
old_cur = _cp.copy(rot.cur); aid0 = rot.id
rot.rotate(); publish_kel(url, rot)
check("rotation : l'identité ne change pas", rot.id == aid0 and verify_kel(rot.kel)[0] == aid0)
m_old = make_mandate(old_cur, agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
m_old["body"]["iss"] = rot.id; m_old["sig"] = old_cur.sign(m_old["body"])
check("mandat signé avec l'ancienne clé refusé après rotation", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, m_old), "mandate_issuer_key_rotated_out"))
check("mandat signé avec la nouvelle clé accepté", buy_with(rot)["result"]["charged"] == 1.0)
# un voleur de la clé COURANTE tente de tourner vers SA clé : impossible sans la clé pré-engagée
thief_key = Identity()
forged = _cp.deepcopy(rot.kel)
body = {"t": "rot", "aid": rot.id, "s": len(forged), "p": event_hash(forged[-1]), "k": thief_key.pub, "n": key_digest(Identity().pub)}
forged.append({"body": body, "sig": rot.cur.sign(body)})
check("voleur de la clé courante ne peut pas prendre l'identité", raises(lambda: zyon._post(url + "/zyon/kel", {"kel": forged}), "kel_invalid"))
forged[-1] = {"body": body, "sig": thief_key.sign(body)}
check("même signé par sa propre clé : engagement non respecté", raises(lambda: zyon._post(url + "/zyon/kel", {"kel": forged}), "kel_invalid"))
tampered = _cp.deepcopy(rot.kel); tampered[1]["body"]["k"] = Identity().pub
check("KEL modifié refusé", raises(lambda: zyon._post(url + "/zyon/kel", {"kel": tampered}), "kel_invalid"))
check("KEL plus court (retour en arrière) refusé", raises(lambda: zyon._post(url + "/zyon/kel", {"kel": rot.kel[:1]}), "kel_stale"))
# fuite de la clé pré-engagée : deux histoires valides divergentes = preuve de compromission
twin = RotatingIdentity(_state={"cur": rot.cur.secret(), "nxt": rot.nxt.secret(), "kel": _cp.deepcopy(rot.kel)})
twin.rotate(); rot.rotate(); publish_kel(url, rot)
check("histoires divergentes détectées et conservées comme preuve",
      raises(lambda: publish_kel(url, twin), "kel_duplicity") and shop.duplicity and shop.duplicity[-1]["aid"] == rot.id)
# MIGRATION : identité née classique (aujourd'hui), passage au post-quantique sans changer d'ID
legacy_rot = RotatingIdentity(pq=False, next_pq=True)
shop.trusted.add(legacy_rot.id); publish_kel(url, legacy_rot)
check("identité classique refusée tant qu'elle n'a pas migré", raises(lambda: buy_with(legacy_rot), "mandate_issuer_not_post_quantum"))
lid = legacy_rot.id
legacy_rot.rotate(); publish_kel(url, legacy_rot)
check("migration classique -> hybride PQ : même ID, mandat accepté", legacy_rot.id == lid and legacy_rot.is_pq and buy_with(legacy_rot)["result"]["charged"] == 1.0)
# attaquant QUANTIQUE : il a cassé la clé classique d'origine (il en connaît le secret) mais pas le hash d'engagement
qbroken = RotatingIdentity(pq=False, next_pq=True); shop.trusted.add(qbroken.id); publish_kel(url, qbroken)
stolen_classical = qbroken.cur
attacker_new = Identity()
qbody = {"t": "rot", "aid": qbroken.id, "s": 1, "p": event_hash(qbroken.kel[0]), "k": attacker_new.pub, "n": key_digest(Identity().pub)}
qforged = qbroken.kel + [{"body": qbody, "sig": attacker_new.sign(qbody)}]
check("attaquant quantique ayant cassé la clé classique ne peut pas migrer à sa place",
      raises(lambda: zyon._post(url + "/zyon/kel", {"kel": qforged}), "kel_invalid"))
qbroken.rotate(); publish_kel(url, qbroken)
m_q = make_mandate(stolen_classical, agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
m_q["body"]["iss"] = qbroken.id; m_q["sig"] = stolen_classical.sign(m_q["body"])
check("après migration, la clé classique cassée est inutilisable", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, m_q), "mandate_issuer_key_rotated_out"))
m_r = make_mandate(rot, agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
check("révocation par une identité rotative", revoke(url, rot, shop.ident.id, m_r["body"]["nonce"])["revoked"] and raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, m_r), "mandate_revoked"))
rp = _os.path.join(_tf.mkdtemp(), "rot.json"); rot.save(rp); back = RotatingIdentity.load(rp)
check("identité rotative sauvegardée/relue (propriétaire seul)", back.id == rot.id and back.pub == rot.pub and private_ok(rp))
d5 = _tf.mkdtemp(); k5, st5 = _os.path.join(d5, "s.key"), _os.path.join(d5, "st.json")
s5 = ZyonService("C", shop.caps, [rot.id], Identity.load_or_create(k5), st5); u5 = s5.serve(); publish_kel(u5, rot)
s5.httpd.shutdown(); s5.httpd.server_close()
s6 = ZyonService("C", shop.caps, [rot.id], Identity.load_or_create(k5), st5); u6 = s6.serve(); mf6 = agent.discover(u6)
m6b = make_mandate(rot, agent.ident.id, mf6["id"], ["buy"], 50.0, 60)
check("après redémarrage : KEL conservé, mandat accepté", agent.call(u6, mf6, "buy", {"item": "casque", "amount": 1.0}, m6b)["result"]["charged"] == 1.0)

# --- identifiants à 256 bits (constat du labo : 156 bits = 2^78 face aux collisions et à Grover)
check("Zyon ID = SHA-256 complet (256 bits)", len(unb64(human.id[len("zyon:"):])) == 32)
check("identité rotative = SHA-256 complet (256 bits)", len(unb64(rot.id[len(ROT):])) == 32)
trunc = "zyon:" + human.id[len("zyon:"):][:26]           # ancien format tronqué
m16 = make_mandate(human, agent.ident.id, shop.ident.id, ["buy"], 50.0, 60)
m16["body"]["iss"] = trunc; m16["sig"] = human.sign(m16["body"])
check("ancien ID tronqué (156 bits) refusé", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}, m16), "mandate_issuer_id_mismatch"))

# --- GATEWAY (site HTTP classique, aucun support Zyon)
class Legacy(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
        self.wfile.write(b"<html><title>Vieux site</title><script>x=1</script><body><h1>Bonjour</h1><a href='/p2'>suite</a></body></html>")
lg = ThreadingHTTPServer(("127.0.0.1", 0), Legacy); threading.Thread(target=lg.serve_forever, daemon=True).start()
doc = gateway_fetch(f"http://127.0.0.1:{lg.server_address[1]}/")
check("gateway: page HTTP -> doc structuré, marqué non vérifié",
      doc["title"] == "Vieux site" and doc["text"] == "Bonjour suite" and doc["links"] == ["/p2"] and doc["verified"] is False)

# --- aide en ligne : ne crée aucune clé (piège signalé par un testeur)
import subprocess, sys, os, tempfile
import zyon as _z
hd = tempfile.mkdtemp(); env = dict(os.environ, PYTHONPATH=os.path.dirname(os.path.abspath(_z.__file__)))
aides = [subprocess.run([sys.executable, "-m", mod, "--help"], cwd=hd, env=env, capture_output=True, text=True, timeout=60)
         for mod in ("zyon_wallet", "zyon_mcp")]
check("« --help » affiche l'aide et ne crée aucun fichier de clé",
      all(p.returncode == 0 for p in aides) and "zyon-wallet issue" in aides[0].stdout
      and "zyon-mcp" in aides[1].stdout and os.listdir(hd) == [])

# --- PERFORMANCE
t = time.time()
for _ in range(200): agent.call(url, mf, "search", {"query": "cas"})
dt = (time.time() - t) / 200 * 1000
check(f"perf: {dt:.1f} ms / appel signé+vérifié (local)", dt < 50)

print(f"\n{PASS} OK / {FAIL} ECHEC")
raise SystemExit(FAIL)
