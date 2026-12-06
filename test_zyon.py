import json, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from zyon import *

PASS = FAIL = 0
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
check("achat sans mandat refusé", raises(lambda: agent.call(url, mf, "buy", {"item": "casque", "amount": 1.0}), "mandate_bad_signature"))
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
check("fichier de clé privée en mode 600", oct(os.stat(skey).st_mode & 0o777) == "0o600")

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
d3 = _tf.mkdtemp(); k3, st3 = _os.path.join(d3, "s.key"), _os.path.join(d3, "st.json")
s3 = ZyonService("B", shop.caps, [human.id], Identity.load_or_create(k3), st3); u3 = s3.serve(); mf3 = agent.discover(u3)
agent.call(u3, mf3, "search", {"query": "cas"}); r_a = agent.last_signed_receipt
s3.httpd.shutdown(); s3.httpd.server_close()
s4 = ZyonService("B", shop.caps, [human.id], Identity.load_or_create(k3), st3); u4 = s4.serve(); mf4 = agent.discover(u4, expect_id=mf3["id"])
agent.call(u4, mf4, "search", {"query": "cas"}); r_b = agent.last_signed_receipt
check("après redémarrage : la chaîne continue sans trou", verify_chain(mf4["pub"], [r_a, r_b]))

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

# --- PERFORMANCE
t = time.time()
for _ in range(200): agent.call(url, mf, "search", {"query": "cas"})
dt = (time.time() - t) / 200 * 1000
check(f"perf: {dt:.1f} ms / appel signé+vérifié (local)", dt < 50)

print(f"\n{PASS} OK / {FAIL} ECHEC")
raise SystemExit(FAIL)
