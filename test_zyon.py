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
