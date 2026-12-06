"""ZYON v0.2 - prototype. Couche "agent-native" au-dessus de HTTP.

  1. Zyon ID      : identité auto-certifiée = hash de la clé publique (pas de domaine/CA)
  2. Discovery    : /.well-known/zyon.json, manifeste signé
  3. Mandate      : délégation signée humain -> UNE clé d'agent précise (portée, plafond, expiration, usage unique)
  4. PoP          : à chaque appel, l'agent prouve qu'il détient la clé nommée dans le mandat
  5. Revocation   : l'humain peut annuler un mandat avant usage (POST /zyon/revoke, signé)
  6. Receipt      : preuve signée de ce que le service a exécuté
  7. Gateway      : page HTTP classique -> document structuré, marqué NON vérifié
v0.2 : nonces et révocations persistés sur disque (survivent au redémarrage).
"""
import base64, hashlib, json, os, secrets, threading, time, urllib.request
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

CLOCK_SKEW_S = 60   # tolérance d'horloge entre machines


# ---------- primitives ----------
def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")

def unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def args_hash(args) -> str:
    return hashlib.sha256(canon(args)).hexdigest()

class Identity:
    def __init__(self, sk: Ed25519PrivateKey = None):
        self._sk = sk or Ed25519PrivateKey.generate()
        self.pub = b64(self._sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        self.id = zyon_id(self.pub)

    def sign(self, obj) -> str:
        return b64(self._sk.sign(canon(obj)))

    def save(self, path):
        raw = self._sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                     serialization.NoEncryption())
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)   # lisible par le seul propriétaire
        with os.fdopen(fd, "w") as f: f.write(b64(raw))

    @classmethod
    def load_or_create(cls, path):
        if os.path.exists(path):
            with open(path) as f:
                return cls(Ed25519PrivateKey.from_private_bytes(unb64(f.read().strip())))
        i = cls(); i.save(path); return i

def zyon_id(pub_b64: str) -> str:
    return "zyon:" + b64(hashlib.sha256(unb64(pub_b64)).digest())[:26]

def verify(pub_b64: str, obj, sig_b64: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(unb64(pub_b64)).verify(unb64(sig_b64), canon(obj))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False

class ZyonError(Exception):
    pass


# ---------- mandat (humain -> clé d'agent) ----------
def make_mandate(user: Identity, agent_id: str, service_id: str, scope, max_amount: float, ttl_s: int):
    body = {"v": 2, "iss": user.id, "iss_pub": user.pub, "sub": agent_id, "aud": service_id,
            "scope": sorted(scope), "max_amount": float(max_amount),
            "iat": time.time(), "exp": time.time() + ttl_s, "nonce": secrets.token_urlsafe(16)}
    return {"body": body, "sig": user.sign(body)}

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
class ZyonService:
    """capabilities: {nom: {"fn": callable, "risk": "read"|"write", "description": str}}"""
    def __init__(self, name, capabilities, trusted_users, identity=None, state_path=None):
        self.ident = identity or Identity()
        self.name, self.caps, self.trusted = name, capabilities, set(trusted_users)
        self.state = State(state_path)

    def manifest(self):
        body = {"zyon": "0.2", "id": self.ident.id, "pub": self.ident.pub, "name": self.name,
                "capabilities": [{"name": n, "risk": c["risk"], "description": c["description"]}
                                 for n, c in self.caps.items()]}
        return {"body": body, "sig": self.ident.sign(body)}

    def _check_issuer(self, b, sig):
        if not isinstance(b, dict) or not verify(b.get("iss_pub", ""), b, sig): raise ZyonError("bad_signature")
        if zyon_id(b["iss_pub"]) != b.get("iss"):                              raise ZyonError("issuer_id_mismatch")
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
        if c["risk"] == "write":                                   # lecture libre, écriture sous mandat
            m = req.get("mandate") or {}; b = m.get("body") or {}
            try: self._check_issuer(b, m.get("sig", ""))
            except ZyonError as e: raise ZyonError("mandate_" + str(e))
            now = time.time()
            if b["exp"] + CLOCK_SKEW_S < now:                      raise ZyonError("mandate_expired")
            if cap not in b["scope"]:                              raise ZyonError("mandate_scope")
            if float(args.get("amount", 0)) > b["max_amount"]:     raise ZyonError("mandate_amount_exceeded")
            # preuve de possession : l'appelant détient la clé nommée dans le mandat (sub)
            pop, agent_pub = req.get("pop", ""), req.get("agent_pub", "")
            if not agent_pub or zyon_id(agent_pub) != b["sub"]:    raise ZyonError("agent_not_mandate_holder")
            pop_body = {"nonce": b["nonce"], "capability": cap, "args_hash": args_hash(args)}
            if not verify(agent_pub, pop_body, pop):               raise ZyonError("agent_bad_pop")
            self.state.consume(b["nonce"], b["exp"])
        result = c["fn"](**args)
        rec = {"service": self.ident.id, "capability": cap, "args_hash": args_hash(args),
               "result": result, "ts": time.time()}
        return {"receipt": rec, "sig": self.ident.sign(rec)}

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
                else: self._send(404, {"error": "not_found"})
            def do_POST(self):
                route = {"/zyon/call": svc.handle_call, "/zyon/revoke": svc.handle_revoke}.get(self.path)
                if not route: return self._send(404, {"error": "not_found"})
                try:
                    n = int(self.headers.get("Content-Length", 0))
                    if n > 1_000_000: return self._send(413, {"error": "too_large"})
                    self._send(200, route(json.loads(self.rfile.read(n))))
                except ZyonError as e: self._send(403, {"error": str(e)})
                except Exception as e: self._send(400, {"error": "bad_request", "detail": type(e).__name__})
        self.httpd = ThreadingHTTPServer((host, port), H)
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
    def __init__(self, identity=None):
        self.ident = identity or Identity()

    def discover(self, base_url, expect_id=None):
        with urllib.request.urlopen(base_url + "/.well-known/zyon.json", timeout=5) as r:
            m = json.load(r)
        b = m["body"]
        if not verify(b["pub"], b, m["sig"]):  raise ZyonError("manifest_bad_signature")
        if zyon_id(b["pub"]) != b["id"]:       raise ZyonError("manifest_id_mismatch")
        if expect_id and b["id"] != expect_id: raise ZyonError("service_id_unexpected")  # anti-usurpation
        return b

    def call(self, base_url, manifest, capability, args, mandate=None):
        req = {"capability": capability, "args": args, "mandate": mandate or {}}
        if mandate:
            req["agent_pub"] = self.ident.pub
            req["pop"] = self.ident.sign({"nonce": mandate["body"]["nonce"], "capability": capability,
                                          "args_hash": args_hash(args)})
        out = _post(base_url + "/zyon/call", req)
        rec = out["receipt"]
        if not verify(manifest["pub"], rec, out["sig"]):  raise ZyonError("receipt_bad_signature")
        if rec["args_hash"] != args_hash(args):           raise ZyonError("receipt_args_mismatch")
        if rec["service"] != manifest["id"]:              raise ZyonError("receipt_wrong_service")
        return rec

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
