"""Portefeuille de l'HUMAIN (jamais exposé au LLM).
  python3 zyon_wallet.py id                                   -> ton Zyon ID (à donner au service)
  python3 zyon_wallet.py issue URL AGENT_ID buy 50 3600 m1    -> délivre le mandat m1 (50 €, 1 h)
  python3 zyon_wallet.py list
  python3 zyon_wallet.py revoke URL m1                        -> annule m1 chez le service
"""
import json, os, sys
from zyon import Identity, ZyonClient, make_mandate, revoke

KEY = os.environ.get("ZYON_HUMAN_KEY", "human.key")
WALLET = os.environ.get("ZYON_WALLET", "wallet.json")

def load():
    return json.load(open(WALLET)) if os.path.exists(WALLET) else {}

def save(w):
    fd = os.open(WALLET, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f: json.dump(w, f, indent=1)

def main(a):
    me = Identity.load_or_create(KEY)
    if a[:1] == ["id"]:
        print(me.id)
    elif a[:1] == ["issue"] and len(a) == 7:
        url, agent_id, scope, max_amount, ttl, mid = a[1:]
        svc = ZyonClient().discover(url)
        w = load(); w[mid] = make_mandate(me, agent_id, svc["id"], scope.split(","), float(max_amount), int(ttl)); save(w)
        print(f"mandat {mid} : {scope} <= {max_amount} € pour {agent_id} chez {svc['name']} ({svc['id']})")
    elif a[:1] == ["list"]:
        for mid, m in load().items():
            b = m["body"]; print(mid, b["scope"], b["max_amount"], "€ ->", b["sub"])
    elif a[:1] == ["revoke"] and len(a) == 3:
        w = load(); m = w[a[2]]
        print(revoke(a[1], me, m["body"]["aud"], m["body"]["nonce"]))
        del w[a[2]]; save(w)
    else:
        print(__doc__); return 1
    return 0

def cli():
    sys.exit(main(sys.argv[1:]))

if __name__ == "__main__":
    cli()
