"""Portefeuille de l'HUMAIN (jamais exposé au LLM).
  zyon-wallet id                                   -> ton Zyon ID (à donner au service)
  zyon-wallet issue URL AGENT_ID CAPACITES PLAFOND DUREE_S NOM [champ=valeur ...]
      ex. zyon-wallet issue http://127.0.0.1:8000 zyon:abc buy 50 3600 m1
      -> mandat m1 : l'agent zyon:abc peut appeler UNE fois la capacité « buy »
         (plusieurs : buy,refund), pour 50 maximum, pendant 3600 s.
      ex. ... pay_invoice 100 3600 f42 dest=FR7612345 invoice=F-42
      -> en plus, l'agent ne peut payer QUE ce bénéficiaire et cette facture.
  zyon-wallet zml FICHIER NOM                      -> signe le mandat écrit en langage ZML dans FICHIER
  zyon-wallet show NOM                             -> relit le mandat SIGNÉ en ZML (signature vérifiée)
  zyon-wallet list
  zyon-wallet revoke URL m1                        -> annule m1 chez le service
"""
import json, os, sys
from zyon import Identity, ZyonClient, make_mandate, revoke, _write_private

KEY = os.environ.get("ZYON_HUMAN_KEY", "human.key")
WALLET = os.environ.get("ZYON_WALLET", "wallet.json")

def load():
    return json.load(open(WALLET)) if os.path.exists(WALLET) else {}

def save(w):
    _write_private(WALLET, json.dumps(w, indent=1))   # mode 600 (POSIX) ou ACL propriétaire seul (Windows)

def main(a):
    if not a or a[0] in ("-h", "--help", "help"):
        print(__doc__); return 0 if a else 1            # l'aide ne crée aucune clé
    me = Identity.load_or_create(KEY)
    if a[:1] == ["id"]:
        print(me.id)
    elif a[:1] == ["issue"] and len(a) >= 7 and all("=" in x for x in a[7:]):
        url, agent_id, scope, max_amount, ttl, mid = a[1:7]
        bind = dict(x.split("=", 1) for x in a[7:]) or None
        svc = ZyonClient().discover(url)
        w = load(); w[mid] = make_mandate(me, agent_id, svc["id"], scope.split(","), float(max_amount), int(ttl), bind); save(w)
        lock = f", verrouillé sur {bind}" if bind else ""
        print(f"mandat {mid} : {scope} <= {max_amount} (un seul appel) pour {agent_id} chez {svc['name']} ({svc['id']}){lock}")
    elif a[:1] == ["zml"] and len(a) == 3:
        from zyon_langage import compile_mandate, explain
        with open(a[1], encoding="utf-8") as f: m = compile_mandate(f.read(), me)
        w = load(); w[a[2]] = m; save(w)
        print(f"mandat {a[2]} signé. Voici exactement ce que tu as signé :\n" + explain(m))
    elif a[:1] == ["show"] and len(a) == 2:
        from zyon_langage import explain
        w = load()
        if a[1] not in w: print("mandat inconnu"); return 1
        print(explain(w[a[1]]))
    elif a[:1] == ["list"]:
        for mid, m in load().items():
            b = m["body"]; print(mid, b["scope"], "<=", b["max_amount"], "->", b["sub"], b.get("bind", ""))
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
