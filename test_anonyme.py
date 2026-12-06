"""Tests de l'expérience « pseudonymes par service » (zyon_anonyme)."""
import json, os, sys, tempfile
from zyon import Identity, ZyonService, ZyonClient, ZyonError, make_mandate, verify
from zyon_anonyme import MasterSecret, link_proof, verify_link

PASS = FAIL = 0
def check(name, cond):
    global PASS, FAIL
    PASS += bool(cond); FAIL += (not cond)
    print(("OK   " if cond else "ECHEC"), name)
def code(fn):
    try: fn(); return None
    except ZyonError as e: return str(e)

maitre = MasterSecret()
def achat(item, amount): return {"ok": item}
caps = {"buy": {"fn": achat, "risk": "write", "description": "achat"}}
boutique_a = ZyonService("A", caps, []); boutique_b = ZyonService("B", caps, [])
ida, idb = boutique_a.ident.id, boutique_b.ident.id
pa, pb = maitre.pseudonym(ida), maitre.pseudonym(idb)
boutique_a.trusted.add(pa.id); boutique_b.trusted.add(pb.id)
ua, ub = boutique_a.serve(), boutique_b.serve()

check("un ID différent chez chaque service", pa.id != pb.id and pa.pub != pb.pub)
check("aucune moitié de clé partagée (Ed25519 ni ML-DSA)",
      pa.pub[5:].split(".")[0] != pb.pub[5:].split(".")[0] and pa.pub.split(".")[1] != pb.pub.split(".")[1])
check("déterministe : même service -> même clé, rien à stocker", maitre.pseudonym(ida).id == pa.id)
check("un autre secret maître -> d'autres pseudonymes", MasterSecret().pseudonym(ida).id != pa.id)
check("séparation des niveaux : 65, 87 et CNSA donnent trois clés sans lien",
      len({maitre.pseudonym(ida, l).id for l in (65, 87, "cnsa")}) == 3 and maitre.pseudonym(ida, "cnsa").pub.startswith("cnsa2:"))
check("pseudonyme = vraie identité hybride (signe et vérifie)", verify(pa.pub, {"x": 1}, pa.sign({"x": 1})) and pa.pub.startswith("hyb1:"))

agent = ZyonClient(); mfa, mfb = agent.discover(ua), agent.discover(ub)
m = make_mandate(pa, agent.ident.id, mfa["id"], ["buy"], 10, 60)
check("protocole inchangé : un mandat signé par le pseudonyme est accepté", agent.call(ua, mfa, "buy", {"item": "x", "amount": 5}, m)["result"] == {"ok": "x"})
m = make_mandate(pa, agent.ident.id, mfb["id"], ["buy"], 10, 60)
check("adversarial : le pseudonyme de A n'est pas reconnu chez B", code(lambda: agent.call(ub, mfb, "buy", {"item": "x", "amount": 5}, m)) == "mandate_issuer_untrusted")

# sauvegarde
d = tempfile.mkdtemp(); p = os.path.join(d, "maitre.key")
m1 = MasterSecret.load_or_create(p); m2 = MasterSecret.load_or_create(p)
check("secret maître sauvegardé (mode 600) et rechargé à l'identique",
      m1.pseudonym(ida).id == m2.pseudonym(ida).id and (os.name == "nt" or oct(os.stat(p).st_mode)[-3:] == "600"))
check("adversarial : secret maître de mauvaise taille refusé", code(lambda: MasterSecret(b"court")) == "pseudo_maitre_invalide")
check("adversarial : service vide refusé", code(lambda: maitre.pseudonym("")) == "pseudo_service_invalide")
check("adversarial : niveau inconnu refusé", code(lambda: maitre.pseudonym(ida, 99)) == "pq_level_unknown")

# preuve de lien volontaire (litige)
lp = link_proof(maitre, ida, idb, purpose="litige commande 42")
check("preuve de lien : les deux pseudonymes ont signé", verify_link(lp, pa.id, pb.id))
check("la preuve ne révèle que ces deux pseudonymes", set(lp["body"]) == {"type", "v", "a", "a_pub", "b", "b_pub", "purpose", "ts", "nonce"})
autre = MasterSecret()
faux = link_proof(autre, ida, idb); faux["body"]["a"], faux["body"]["a_pub"] = pa.id, pa.pub
check("adversarial : se faire passer pour le pseudonyme d'un autre -> refus", not verify_link(faux))
moitie = json.loads(json.dumps(lp)); moitie["sig_b"] = moitie["sig_a"]
check("adversarial : une seule des deux signatures -> refus", not verify_link(moitie))
change = json.loads(json.dumps(lp)); change["body"]["purpose"] = "autre chose"
check("adversarial : déclaration modifiée après signature -> refus", not verify_link(change))
tiers = Identity()
check("adversarial : preuve valide mais pour d'autres ID que ceux attendus -> refus", not verify_link(lp, pa.id, tiers.id))
check("adversarial : lier un service à lui-même refusé", code(lambda: link_proof(maitre, ida, ida)) == "pseudo_lien_identique")
check("adversarial : objet quelconque -> refus", not verify_link({"body": 1}) and not verify_link(None))

print(f"\n{PASS} OK / {FAIL} ECHEC"); sys.exit(1 if FAIL else 0)
