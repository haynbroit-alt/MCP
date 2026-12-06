"""Tests de zyon_ap2 : contre-signature post-quantique de jetons AP2 (ES256) et journal chaîné."""
import base64, json, os, tempfile, sys
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from zyon import Identity, ZyonError
from zyon_ap2 import attest, verify_attestation, AttestationLedger, verify_ledger, token_digest

PASS = FAIL = 0
def check(name, cond):
    global PASS, FAIL
    PASS += bool(cond); FAIL += (not cond)
    print(("OK   " if cond else "ECHEC"), name)
def raises(fn, code):
    try: fn()
    except ZyonError as e: return str(e) == code
    return False

def b64(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def es256_jwt(payload):
    """Faux mandat AP2 au même format (JWT ES256 / P-256) que le SDK AP2 ; signé pour de vrai."""
    k = ec.generate_private_key(ec.SECP256R1())
    head = b64(json.dumps({"alg": "ES256", "typ": "kb+sd-jwt"}).encode()) + "." + b64(json.dumps(payload).encode())
    return head + "." + b64(k.sign(head.encode(), ec.ECDSA(hashes.SHA256())))

cart = es256_jwt({"type": "cart_mandate", "merchant": "boutique", "total": {"currency": "EUR", "value": 42.0}})
pay = es256_jwt({"type": "payment_mandate", "cart_hash": token_digest(cart)})
tiers = Identity()                                  # attesteur (ex. le service Zyon hébergé)

a = attest(tiers, cart, "cart_mandate", {"order": "C-1"})
check("attestation hybride valide pour le jeton exact", verify_attestation(a, cart))
check("algorithme d'origine noté (ES256)", a["body"]["token_alg"] == "ES256")
check("le jeton lui-même n'est PAS stocké (seulement son empreinte)", cart not in json.dumps(a))
check("adversarial : jeton AP2 modifié d'un caractère -> refus", not verify_attestation(a, cart[:-1] + ("A" if cart[-1] != "A" else "B")))
check("adversarial : autre jeton AP2 valide -> refus", not verify_attestation(a, pay))
t = json.loads(json.dumps(a)); t["body"]["kind"] = "payment_mandate"
check("adversarial : type d'attestation changé -> refus", not verify_attestation(t, cart))
t = json.loads(json.dumps(a)); t["body"]["ts"] -= 86400 * 365
check("adversarial : date antidatée -> refus", not verify_attestation(t, cart))
autre = Identity(); t = json.loads(json.dumps(a)); t["body"]["attester_pub"] = autre.pub; t["body"]["attester"] = autre.id
check("adversarial : attesteur usurpé (clé publique remplacée) -> refus", not verify_attestation(t, cart))
classique = Identity(pq=False)
check("adversarial : attesteur classique seul refusé à la création", raises(lambda: attest(classique, cart, "cart_mandate"), "attester_not_post_quantum"))
check("type inconnu refusé", raises(lambda: attest(tiers, cart, "n_importe_quoi"), "ap2_kind_unknown"))
check("jeton vide refusé", raises(lambda: attest(tiers, "", "cart_mandate"), "ap2_token_invalid"))
check("attestation illisible -> False, pas d'exception", verify_attestation({"x": 1}, cart) is False and verify_attestation(None, cart) is False)

# --- journal chaîné, persistant
d = tempfile.mkdtemp(); path = os.path.join(d, "ap2_ledger.jsonl")
teneur = Identity()
L = AttestationLedger(teneur, path)
for tok, kind in ((cart, "cart_mandate"), (pay, "payment_mandate"), (es256_jwt({"type": "receipt"}), "payment_receipt")):
    L.append(attest(tiers, tok, kind))
check("journal : 3 entrées, chaîne valide", len(L.entries) == 3 and verify_ledger(L.entries, teneur.pub))
check("journal : retrouve l'attestation d'un jeton", len(L.find(cart)) == 1 and L.find(cart)[0]["entry"]["seq"] == 0)
L2 = AttestationLedger(teneur, path)
check("journal : rechargé depuis le disque, identique", L2.entries == L.entries)
if os.name != "nt": check("journal : fichier privé (600)", oct(os.stat(path).st_mode & 0o777) == "0o600")
h = L.head()
check("tête signée : taille et racine", h["head"]["size"] == 3 and len(h["head"]["root"]) == 64)

E = json.loads(json.dumps(L.entries))
check("adversarial : entrée supprimée au milieu -> chaîne cassée", not verify_ledger(E[:1] + E[2:], teneur.pub))
check("adversarial : entrées réordonnées -> chaîne cassée", not verify_ledger([E[1], E[0], E[2]], teneur.pub))
E2 = json.loads(json.dumps(E)); E2[1]["entry"]["attestation"]["body"]["digest"] = token_digest("faux")
check("adversarial : empreinte réécrite dans le journal -> refus", not verify_ledger(E2, teneur.pub))
check("adversarial : journal présenté avec une autre clé de teneur -> refus", not verify_ledger(E, Identity().pub))
check("troncature de la fin détectable via la tête signée", verify_ledger(E[:2], teneur.pub) and h["head"]["size"] != len(E[:2]))
with open(path, "a") as f: f.write(json.dumps(E2[1]) + "\n")
check("adversarial : fichier du journal falsifié -> rechargement refusé", raises(lambda: AttestationLedger(teneur, path), "ledger_corrupted"))
# journal en ajout seul : le fichier grandit d'une ligne, il n'est pas réécrit
d2 = tempfile.mkdtemp(); p2 = os.path.join(d2, "j.jsonl"); J = AttestationLedger(teneur, p2)
J.append(attest(tiers, cart, "cart_mandate")); avant = open(p2).read()
J.append(attest(tiers, pay, "payment_mandate"))
check("journal : ajout en fin de fichier (début du fichier inchangé)", open(p2).read().startswith(avant) and len(AttestationLedger(teneur, p2).entries) == 2)
if os.name != "nt": check("journal : fichier toujours privé (600) après ajouts", oct(os.stat(p2).st_mode & 0o777) == "0o600")
with open(p2, "a") as f: f.write('{"entry": {"seq": 2, "pre')
check("adversarial : dernière ligne coupée (panne) -> refus explicite, pas de plantage", raises(lambda: AttestationLedger(teneur, p2), "ledger_corrupted"))
fausse = json.loads(json.dumps(a)); fausse["sig"] = a["sig"][:-4] + "AAAA"
check("adversarial : attestation invalide refusée à l'entrée du journal", raises(lambda: AttestationLedger(teneur).append(fausse), "attestation_invalid"))

print(f"\n{PASS} OK / {FAIL} ECHEC"); sys.exit(1 if FAIL else 0)
