"""Tests de l'horodatage prouvé par témoins (zyon_ap2 + zyon_transparence)."""
import json, sys
from zyon import Identity, ZyonError
from zyon_ap2 import attest, attestation_entry, proven_attestation_time
from zyon_transparence import TransparencyLog, Witness, proven_time

PASS = FAIL = 0
def check(name, cond):
    global PASS, FAIL
    PASS += bool(cond); FAIL += (not cond)
    print(("OK   " if cond else "ECHEC"), name)
def raises(fn, code):
    try: fn()
    except ZyonError as e: return str(e) == code
    return False

AN_2026, AN_2035 = 1_798_000_000.0, 2_082_000_000.0        # environ 2026 et 2035
horloge = lambda t: (lambda: t)

attesteur, teneur = Identity(), Identity()
w1, w2, w3 = (Witness(Identity(), horloge(AN_2026 + i)) for i in (10, 20, 30))
confiance = [w.ident.id for w in (w1, w2, w3)]

jeton = "eyJhbGciOiJFUzI1NiJ9.mandat.sig"
att = attest(attesteur, jeton, "cart_mandate")
log = TransparencyLog(teneur)
i = log.add(attestation_entry(att)); sth = log.head()
cos = [w.cosign(sth) for w in (w1, w2, w3)]
r = proven_attestation_time(att, jeton, i, sth, log.prove_inclusion(i), cos, confiance, k=2)
check("heure prouvée = 2e plus petite heure de témoin (k=2)", r["not_later_than"] == AN_2026 + 20)

# l'attesteur antidate de 10 ans : l'heure prouvée ne bouge pas
faux = json.loads(json.dumps(att)); faux["body"]["ts"] = AN_2026 - 10 * 365 * 86400
faux["sig"] = attesteur.sign(faux["body"])
log2 = TransparencyLog(teneur); j = log2.add(attestation_entry(faux)); s2 = log2.head()
c2 = [w.cosign(s2) for w in (Witness(w1.ident, horloge(AN_2026 + 10)), Witness(w2.ident, horloge(AN_2026 + 20)))]
r2 = proven_attestation_time(faux, jeton, j, s2, log2.prove_inclusion(j), c2, confiance)
check("adversarial : attesteur qui antidate -> l'heure prouvée reste celle des témoins", r2["not_later_than"] == AN_2026 + 20)

# « harvest now, forge later » : un faussaire en 2035 forge un jeton et veut le dater de 2026
forge = "eyJhbGciOiJFUzI1NiJ9.FORGE.sig"
fatt = attest(attesteur, forge, "cart_mandate"); fatt["body"]["ts"] = AN_2026; fatt["sig"] = attesteur.sign(fatt["body"])
log3 = TransparencyLog(teneur); k3 = log3.add(attestation_entry(fatt)); s3 = log3.head()
c3 = [Witness(w.ident, horloge(AN_2035)).cosign(s3) for w in (w1, w2)]
r3 = proven_attestation_time(fatt, forge, k3, s3, log3.prove_inclusion(k3), c3, confiance)
check("adversarial : jeton forgé en 2035 -> prouvé seulement « au plus tard 2035 »", r3["not_later_than"] == AN_2035)

# un témoin menteur seul ne fait pas reculer l'heure
menteur = Witness(w3.ident, horloge(AN_2026 - 999_999))
c4 = [menteur.cosign(s3)] + c3
check("adversarial : 1 témoin menteur (antidate) ne suffit pas avec k=2", proven_attestation_time(fatt, forge, k3, s3, log3.prove_inclusion(k3), c4, confiance)["not_later_than"] == AN_2035)
check("adversarial : le même témoin compté deux fois ne compte qu'une fois",
      raises(lambda: proven_time(attestation_entry(att), i, sth, log.prove_inclusion(i), [cos[0], cos[0]], confiance, 2), "not_enough_witnesses"))
inconnu = Witness(Identity(), horloge(AN_2026))
check("adversarial : témoin hors de la liste de confiance ignoré",
      raises(lambda: proven_time(attestation_entry(att), i, sth, log.prove_inclusion(i), [cos[0], inconnu.cosign(sth)], confiance, 2), "not_enough_witnesses"))
check("adversarial : cosignature d'une autre tête ignorée",
      raises(lambda: proven_time(attestation_entry(att), i, sth, log.prove_inclusion(i), [cos[0]] + c3, confiance, 2), "not_enough_witnesses"))
cfalse = json.loads(json.dumps(cos[1])); cfalse["cosignature"]["ts"] = AN_2026 - 5
check("adversarial : heure de cosignature modifiée -> cosignature ignorée",
      raises(lambda: proven_time(attestation_entry(att), i, sth, log.prove_inclusion(i), [cos[0], cfalse], confiance, 2), "not_enough_witnesses"))
check("adversarial : entrée absente du journal -> not_included",
      raises(lambda: proven_attestation_time(faux, jeton, i, sth, log.prove_inclusion(i), cos, confiance), "not_included"))
check("adversarial : autre jeton que celui attesté -> refus",
      raises(lambda: proven_attestation_time(att, forge, i, sth, log.prove_inclusion(i), cos, confiance), "attestation_invalid"))
check("aucune heure renvoyée sans assez de témoins (k=3 avec 2)",
      raises(lambda: proven_time(attestation_entry(att), i, sth, log.prove_inclusion(i), cos[:2], confiance, 3), "not_enough_witnesses"))
tard = attest(attesteur, jeton, "cart_mandate"); tard["body"]["ts"] = AN_2035; tard["sig"] = attesteur.sign(tard["body"])
log5 = TransparencyLog(teneur); k5 = log5.add(attestation_entry(tard)); s5 = log5.head()
r5 = proven_attestation_time(tard, jeton, k5, s5, log5.prove_inclusion(k5), [w.cosign(s5) for w in (Witness(w1.ident, horloge(AN_2026)), Witness(w2.ident, horloge(AN_2026)))], confiance)
check("incohérence signalée : heure déclarée postérieure à l'heure prouvée", r5["declared_consistent"] is False)
check("cas normal : heure déclarée cohérente", r["declared_consistent"] is True)

print(f"\n{PASS} OK / {FAIL} ECHEC"); sys.exit(1 if FAIL else 0)
