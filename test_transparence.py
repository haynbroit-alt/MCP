"""Tests du journal de transparence EXPÉRIMENTAL (zyon_transparence)."""
import json, sys
from zyon import Identity, ZyonError
from zyon_transparence import (leaf_hash, mth, inclusion_path, verify_inclusion, consistency_proof,
    verify_consistency, evidence, TransparencyLog, verify_head, check_inclusion, Witness,
    equivocation_proof, verify_cosignature)

PASS = FAIL = 0
def check(name, cond):
    global PASS, FAIL
    PASS += bool(cond); FAIL += (not cond)
    print(("OK   " if cond else "ECHEC"), name)
def raises(fn, code):
    try: fn()
    except ZyonError as e: return str(e) == code
    return False

# --- arbre de Merkle : vérification exhaustive jusqu'à 33 feuilles
L = [leaf_hash(bytes([i])) for i in range(33)]
inc_ok = inc_bad = cons_ok = cons_bad = True
for n in range(1, 34):
    root = mth(L[:n])
    for m in range(n):
        p = inclusion_path(m, L[:n])
        inc_ok &= verify_inclusion(m, n, L[m], p, root)
        inc_bad &= not verify_inclusion(m, n, L[(m + 1) % 33], p, root)
        if p: inc_bad &= not verify_inclusion(m, n, L[m], p[:-1], root)
    for m in range(1, n + 1):
        pr = consistency_proof(m, L[:n])
        cons_ok &= verify_consistency(m, n, mth(L[:m]), root, pr)
        if m < n:
            cons_bad &= not verify_consistency(m, n, mth(L[1:m + 1]), root, pr)   # autre histoire
check("inclusion : toutes les preuves valides (1 à 33 feuilles)", inc_ok)
check("adversarial : inclusion d'une autre feuille ou chemin tronqué refusée", inc_bad)
check("cohérence : toutes les preuves valides (1 à 33 feuilles)", cons_ok)
check("adversarial : ancienne tête réécrite -> cohérence refusée", cons_bad)
check("RFC 6962 : racine vide = SHA-256 de rien", mth([]).hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

# --- journal multi-protocoles
op, t1, t2 = Identity(), Identity(), Identity()
log = TransparencyLog(op)
jetons = [("ap2", "eyJ.ap2.cart", "cart_mandate"), ("mastercard_vi", "vi-token-1", "intent"),
          ("visa_tap", "tap-sig-1", "request"), ("acp", "acp-checkout-1", "checkout"),
          ("x402", "x402-pay-1", "payment"), ("zyon", "zyon-receipt-1", "receipt")]
idx = [log.add(evidence(p, t, k)) for p, t, k in jetons]
sth = log.head()
check("6 protocoles différents dans le même journal neutre", sth["head"]["size"] == 6 and verify_head(sth))
e = evidence("visa_tap", "tap-sig-1", "request")
check("preuve d'inclusion compacte vérifiée sans le journal", check_inclusion(sth, e, 2, log.prove_inclusion(2)))
check("adversarial : jeton modifié -> inclusion refusée", not check_inclusion(sth, evidence("visa_tap", "tap-sig-2", "request"), 2, log.prove_inclusion(2)))
check("adversarial : mauvais index -> refus", not check_inclusion(sth, e, 3, log.prove_inclusion(2)))
f = json.loads(json.dumps(sth)); f["head"]["size"] = 7
check("adversarial : tête modifiée après signature -> refus", not verify_head(f))
check("adversarial : chemin illisible -> False, pas d'exception", not check_inclusion(sth, e, 2, ["zz"]))
check("protocole inconnu refusé", raises(lambda: evidence("inconnu", "x"), "protocol_unknown"))
check("le jeton lui-même n'est jamais stocké", b"tap-sig-1" not in e)
check("journal classique seul refusé", raises(lambda: TransparencyLog(Identity(pq=False)), "log_not_post_quantum"))

# --- témoins indépendants
w1, w2 = Witness(t1), Witness(t2)
c1 = w1.cosign(sth); c2 = w2.cosign(sth)
check("deux témoins contresignent la tête", verify_cosignature(c1, sth) and verify_cosignature(c2, sth))
log.add(evidence("ap2", "eyJ.ap2.payment", "payment_mandate")); sth2 = log.head()
check("témoin : nouvelle tête acceptée avec preuve de cohérence", verify_cosignature(w1.cosign(sth2, log.prove_consistency(6)), sth2))
check("témoin : nouvelle tête sans preuve refusée", raises(lambda: w2.cosign(sth2), "consistency_proof_missing"))
# double jeu : le teneur montre à w2 une autre histoire de même taille
fork = TransparencyLog(op)
for p, t, k in jetons[:5]: fork.add(evidence(p, t, k))
fork.add(evidence("ap2", "eyJ.ap2.FAUX", "cart_mandate")); fork_sth = fork.head()
check("adversarial : histoire différente de même taille -> equivocation", raises(lambda: w2.cosign(fork_sth), "equivocation"))
check("preuve portable de double jeu (deux têtes signées incompatibles)", equivocation_proof(sth, fork_sth))
fork.add(evidence("ap2", "eyJ.ap2.payment", "payment_mandate")); fork_sth2 = fork.head()
w3 = Witness(Identity()); w3.cosign(sth)
check("adversarial : histoire réécrite puis prolongée -> history_rewritten",
      raises(lambda: w3.cosign(fork_sth2, fork.prove_consistency(6)), "history_rewritten"))
w4 = Witness(Identity()); w4.cosign(sth2)
check("adversarial : retour en arrière du journal -> head_rollback", raises(lambda: w4.cosign(sth), "head_rollback"))
check("adversarial : cosignature sur une autre tête refusée", not verify_cosignature(c1, sth2))
check("témoin classique seul refusé", raises(lambda: Witness(Identity(pq=False)), "witness_not_post_quantum"))

print(f"\n{PASS} OK / {FAIL} ECHEC"); sys.exit(1 if FAIL else 0)
