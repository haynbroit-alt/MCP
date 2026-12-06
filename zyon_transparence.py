"""EXPÉRIMENTAL — Journal de transparence neutre pour les preuves d'actions d'agents.

Idée : Zyon ne remplace aucun protocole (AP2, Mastercard Verifiable Intent, Visa TAP, ACP, x402...).
Il joue le rôle de « Certificate Transparency » des mandats d'agents : n'importe quel acteur y dépose
l'empreinte d'une preuve, et n'importe qui peut ensuite vérifier, sans faire confiance au teneur du journal :
  1. qu'une preuve est dedans (preuve d'inclusion, quelques hash, pas le journal entier) ;
  2. que le journal n'a fait que grandir entre deux têtes (preuve de cohérence) ;
  3. que le teneur n'a pas montré deux histoires différentes (des témoins indépendants contresignent
     les têtes et produisent une preuve portable en cas de double jeu).
Arbre de Merkle au format RFC 6962 / RFC 9162. Têtes et cosignatures en hybride Ed25519 + ML-DSA-65.
"""
import hashlib, threading, time
from zyon import Identity, ZyonError, verify, is_pq_key

PROTOCOLS = {"ap2", "mastercard_vi", "visa_tap", "acp", "x402", "zyon", "other"}

def _h(b: bytes) -> bytes: return hashlib.sha256(b).digest()
def leaf_hash(data: bytes) -> bytes: return _h(b"\x00" + data)
def node_hash(l: bytes, r: bytes) -> bytes: return _h(b"\x01" + l + r)

def _k(n):                                   # plus grande puissance de 2 strictement < n
    k = 1
    while k * 2 < n: k *= 2
    return k

def mth(leaves):                             # leaves = liste de leaf_hash
    n = len(leaves)
    if n == 0: return _h(b"")
    if n == 1: return leaves[0]
    k = _k(n); return node_hash(mth(leaves[:k]), mth(leaves[k:]))

def inclusion_path(m, leaves):
    n = len(leaves)
    if n <= 1: return []
    k = _k(n)
    if m < k: return inclusion_path(m, leaves[:k]) + [mth(leaves[k:])]
    return inclusion_path(m - k, leaves[k:]) + [mth(leaves[:k])]

def verify_inclusion(index, size, leaf, path, root) -> bool:
    if not (0 <= index < size): return False
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0: return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0: fn >>= 1; sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1; sn >>= 1
    return sn == 0 and r == root

def _subproof(m, leaves, b):
    n = len(leaves)
    if m == n: return [] if b else [mth(leaves)]
    k = _k(n)
    if m <= k: return _subproof(m, leaves[:k], b) + [mth(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [mth(leaves[:k])]

def consistency_proof(m, leaves):
    if not (0 < m <= len(leaves)): raise ZyonError("consistency_range")
    return _subproof(m, leaves, True)

def verify_consistency(m, n, root_m, root_n, proof) -> bool:
    if not (0 < m <= n): return False
    if m == n: return proof == [] and root_m == root_n
    proof = list(proof)
    if m & (m - 1) == 0: proof = [root_m] + proof          # m puissance de 2
    if not proof: return False
    fn, sn = m - 1, n - 1
    while fn & 1: fn >>= 1; sn >>= 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0: return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr); sr = node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0: fn >>= 1; sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1; sn >>= 1
    return fr == root_m and sr == root_n and sn == 0

def evidence(protocol: str, token: str, kind: str = "", meta: dict | None = None) -> bytes:
    """Entrée canonique : protocole + empreinte du jeton exact (jamais le jeton lui-même)."""
    if protocol not in PROTOCOLS: raise ZyonError("protocol_unknown")
    if not isinstance(token, str) or not token: raise ZyonError("token_invalid")
    from zyon import canon
    return canon({"p": protocol, "kind": kind, "digest": hashlib.sha256(token.encode()).hexdigest(), "meta": meta or {}})

class TransparencyLog:
    def __init__(self, identity: Identity):
        if not identity.is_pq: raise ZyonError("log_not_post_quantum")
        self.ident, self.leaves, self.lock = identity, [], threading.Lock()

    def add(self, entry: bytes) -> int:
        with self.lock:
            self.leaves.append(leaf_hash(entry)); return len(self.leaves) - 1

    def head(self) -> dict:
        h = {"log": self.ident.id, "log_pub": self.ident.pub, "size": len(self.leaves),
             "root": mth(self.leaves).hex(), "ts": time.time()}
        return {"head": h, "sig": self.ident.sign(h)}

    def prove_inclusion(self, index, size=None):
        size = size or len(self.leaves)
        return [p.hex() for p in inclusion_path(index, self.leaves[:size])]

    def prove_consistency(self, old_size, new_size=None):
        new_size = new_size or len(self.leaves)
        return [p.hex() for p in consistency_proof(old_size, self.leaves[:new_size])]

def verify_head(sth: dict) -> bool:
    try:
        h = sth["head"]
        return is_pq_key(h["log_pub"]) and verify(h["log_pub"], h, sth["sig"])
    except (KeyError, TypeError, ZyonError):
        return False

def check_inclusion(sth: dict, entry: bytes, index: int, path_hex) -> bool:
    if not verify_head(sth): return False
    h = sth["head"]
    try: path = [bytes.fromhex(p) for p in path_hex]
    except (ValueError, TypeError): return False
    return verify_inclusion(index, h["size"], leaf_hash(entry), path, bytes.fromhex(h["root"]))

class Witness:
    """Témoin indépendant : ne contresigne une nouvelle tête que si elle prolonge la précédente.
    Deux têtes incompatibles signées par le même journal = preuve portable de double jeu."""
    def __init__(self, identity: Identity, clock=time.time):
        if not identity.is_pq: raise ZyonError("witness_not_post_quantum")
        self.ident, self.last, self.clock = identity, {}, clock   # horloge du TÉMOIN, jamais celle du journal

    def cosign(self, sth: dict, proof_hex=None) -> dict:
        if not verify_head(sth): raise ZyonError("head_invalid")
        h = sth["head"]; prev = self.last.get(h["log"])
        if prev:
            p = prev["head"]
            if h["size"] < p["size"]:                     raise ZyonError("head_rollback")
            if h["size"] == p["size"]:
                if h["root"] != p["root"]:                raise ZyonError("equivocation")
            else:
                if proof_hex is None:                     raise ZyonError("consistency_proof_missing")
                try: proof = [bytes.fromhex(x) for x in proof_hex]
                except (ValueError, TypeError):           raise ZyonError("proof_invalid")
                if not verify_consistency(p["size"], h["size"], bytes.fromhex(p["root"]),
                                          bytes.fromhex(h["root"]), proof):
                    raise ZyonError("history_rewritten")
        self.last[h["log"]] = sth
        c = {"cosigned": h, "witness": self.ident.id, "witness_pub": self.ident.pub, "ts": self.clock()}
        return {"cosignature": c, "sig": self.ident.sign(c)}

def equivocation_proof(sth_a: dict, sth_b: dict) -> bool:
    """Vrai si deux têtes valides du même journal sont incompatibles au même nombre d'entrées."""
    if not (verify_head(sth_a) and verify_head(sth_b)): return False
    a, b = sth_a["head"], sth_b["head"]
    return a["log"] == b["log"] and a["size"] == b["size"] and a["root"] != b["root"]

def verify_cosignature(cs: dict, sth: dict) -> bool:
    try:
        c = cs["cosignature"]
        return (c["cosigned"] == sth["head"] and is_pq_key(c["witness_pub"])
                and verify(c["witness_pub"], c, cs["sig"]))
    except (KeyError, TypeError, ZyonError):
        return False


def proven_time(entry: bytes, index: int, sth: dict, path_hex, cosignatures, trusted_witnesses, k: int = 2):
    """Horodatage prouvé : l'entrée existait AU PLUS TARD à l'instant renvoyé.
    Il faut k témoins de confiance DISTINCTS ayant cosigné une tête qui contient l'entrée.
    On renvoie la k-ième plus petite heure de témoin : jusqu'à k-1 témoins menteurs (qui antidatent)
    ne peuvent pas la faire reculer. Contre « harvest now, forge later », c'est la borne qui compte :
    un faussaire de 2035 ne peut pas obtenir de cosignature datée de 2026.
    Lève ZyonError si la preuve est insuffisante ; ne renvoie jamais une heure non prouvée."""
    if k < 1: raise ZyonError("k_invalid")
    if not check_inclusion(sth, entry, index, path_hex): raise ZyonError("not_included")
    trusted = set(trusted_witnesses)
    par_temoin = {}
    for cs in cosignatures or []:
        if not verify_cosignature(cs, sth): continue
        c = cs["cosignature"]
        if c["witness"] not in trusted: continue
        try: ts = float(c["ts"])
        except (TypeError, ValueError): continue
        if ts != ts or ts in (float("inf"), float("-inf")): continue
        w = c["witness"]
        par_temoin[w] = min(ts, par_temoin.get(w, ts))  # un témoin compte une seule fois
    if len(par_temoin) < k: raise ZyonError("not_enough_witnesses")
    return sorted(par_temoin.values())[k - 1]
