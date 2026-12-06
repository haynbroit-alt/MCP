"""Zyon pour AP2 : contre-signature post-quantique et journal infalsifiable des mandats et reçus AP2.

Pourquoi : AP2 (Google, Apache-2.0) signe ses mandats et reçus en ES256 (ECDSA P-256), algorithme
classique qu'un ordinateur quantique suffisant casserait. Un mandat est une preuve de consentement
que l'on conserve des années (audit, litige). Ce module ne remplace pas AP2 : il ajoute, à côté,
1) une signature hybride Ed25519 + ML-DSA-65 sur l'empreinte SHA-256 exacte du jeton AP2 ;
2) un journal en ajout seul, numéroté et chaîné par hash, de ces attestations.
Si ES256 tombe un jour, l'attestation prouve encore QUEL jeton existait, QUAND, et qui l'a attesté.

Le jeton AP2 est traité comme une chaîne opaque : aucune dépendance au SDK AP2.
"""
import hashlib, json, os, threading, time
from zyon import Identity, ZyonError, GENESIS, canon, verify, is_pq_key, _write_private

KINDS = {"intent_mandate", "cart_mandate", "checkout_mandate", "payment_mandate",
         "checkout_receipt", "payment_receipt", "other"}

def token_digest(token: str) -> str:
    """Empreinte SHA-256 (hex) du jeton AP2 exact, octet pour octet."""
    if not isinstance(token, str) or not token: raise ZyonError("ap2_token_invalid")
    return hashlib.sha256(token.encode()).hexdigest()

def _header_alg(token: str) -> str:
    """Algorithme déclaré par le jeton (ex. ES256), à titre informatif ; '?' si illisible."""
    try:
        import base64
        h = token.split("~")[0].split(".")[0]
        return str(json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4))).get("alg", "?"))
    except Exception:
        return "?"

def attest(identity: Identity, token: str, kind: str, meta: dict | None = None) -> dict:
    """Contre-signe en hybride post-quantique l'empreinte d'un jeton AP2. Ne contient pas le jeton lui-même."""
    if kind not in KINDS: raise ZyonError("ap2_kind_unknown")
    if not identity.is_pq: raise ZyonError("attester_not_post_quantum")
    body = {"v": 1, "type": "ap2_attestation", "kind": kind, "digest": token_digest(token),
            "token_alg": _header_alg(token), "attester": identity.id, "attester_pub": identity.pub,
            "ts": time.time(), "meta": meta or {}}
    return {"body": body, "sig": identity.sign(body)}

def verify_attestation(att: dict, token: str | None = None, require_pq: bool = True) -> bool:
    """Signature valide (hybride exigée par défaut) et, si le jeton est fourni, empreinte identique."""
    try:
        b = att["body"]
        if require_pq and not is_pq_key(b["attester_pub"]): return False
        if not verify(b["attester_pub"], b, att["sig"]): return False
        return token is None or token_digest(token) == b["digest"]
    except (KeyError, TypeError, ZyonError):
        return False

def entry_hash(entry: dict) -> str:
    return hashlib.sha256(canon(entry)).hexdigest()

class AttestationLedger:
    """Journal en ajout seul : chaque entrée porte seq, prev (hash de l'entrée précédente) et une
    attestation ; l'entrée entière est signée par le teneur du journal. Fichier JSON Lines."""
    def __init__(self, identity: Identity, path: str | None = None):
        if not identity.is_pq: raise ZyonError("ledger_not_post_quantum")
        self.ident, self.path, self.lock, self.entries = identity, path, threading.Lock(), []
        if path and os.path.exists(path):
            with open(path) as f: lines = [l for l in f if l.strip()]
            try: self.entries = [json.loads(l) for l in lines]
            except json.JSONDecodeError: raise ZyonError("ledger_corrupted")
            if not verify_ledger(self.entries, self.ident.pub): raise ZyonError("ledger_corrupted")

    def append(self, att: dict) -> dict:
        if not verify_attestation(att): raise ZyonError("attestation_invalid")
        with self.lock:
            prev = entry_hash(self.entries[-1]["entry"]) if self.entries else GENESIS
            entry = {"seq": len(self.entries), "prev": prev, "ts": time.time(), "attestation": att}
            item = {"entry": entry, "sig": self.ident.sign(entry)}
            self.entries.append(item)
            if self.path:                                  # ajout en fin de fichier : coût constant
                if not os.path.exists(self.path): _write_private(self.path, "")
                with open(self.path, "a") as f:
                    f.write(json.dumps(item) + "\n"); f.flush(); os.fsync(f.fileno())
            return item

    def find(self, token: str):
        d = token_digest(token)
        return [e for e in self.entries if e["entry"]["attestation"]["body"]["digest"] == d]

    def head(self) -> dict:
        """Tête signée du journal : à publier ou à faire contresigner par un témoin pour figer l'historique."""
        h = {"size": len(self.entries), "root": entry_hash(self.entries[-1]["entry"]) if self.entries else GENESIS,
             "ledger": self.ident.id, "ts": time.time()}
        return {"head": h, "sig": self.ident.sign(h)}

def verify_ledger(items, ledger_pub: str) -> bool:
    """Journal COMPLET depuis l'origine : signatures, numéros consécutifs, chaînage, attestations valides."""
    prev = GENESIS
    for i, item in enumerate(items):
        e = item.get("entry", {})
        if e.get("seq") != i or e.get("prev") != prev: return False
        if not verify(ledger_pub, e, item.get("sig", "")): return False
        if not verify_attestation(e.get("attestation", {})): return False
        prev = entry_hash(e)
    return True


def attestation_entry(att: dict) -> bytes:
    """Entrée à déposer dans un journal de transparence (zyon_transparence) pour horodater l'attestation."""
    from zyon import canon
    if not verify_attestation(att): raise ZyonError("attestation_invalid")
    return canon(att)

def proven_attestation_time(att, token, index, sth, path_hex, cosignatures, trusted_witnesses, k=2) -> dict:
    """Heure PROUVÉE par des témoins, indépendante de l'heure déclarée par l'attesteur.
    Renvoie {"not_later_than": t, "declared": ts_attesteur, "declared_consistent": bool}.
    declared_consistent = False si l'attesteur prétend une heure POSTÉRIEURE à la preuve (impossible)."""
    from zyon_transparence import proven_time
    if not verify_attestation(att, token): raise ZyonError("attestation_invalid")
    t = proven_time(attestation_entry(att), index, sth, path_hex, cosignatures, trusted_witnesses, k)
    declared = att["body"]["ts"]
    return {"not_later_than": t, "declared": declared, "declared_consistent": declared <= t + 300}
