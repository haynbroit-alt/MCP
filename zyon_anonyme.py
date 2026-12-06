"""EXPÉRIMENTAL — Pseudonymes par service : un humain, une identité différente chez chaque service.

Problème : avec une seule clé, tous les services voient le même Zyon ID. Ils peuvent recouper
qui achète quoi, où et quand, sans jamais se parler (il suffit de comparer les ID).

Idée : un SECRET MAÎTRE de 32 octets, jamais montré. Pour chaque service, on en dérive une clé
hybride complète (Ed25519 + ML-DSA, ou ML-DSA-87 seul en profil CNSA) par HKDF-SHA-384 avec séparation
de domaine (service, niveau). Conséquences :
  1. chaque service voit un ID différent, sans lien calculable avec les autres (tant que HKDF tient) ;
  2. rien à stocker par service : la même clé se recalcule à la demande depuis le secret maître ;
  3. le protocole Zyon ne change pas d'un octet : un service ne sait pas qu'il parle à un pseudonyme ;
  4. en cas de litige, l'humain peut prouver, À SA SEULE INITIATIVE, que deux pseudonymes sont à lui
     (`link_proof`) : chaque pseudonyme signe la même déclaration. Il ne révèle que ces deux-là.

Ce que ça NE cache PAS : le contenu des mandats (un IBAN verrouillé, un montant, une heure, l'agent
s'il est le même partout) peut suffire à recouper. L'anonymat porte sur la clé, pas sur le comportement.
"""
import json, os, secrets, time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA87PrivateKey
from zyon import Identity, ZyonError, verify, zyon_id, _write_private, b64, unb64

_V = b"zyon-pseudonyme-v1"
_LEVELS = {65: MLDSA65PrivateKey, 87: MLDSA87PrivateKey, "cnsa": MLDSA87PrivateKey}


def _okm(master: bytes, service_id: str, level, n: int) -> bytes:
    if not isinstance(service_id, str) or not service_id: raise ZyonError("pseudo_service_invalide")
    info = _V + b"|" + str(level).encode() + b"|" + service_id.encode()
    return HKDF(algorithm=hashes.SHA384(), length=n, salt=_V, info=info).derive(master)


class MasterSecret:
    """Secret maître de l'humain. Le perdre = perdre tous les pseudonymes ; le divulguer = tout perdre."""
    def __init__(self, raw: bytes | None = None):
        raw = raw if raw is not None else secrets.token_bytes(32)
        if not isinstance(raw, bytes) or len(raw) != 32: raise ZyonError("pseudo_maitre_invalide")
        self._raw = raw

    @classmethod
    def load_or_create(cls, path):
        if os.path.exists(path):
            with open(path) as f: return cls(unb64(f.read().strip()))
        m = cls(); _write_private(path, b64(m._raw)); return m

    def pseudonym(self, service_id: str, level=65) -> Identity:
        """Identité propre à `service_id` (son Zyon ID, pas son URL). Déterministe : même entrée, même clé."""
        if level not in _LEVELS: raise ZyonError("pq_level_unknown")
        if level == "cnsa":
            return Identity(pq_sk=MLDSA87PrivateKey.from_seed_bytes(_okm(self._raw, service_id, level, 32)), level="cnsa")
        k = _okm(self._raw, service_id, level, 64)
        return Identity(Ed25519PrivateKey.from_private_bytes(k[:32]), _LEVELS[level].from_seed_bytes(k[32:]), level=level)


def link_proof(master: MasterSecret, service_a: str, service_b: str, level=65, purpose: str = "") -> dict:
    """Preuve volontaire que les pseudonymes de A et de B appartiennent à la même personne."""
    if service_a == service_b: raise ZyonError("pseudo_lien_identique")
    a, b = master.pseudonym(service_a, level), master.pseudonym(service_b, level)
    body = {"type": "zyon_pseudonym_link", "v": 1, "a": a.id, "a_pub": a.pub, "b": b.id, "b_pub": b.pub,
            "purpose": purpose, "ts": time.time(), "nonce": secrets.token_urlsafe(16)}
    return {"body": body, "sig_a": a.sign(body), "sig_b": b.sign(body)}


def verify_link(proof: dict, id_a: str | None = None, id_b: str | None = None) -> bool:
    """Vrai si les DEUX pseudonymes ont signé la même déclaration (et, si fournis, ce sont bien id_a et id_b)."""
    try:
        b = proof["body"]
        if b.get("type") != "zyon_pseudonym_link" or b["a"] == b["b"]: return False
        if zyon_id(b["a_pub"]) != b["a"] or zyon_id(b["b_pub"]) != b["b"]: return False
        if id_a is not None and {id_a, id_b} != {b["a"], b["b"]}: return False
        return verify(b["a_pub"], b, proof["sig_a"]) and verify(b["b_pub"], b, proof["sig_b"])
    except (KeyError, TypeError, AttributeError, ZyonError):
        return False


class PseudonymousAgent:
    """ANONYMAT DE L'AGENT : l'agent aussi a une identité différente chez chaque service.
    Sans ça, le même agent partout suffit à recouper les pseudonymes de l'humain.
    L'agent dit à l'humain son ID pour un service (`id_for`) ; l'humain signe le mandat pour CET ID."""
    def __init__(self, master: "MasterSecret", level=65):
        from zyon import ZyonClient
        self.master, self.level, self._Client = master, level, ZyonClient
        self._clients = {}

    def client_for(self, manifest: dict):
        sid = manifest["id"]
        if sid not in self._clients:
            self._clients[sid] = self._Client(self.master.pseudonym("agent|" + sid, self.level),
                                              min_pq_level=87 if self.level != 65 else 65,
                                              cnsa_strict=self.level == "cnsa")
        return self._clients[sid]

    def id_for(self, manifest: dict) -> str:
        return self.client_for(manifest).ident.id

    def discover(self, base_url: str) -> dict:
        return self._Client(Identity(), require_pq=True).discover(base_url)

    def call(self, base_url, manifest, capability, args, mandate=None, pulse=None):
        return self.client_for(manifest).call(base_url, manifest, capability, args, mandate, pulse)


def leash_seed(master: "MasterSecret", service_id: str, label: str = "") -> bytes:
    """Graine de laisse propre à un service : les battements ne permettent pas de relier deux services."""
    return _okm(master._raw, "laisse|" + service_id + "|" + label, "laisse", 32)
