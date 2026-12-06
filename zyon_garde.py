"""Garde-laisse pour un agent qui agit HORS de Zyon (bot de trading, publication automatique...).

Le service en face (une plateforme d'échange, un réseau social) ne connaît pas Zyon : c'est donc l'agent
lui-même qui consulte la laisse avant chaque action risquée. Deux modes :
  - "observe" : ne bloque jamais ; écrit « aurait autorisé » / « aurait bloqué » dans un journal ;
  - "enforce" : bloque réellement quand le battement manque ou n'est plus frais.

Règle de sûreté : les actions qui RÉDUISENT le risque (vendre, fermer une position, stop-loss, annuler)
ne sont jamais bloquées, même en mode "enforce". Une laisse ne doit pas empêcher de sortir d'un marché.

Limite honnête : un garde placé dans l'agent est un fusible contre les dérapages et les pannes (humain
absent, boucle folle), pas contre un agent compromis, qui peut l'ignorer. La vraie barrière reste un
service qui vérifie lui-même le mandat.

Usage :
    garde = Garde(laisse, "battements.json", "l1", mode="observe", journal="garde.jsonl")
    if garde.autorise("buy", {"montant": 12.5}):
        acheter(...)
"""
import json, os, time
from zyon import ZyonError, check_leash, leash_period, _leash_struct

TOUJOURS_PERMIS = frozenset({"sell", "close", "stop_loss", "take_profit", "cancel", "withdraw_to_owner"})
MODES = ("observe", "enforce")


class Garde:
    def __init__(self, laisse: dict, battements_path: str, nom: str, mode: str = "observe",
                 journal: str | None = None, toujours_permis=TOUJOURS_PERMIS, horloge=time.time):
        if mode not in MODES: raise ZyonError("garde_mode_invalide")
        _leash_struct(laisse)                             # laisse mal formée : refus dès l'installation
        self.laisse, self.path, self.nom, self.mode = laisse, battements_path, nom, mode
        self.journal, self.permis, self.horloge = journal, frozenset(toujours_permis), horloge

    def _battement(self):
        try:
            with open(self.path) as f: return json.load(f).get(self.nom)
        except (OSError, ValueError, AttributeError):
            return None                                   # fichier absent ou illisible = pas de battement

    def verdict(self, action: str) -> tuple[bool, str]:
        """(laisse_ok, raison). Ne lève jamais d'exception : un garde ne doit pas faire planter l'agent."""
        if action in self.permis: return True, "reduction_de_risque"
        try:
            check_leash(self.laisse, self._battement(), now=self.horloge())
            return True, "battement_frais"
        except ZyonError as e:
            return False, str(e)
        except Exception as e:                           # laisse corrompue, etc. : on le dit, sans planter
            return False, "garde_erreur:" + type(e).__name__

    def autorise(self, action: str, details: dict | None = None) -> bool:
        ok, raison = self.verdict(action)
        decision = ok or self.mode == "observe"
        if self.journal:
            now = self.horloge()
            try: periode = leash_period(self.laisse, now)
            except Exception: periode = None
            ligne = {"ts": now, "action": action, "periode": periode, "laisse_ok": ok, "raison": raison,
                     "mode": self.mode, "execute": decision,
                     "verdict": ("autorise" if ok else ("aurait_bloque" if self.mode == "observe" else "bloque")),
                     "details": details or {}}
            with open(self.journal, "a") as f: f.write(json.dumps(ligne, ensure_ascii=False) + "\n")
        return decision


def bilan(journal: str) -> dict:
    """Résumé d'un journal : combien d'actions, combien auraient été bloquées, et pourquoi."""
    out = {"actions": 0, "autorise": 0, "aurait_bloque": 0, "bloque": 0, "raisons": {}, "trous": []}
    dernier_ok = None
    with open(journal) as f:
        for l in f:
            if not l.strip(): continue
            e = json.loads(l); out["actions"] += 1; out[e["verdict"]] = out.get(e["verdict"], 0) + 1
            if not e["laisse_ok"]:
                out["raisons"][e["raison"]] = out["raisons"].get(e["raison"], 0) + 1
                if dernier_ok is not False: out["trous"].append(e["ts"])   # début d'une période sans battement
            dernier_ok = e["laisse_ok"]
    return out
