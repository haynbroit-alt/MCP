"""Tests du garde-laisse (mode observation puis blocage) pour agents hors Zyon."""
import json, os, sys, tempfile
from zyon import new_leash, pulse, ZyonError
from zyon_garde import Garde, bilan

PASS = FAIL = 0
def check(name, cond):
    global PASS, FAIL
    PASS += bool(cond); FAIL += (not cond)
    print(("OK   " if cond else "ECHEC"), name)

d = tempfile.mkdtemp(); B, J = os.path.join(d, "battements.json"), os.path.join(d, "garde.jsonl")
T0, JOUR = 1_800_000_000.0, 86400
L, g = new_leash(30, JOUR, t0=T0)
t = [T0 + 3600]                                          # horloge simulée : 1 h après le début
garde = Garde(L, B, "bot", mode="observe", journal=J, horloge=lambda: t[0])

check("observation : sans battement, l'action passe quand même", garde.autorise("buy", {"montant": 10}) is True)
json.dump({"bot": pulse(g, L, 0)}, open(B, "w"))
check("battement du jour : autorisé", garde.verdict("buy") == (True, "battement_frais"))
t[0] = T0 + JOUR + 60                                    # le lendemain, battement d'hier
check("observation : battement d'hier -> passe, mais noté « aurait bloqué »", garde.autorise("buy") is True)
check("réduction de risque toujours permise (vente)", garde.verdict("sell") == (True, "reduction_de_risque"))
lignes = [json.loads(l) for l in open(J)]
check("journal : 2 lignes « aurait_bloque » et leur raison", [x["verdict"] for x in lignes] == ["aurait_bloque", "aurait_bloque"]
      and lignes[0]["raison"] == "leash_pulse_missing" and lignes[1]["raison"] == "leash_pulse_stale")
b = bilan(J)
check("bilan : 2 actions, 2 auraient été bloquées, raisons comptées", b["actions"] == 2 and b["aurait_bloque"] == 2
      and b["raisons"] == {"leash_pulse_missing": 1, "leash_pulse_stale": 1})

g2 = Garde(L, B, "bot", mode="enforce", journal=J, horloge=lambda: t[0])
check("blocage : battement d'hier -> achat refusé", g2.autorise("buy") is False)
check("blocage : la vente reste permise (on peut toujours sortir)", g2.autorise("sell") is True and g2.autorise("stop_loss") is True)
json.dump({"bot": pulse(g, L, 1)}, open(B, "w"))
check("blocage : battement frais -> achat accepté", g2.autorise("buy") is True)

open(B, "w").write("{pas du json")
check("adversarial : fichier de battements corrompu -> bloqué, sans planter", g2.verdict("buy") == (False, "leash_pulse_missing"))
os.remove(B)
check("adversarial : fichier de battements absent -> bloqué, sans planter", g2.verdict("buy")[0] is False)
json.dump({"bot": pulse(g, L, 1)}, open(B, "w"))
autre_L, autre_g = new_leash(30, JOUR, t0=T0)
json.dump({"bot": pulse(autre_g, autre_L, 1)}, open(B, "w"))
check("adversarial : battement d'une autre laisse -> bloqué", g2.verdict("buy") == (False, "leash_pulse_stale"))
t[0] = T0 + 31 * JOUR
check("adversarial : laisse terminée -> bloqué", g2.verdict("buy") == (False, "leash_expired"))
for mauvais in ("bloque", "", None):
    try: Garde(L, B, "bot", mode=mauvais); ok = False
    except ZyonError as e: ok = str(e) == "garde_mode_invalide"
    check(f"adversarial : mode « {mauvais} » refusé", ok)
bad = dict(L); bad["n"] = True
try: Garde(bad, B, "bot"); ok = False
except ZyonError as e: ok = str(e) == "leash_invalid"
check("adversarial : laisse mal formée refusée à l'installation", ok)
check("action inconnue traitée comme risquée (pas d'exemption par défaut)", g2.verdict("acheter_tout")[0] is False)

print(f"\n{PASS} OK / {FAIL} ECHEC"); sys.exit(1 if FAIL else 0)
