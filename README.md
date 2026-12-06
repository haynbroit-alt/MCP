# Zyon — mandats signés pour agents IA (extension MCP)

**Problème.** Quand un agent IA agit pour toi (acheter, réserver, payer), trois questions restent sans réponse standard :
1. **À qui parle l'agent ?** Le service est-il bien celui qu'il prétend être ?
2. **A-t-il le droit ?** Cette action précise, ce montant, maintenant ?
3. **Qu'a-t-il fait ?** Quelle preuve vérifiable en reste ?

OAuth répond « cette appli a accès à ton compte ». Zyon répond « cet agent-là peut faire *une* fois *cette* action, jusqu'à *ce* montant, avant *cette* heure, et voici le reçu signé ».

**Propriété clé : le LLM ne peut pas s'autoriser lui-même.** Les mandats sont signés par l'humain, hors du LLM. Une injection de prompt ne peut ni en créer, ni en élargir, ni en réutiliser.

## Ce que fait le prototype (ZYON Q, v0.4)
| Brique | Rôle |
|---|---|
| Zyon ID | identité = hash SHA-256 complet (256 bits) de la clé publique **hybride Ed25519 + ML-DSA-65** (post-quantique, FIPS 204), aucun domaine ni CA requis |
| Post-quantique | toute signature est hybride : un faussaire doit casser les deux algorithmes ; le classique seul est refusé par défaut |
| Identité rotative | `zyonr:` : l'ID ne change jamais ; pré-rotation par hash ; migration classique vers post-quantique sans changer d'identité |
| Manifeste | `/.well-known/zyon.json` signé, liste les capacités (`read` / `write`) |
| Mandat | signé par l'humain : agent précis, service précis, portée, plafond, expiration, usage unique |
| Preuve de possession | à chaque appel, l'agent signe (nonce + capacité + hash des arguments) |
| Révocation | l'humain annule un mandat avant usage |
| Reçu | signé par le service, vérifié par l'agent, **numéroté et chaîné par hash** (journal infalsifiable) |
| Équivocation | deux reçus signés au même numéro = preuve portable que le service a menti |
| Pont MCP | 4 outils (`zyon_whoami`, `zyon_discover`, `zyon_list_mandates`, `zyon_call`) |
| Gateway | page HTTP classique vers document structuré, marqué `verified: false` |

## Installation
```bash
pip install "git+https://github.com/haynbroit-alt/MCP"              # cœur seul (dépend uniquement de cryptography)
pip install "zyon[mcp] @ git+https://github.com/haynbroit-alt/MCP"  # avec le pont MCP
```
Testé sur Linux, macOS et Windows, Python 3.10 à 3.13. Commandes installées : `zyon-wallet` (portefeuille de l'humain) et `zyon-mcp` (serveur MCP stdio).

## Démarrage en Python (20 lignes)
```python
from zyon import Identity, ZyonService, ZyonClient, ZyonError, make_mandate

human = Identity()                      # l'humain (en vrai : Identity.load_or_create("human.key"))
agent = ZyonClient()                    # l'agent, avec sa propre clé

def write_note(text, amount):           # le plafond du mandat s'applique au champ "amount"
    return {"saved": text}

svc = ZyonService("notes", {"write_note": {"fn": write_note, "risk": "write", "description": "écrit une note"}},
                  trusted_users=[human.id])
url = svc.serve()                       # démarre le service sur 127.0.0.1, port libre

manifest = agent.discover(url, expect_id=svc.ident.id)                    # manifeste signé vérifié
mandat = make_mandate(human, agent.ident.id, manifest["id"], ["write_note"], 10, 300)  # 10 max, 5 min

print(agent.call(url, manifest, "write_note", {"text": "bonjour", "amount": 5}, mandat)["result"])
try: agent.call(url, manifest, "write_note", {"text": "encore", "amount": 5}, mandat)
except ZyonError as e: print("refusé :", e)                               # refusé : mandate_replayed
```
Sortie attendue : `{'saved': 'bonjour'}` puis `refusé : mandate_replayed`. La signature du reçu est dans `agent.last_signed_receipt`.

**Capacités.** `{"fn": fonction, "risk": "read" | "write", "description": texte, "amount_field": "amount"}`. Une capacité `write` exige un mandat. Le plafond porte sur le champ nommé par `amount_field` (par défaut `amount`) : s'il est absent, négatif, non numérique, NaN ou infini, l'appel est refusé. Une capacité sans montant (suppression…) doit le déclarer : `"amount_field": None`. Des arguments qui ne correspondent pas à la fonction sont refusés (`bad_args`) **sans** consommer le mandat.

**Fichiers.** Les clés et le portefeuille sont créés dans le dossier courant, lisibles par leur seul propriétaire : `human.key`, `wallet.json`, `agent.key`. Pour les placer ailleurs : variables `ZYON_HUMAN_KEY`, `ZYON_WALLET`, `ZYON_AGENT_KEY`. Lancer la commande depuis un autre dossier crée une **nouvelle** identité.

## Démo complète (nécessite le dépôt : `git clone https://github.com/haynbroit-alt/MCP && cd MCP`)
```bash
python3 test_zyon.py      # tests du cœur (attaques comprises)
python3 test_mcp.py       # 14 tests de bout en bout, 4 processus séparés
zyon-wallet id                                                 # ton ID humain
python3 demo_shop.py 8765 <TON_ID> &                           # boutique fictive (fichier du dépôt)
# brancher zyon-mcp comme serveur MCP stdio dans ton client (même ZYON_WALLET que zyon-wallet), puis demander zyon_whoami
zyon-wallet issue http://127.0.0.1:8765 <AGENT_ID> buy 50 3600 m1
# demander à l'agent : "achète un casque avec le mandat m1"
zyon-wallet revoke http://127.0.0.1:8765 m1                    # annuler
```

## Attaques testées et bloquées
rejeu · achat sans mandat · mandat inventé par le LLM · plafond dépassé · mauvaise portée · mandat expiré · mandat pour un autre service · mandat falsifié · émetteur non autorisé · usurpation du service · reçu modifié en transit · **vol du portefeuille complet par un autre agent** · fausse preuve de possession · arguments modifiés après signature · copie d'un mandat révoqué · rejeu après redémarrage du service · **dégradation vers une signature classique · moitié ML-DSA retirée ou fausse · moitié Ed25519 fausse · clé hybride bricolée · reçu supprimé ou réécrit dans le journal · double version d'un reçu · vol de la clé courante pour prendre l'identité · attaquant quantique ayant cassé la clé classique d'origine · journal de clés modifié, raccourci ou divergent · plafond contourné par un autre champ, NaN, infini, négatif ou texte · mandat brûlé par de mauvais arguments.**

## Limites connues (honnêtes)
- Prototype : pas de TLS intégré (à mettre derrière HTTPS), clés et portefeuille en fichiers locaux (mode 600) non chiffrés.
- Confiance « humain vers service » : le service doit connaître l'ID de l'humain. Il n'y a pas encore d'annuaire ni de liaison avec un compte existant.
- Un nonce est consommé même si l'action échoue ensuite (choix prudent).
- Le plafond porte sur le champ déclaré (`amount_field`) : le service doit y mettre son vrai prix (la démo refuse un prix inexact).
- Un nonce est aussi consommé si la fonction du service échoue pendant l'action (les arguments, eux, sont vérifiés avant).
- Aucun audit de sécurité externe.
- Post-quantique : un mandat passe de 400 o à environ 7,4 Ko. Pas encore de rotation des clés. Le journal prouve la cohérence du service, pas l'exécution dans le monde réel. Voir [`docs/RECHERCHE_QUANTIQUE.md`](docs/RECHERCHE_QUANTIQUE.md).

---

## Licence
Apache 2.0 (voir [`LICENSE`](LICENSE) et [`NOTICE`](NOTICE)) : usage commercial libre, attribution obligatoire, et licence explicite sur les brevets des contributeurs.

## Journal du labo
Hypothèses testées par des expériences reproductibles : [`docs/LABO_JOURNAL.md`](docs/LABO_JOURNAL.md) (scripts dans `experiences/`).

## Concurrence
Les mandats signés existent déjà (Google AP2, jetons de capacité libres, brouillons IETF). Zyon se positionne en couche post-quantique et de preuve compatible avec eux : voir [`docs/CONCURRENCE.md`](docs/CONCURRENCE.md).

## Script d'entretien : 10 développeurs, 20 min chacun
La liste nominative des cibles et les messages d'approche sont gardés **hors du dépôt public** (page privée de lhassan).
Questions ajoutées pour les auteurs de projets concurrents :
7. « Qu'est-ce qui vous a fait choisir votre format de jeton ? Qu'est-ce qui vous gêne dedans ? »
8. « Le post-quantique est-il dans votre feuille de route ? Un client ou un auditeur l'a-t-il demandé ? »
9. « Combien de temps faut-il conserver la preuve d'une action d'agent (audit, litige, conformité) ? »
10. « Un module qui ajoute signature hybride et reçu chaîné à vos jetons existants vous intéresserait-il ? »

**Cible** : des développeurs qui exposent déjà des actions à des agents (serveurs MCP, API de paiement, réservation, e-commerce, outils internes).

**Ne pas vendre. Faire raconter.**
1. « Raconte-moi la dernière fois qu'un agent a fait une action dans ton système. Comment l'as-tu autorisée ? »
2. « Qu'est-ce qui t'empêche aujourd'hui de laisser un agent faire un paiement ou une suppression ? »
3. « As-tu déjà eu un incident ou une frayeur (injection de prompt, action non voulue) ? Combien ça a coûté ? »
4. *Montrer la démo (2 min) : achat sous mandat, puis plafond, vol du portefeuille, révocation.*
5. « Qu'est-ce qui manque pour que tu l'utilises en production ? »
6. « Si c'était une bibliothèque libre, l'intégrerais-tu ce mois-ci ? Si c'était un service hébergé (journal d'audit, révocation, tableau de bord), combien paierais-tu par mois ? »

**Seuils de décision (fixés AVANT les entretiens)**
- ≥ 3 sur 10 racontent une vraie douleur (incident, action bloquée faute de confiance) : **continuer**.
- ≥ 2 sur 10 acceptent d'intégrer un pilote avec date : **construire la v1**.
- Sinon : **arrêter ou pivoter** et inscrire la cause au cimetière.

---

## Pour Claude Code
Le dépôt contient des consignes (`CLAUDE.md`) et cinq skills dans `.claude/skills/` :
| Skill | Usage |
|---|---|
| `zyon-tests` | lancer et interpréter les deux suites de tests |
| `zyon-demo` | dérouler la démo de 2 minutes |
| `zyon-securite` | invariants de sécurité et revue avant fusion |
| `zyon-entretiens` | préparer et analyser les 10 entretiens développeurs |
| `modern-web-guidance` | bonnes pratiques web à jour (GoogleChrome, Apache-2.0), pour toute future page web |

L'intégration continue (`.github/workflows/tests.yml`) lance les deux suites à chaque push et pull request.
