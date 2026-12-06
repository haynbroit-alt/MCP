# Zyon — mandats signés pour agents IA (extension MCP)

**Problème.** Quand un agent IA agit pour toi (acheter, réserver, payer), trois questions restent sans réponse standard :
1. **À qui parle l'agent ?** Le service est-il bien celui qu'il prétend être ?
2. **A-t-il le droit ?** Cette action précise, ce montant, maintenant ?
3. **Qu'a-t-il fait ?** Quelle preuve vérifiable en reste ?

OAuth répond « cette appli a accès à ton compte ». Zyon répond « cet agent-là peut faire *une* fois *cette* action, jusqu'à *ce* montant, avant *cette* heure, et voici le reçu signé ».

**Propriété clé : le LLM ne peut pas s'autoriser lui-même.** Les mandats sont signés par l'humain, hors du LLM. Une injection de prompt ne peut ni en créer, ni en élargir, ni en réutiliser.

## Ce que fait le prototype (v0.2)
| Brique | Rôle |
|---|---|
| Zyon ID | identité = hash de la clé publique Ed25519, aucun domaine ni CA requis |
| Manifeste | `/.well-known/zyon.json` signé, liste les capacités (`read` / `write`) |
| Mandat | signé par l'humain : agent précis, service précis, portée, plafond, expiration, usage unique |
| Preuve de possession | à chaque appel, l'agent signe (nonce + capacité + hash des arguments) |
| Révocation | l'humain annule un mandat avant usage |
| Reçu | signé par le service, vérifié par l'agent |
| Pont MCP | 4 outils (`zyon_whoami`, `zyon_discover`, `zyon_list_mandates`, `zyon_call`) |
| Gateway | page HTTP classique vers document structuré, marqué `verified: false` |

## Démarrage (Python 3.10+, `pip install cryptography mcp`)
```bash
python3 test_zyon.py      # 28 tests du cœur (attaques comprises)
python3 test_mcp.py       # 14 tests de bout en bout, 4 processus séparés
```
Démo manuelle :
```bash
python3 zyon_wallet.py id                                      # ton ID humain
python3 demo_shop.py 8765 <TON_ID> &                           # boutique fictive
# brancher zyon_mcp.py comme serveur MCP stdio dans ton client, puis demander à l'agent zyon_whoami
python3 zyon_wallet.py issue http://127.0.0.1:8765 <AGENT_ID> buy 50 3600 m1
# demander à l'agent : "achète un casque avec le mandat m1"
python3 zyon_wallet.py revoke http://127.0.0.1:8765 m1         # annuler
```

## Attaques testées et bloquées
rejeu · achat sans mandat · mandat inventé par le LLM · plafond dépassé · mauvaise portée · mandat expiré · mandat pour un autre service · mandat falsifié · émetteur non autorisé · usurpation du service · reçu modifié en transit · **vol du portefeuille complet par un autre agent** · fausse preuve de possession · arguments modifiés après signature · copie d'un mandat révoqué · rejeu après redémarrage du service.

## Limites connues (honnêtes)
- Prototype : pas de TLS intégré (à mettre derrière HTTPS), clés et portefeuille en fichiers locaux (mode 600) non chiffrés.
- Confiance « humain vers service » : le service doit connaître l'ID de l'humain. Il n'y a pas encore d'annuaire ni de liaison avec un compte existant.
- Un nonce est consommé même si l'action échoue ensuite (choix prudent).
- Le plafond porte sur un champ `amount` : le service doit l'appliquer à son vrai prix.
- Aucun audit de sécurité externe.

---

## Script d'entretien : 10 développeurs, 20 min chacun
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
Le dépôt contient des consignes (`CLAUDE.md`) et quatre skills dans `.claude/skills/` :
| Skill | Usage |
|---|---|
| `zyon-tests` | lancer et interpréter les deux suites de tests |
| `zyon-demo` | dérouler la démo de 2 minutes |
| `zyon-securite` | invariants de sécurité et revue avant fusion |
| `zyon-entretiens` | préparer et analyser les 10 entretiens développeurs |

L'intégration continue (`.github/workflows/tests.yml`) lance les deux suites à chaque push et pull request.
