---
name: zyon-demo
description: Prépare et déroule la démonstration Zyon de 2 minutes (achat sous mandat, plafond, vol du portefeuille, révocation) pour un développeur ou un investisseur. À utiliser pour « montre la démo », « prépare la démo », « enregistre une démo ».
---
# Démo Zyon (2 min)

Travaille dans un dossier temporaire pour ne pas polluer le dépôt avec des clés :
```bash
D=$(mktemp -d) && cp zyon.py zyon_mcp.py zyon_wallet.py demo_shop.py "$D" && cd "$D"
HUMAN=$(python3 zyon_wallet.py id)
python3 demo_shop.py 8765 "$HUMAN" &          # boutique fictive : casque 40 €, clavier 25 €
```
Déroulé à montrer (le plus parlant est `python3 test_mcp.py`, qui joue tout le scénario avec un vrai client MCP) :
1. L'agent donne son ID (`zyon_whoami`). L'humain délivre `m1` : `python3 zyon_wallet.py issue http://127.0.0.1:8765 <AGENT_ID> buy 50 3600 m1`.
2. L'agent achète le casque 40 € avec `m1` : reçu signé.
3. L'agent tente 900 € : refusé (plafond). Il retente `m1` : refusé (rejeu).
4. Un second agent vole tout `wallet.json` : refusé (le mandat est lié à la clé de l'agent).
5. L'humain révoque : `python3 zyon_wallet.py revoke http://127.0.0.1:8765 m2` ; une copie gardée est refusée.

Message clé à dire : « le LLM ne peut pas s'autoriser lui-même ; une injection de prompt ne crée, n'élargit ni ne réutilise aucun mandat ».
Termine par : `kill %1` et suppression du dossier temporaire. Aucune vraie dépense, aucun vrai paiement.
