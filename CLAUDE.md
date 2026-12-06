# Projet Zyon — consignes pour Claude

- Langue : réponds en français, phrases courtes, conclusion d'abord (l'utilisateur lit sur smartphone et n'est pas développeur).
- Projet : mandats signés pour agents IA, en extension de MCP. Code Python, dépendances : `cryptography`, `mcp` (v2 : `from mcp.server.mcpserver import MCPServer`).
- Crypto : signatures hybrides Ed25519 + ML-DSA-65 (v0.3), identité rotative à pré-rotation (v0.4, ZYON Q). Concurrence : `docs/CONCURRENCE.md`. Le dépôt est PUBLIC : ne jamais y mettre de liste de contacts ni de stratégie commerciale nominative. Recherche quantique et cimetière : `docs/RECHERCHE_QUANTIQUE.md`.
- Avant de déclarer un changement terminé : skill `zyon-tests` (les deux suites à `0 ECHEC`).
- Tout changement touchant signature, mandat, preuve de possession, révocation, état ou pont MCP : skill `zyon-securite` et au moins un test adversarial nouveau.
- Ne jamais commiter de clé privée, de `wallet.json` ni d'état (`*.key`, `*_state.json`).
- Aucune dépense, aucun message à un tiers, aucune publication sans accord explicite de l'utilisateur.
- Classe les affirmations importantes : PROUVÉ / HYPOTHÈSE / INCONNU.
