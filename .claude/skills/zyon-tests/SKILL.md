---
name: zyon-tests
description: Lance et interprète toute la suite de tests Zyon (cœur cryptographique + pont MCP de bout en bout). À utiliser après toute modification de zyon.py, zyon_mcp.py, zyon_wallet.py ou demo_shop.py, ou quand on demande « est-ce que ça marche », « lance les tests », « vérifie ».
---
# Tests Zyon

1. Dépendances : `pip install -r requirements.txt` (si `import cryptography, mcp` échoue).
2. Cœur : `python3 test_zyon.py` (attendu : `69 OK / 0 ECHEC` ou plus).
3. Bout en bout : `timeout 120 python3 test_mcp.py` (attendu : `14 OK / 0 ECHEC` ou plus ; il lance 4 processus et occupe le port 18765).
4. Rapporte le compte exact OK/ECHEC de chaque suite. Ne dis jamais « tout passe » sans avoir vu `0 ECHEC` dans la sortie.
5. Sur un ECHEC, distingue une **faille de sécurité** (une attaque n'est plus bloquée : priorité absolue, ne pas fusionner) d'un **test mal écrit** (attente fausse : corrige le test et explique pourquoi en une phrase).
6. Toute nouvelle fonctionnalité doit ajouter au moins un test normal et un test adversarial (voir le skill `zyon-securite`).
