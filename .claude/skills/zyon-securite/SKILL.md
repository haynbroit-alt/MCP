---
name: zyon-securite
description: Revue de sécurité ciblée du protocole Zyon et checklist des invariants à préserver. À utiliser avant toute fusion qui touche la signature, les mandats, la preuve de possession, la révocation, l'état persistant ou le pont MCP, ou sur « audit », « est-ce sûr », « cherche des failles ».
---
# Sécurité Zyon

## Invariants (aucune modification ne doit en casser un)
1. Le pont MCP n'expose **aucun** outil capable de créer, signer, élargir ou modifier un mandat. Le LLM ne cite qu'un `mandate_id`.
2. Toute capacité `write` exige : signature humaine valide, `iss` = hash de `iss_pub`, émetteur de confiance, `aud` = ce service, non expiré, capacité dans `scope`, `amount` ≤ `max_amount`, preuve de possession par la clé `sub`, nonce jamais vu et non révoqué.
3. La preuve de possession couvre `nonce + capability + args_hash` : modifier un argument invalide la preuve.
4. Les nonces consommés et les révocations sont persistés **avant** l'exécution de l'action (écriture atomique).
5. L'agent vérifie chaque reçu : signature du service, `args_hash`, `service` = ID du manifeste.
6. Toute comparaison se fait sur une sérialisation canonique (`canon`) ; ne jamais signer du JSON non canonique.
7. Clés privées et portefeuille : fichiers en mode 600, jamais commités (`.gitignore`).

## Méthode de revue
- Pour chaque changement, écris l'attaque qu'il pourrait ouvrir, puis un test adversarial dans `test_zyon.py` ou `test_mcp.py` qui la prouve bloquée.
- Pistes encore peu couvertes : accès concurrents à `State.consume`, écarts d'horloge (`CLOCK_SKEW_S`), JSON malformé ou géant, types inattendus (`amount` en chaîne, `scope` non liste), déni de service par croissance de l'état.
- Classe chaque constat : PROUVÉ (test qui échoue/passe), HYPOTHÈSE, INCONNU. Ne déclare jamais un protocole « sûr » : dis ce qui a été testé.
- Une faille trouvée bloque la fusion jusqu'à son test et sa correction.
