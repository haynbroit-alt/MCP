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
8. Post-quantique : une clé `hyb1:` exige une signature `hyb1:` dont **les deux** moitiés (Ed25519 et ML-DSA-65) vérifient. Jamais de « l'une ou l'autre ».
9. Anti-dégradation : `require_pq=True` par défaut côté service et client ; ne jamais le désactiver par défaut.
10. L'ID se calcule sur la clé hybride entière (SHA-256 complet, 256 bits, jamais tronqué : voir EXP-01) : toute substitution d'une moitié change l'ID.
11. Journal : chaque reçu porte `seq` et `prev` (hash du reçu précédent), créés sous verrou. Ne jamais réécrire ni supprimer une ligne du journal.
12. Identité rotative : une rotation n'est valide que si la nouvelle clé a pour hash l'engagement `n` précédent ET signe l'événement. Un journal de clés ne peut que s'allonger ; toute divergence est conservée comme preuve (`duplicity`).
13. Arguments vérifiés contre la signature de la fonction **avant** la consommation du mandat (une erreur ne brûle pas le mandat).
14. Plafond : il porte sur le champ `amount_field` déclaré (défaut `amount`) ; absent, négatif, non numérique, NaN ou infini = refus. Seul `amount_field: None` explicite dispense du plafond.
15. `bind` : chaque argument verrouillé par l'humain doit être présent, égal ET de même type ; vérifié avant la consommation du nonce. Un mandat sans `bind` reste valable pour tout bénéficiaire (le dire dans la doc).
16. Mandat absent = `mandate_missing` (oubli) ; mandat présent mais forgé = `mandate_bad_signature` (attaque). Ne jamais confondre les deux messages.
17. AP2 (`zyon_ap2`) : on signe l'empreinte SHA-256 du jeton **exact**, jamais un jeton reformaté ; attesteur et teneur de journal hybrides obligatoires ; le journal se vérifie depuis l'origine (`seq`, `prev`, signature de chaque entrée) et se recharge en échec fermé (`ledger_corrupted`).
18. Transparence (expérimental) : hachage RFC 6962 avec préfixes 0x00 (feuille) / 0x01 (nœud), sinon attaque par seconde préimage ; un témoin ne contresigne jamais une tête plus petite (`head_rollback`), de même taille mais autre racine (`equivocation`) ou sans preuve de cohérence valide (`history_rewritten`).
19. Heure : ne jamais présenter le champ `ts` d'une attestation comme une preuve. Seule `proven_time` (k témoins de confiance distincts, k-ième plus petite heure, cosignatures vérifiées) donne une heure prouvée, et seulement « au plus tard ».
20. Niveaux : le préfixe de la signature doit être exactement celui de la clé (`hyb1:` = 65, `hyb2:` = 87) ; l'ID hache la clé avec son préfixe ; `min_pq_level` est vérifié pour l'émetteur, l'agent et le service. Ne jamais écrire « conforme CNSA » : Ed25519 et SHA-256 n'en font pas partie.
21. Profil CNSA strict (`cnsa2:`) : ML-DSA-87 seul, aucune moitié Ed25519 ; ID `zyon5:` = SHA-384 de la clé ; arguments, preuve de possession et chaîne de reçus hachés en SHA-384 dès que la clé du SERVICE est `cnsa2:` ; `cnsa_strict=True` refuse toute clé non `cnsa2:` (émetteur, agent, service). Une signature d'un profil n'est jamais acceptée pour une clé d'un autre profil. Le journal AP2 et la transparence restent en SHA-256 : hors périmètre strict. Écrire « aligné sur les algorithmes CNSA 2.0 », jamais « conforme » ni « certifié ».
22. ZML (`zyon_langage`) : analyse en échec fermé (directive inconnue, doublon, valeur hors format = refus, jamais d'écrasement silencieux) ; mots-clés ASCII exacts ; caractères de contrôle et invisibles refusés ; valeurs de verrou en JSON scalaire, type conservé. Le texte montré à l'humain vient de `explain()`, qui vérifie la signature puis réécrit le mandat signé : ne jamais afficher un texte ZML fourni par l'agent comme « ce qui a été signé ».
23. Pseudonymes (`zyon_anonyme`, expérimental) : dérivation HKDF-SHA-384 du secret maître avec séparation de domaine (version, niveau, ID du service) ; jamais deux services ni deux niveaux sur la même clé ; secret maître de 32 octets exactement, en mode 600. `verify_link` exige les DEUX signatures sur la même déclaration et des ID égaux au hash de leurs clés. Ne jamais promettre l'anonymat du comportement (montants, verrous, agent, heures).
24. Laisse : v2 (`"v": 2`, ancre = H^(n+1)(graine)) : le battement de la période i vérifie H^(i+1)(battement) = ancre, donc AUCUN battement n'est égal à l'ancre publique ; v1 (5 champs, ancre = H^n) : la période 0 est refusée (`leash_first_period_public`, son battement serait l'ancre, lisible par l'agent) ; SHA-384 avec préfixe de domaine ; seule la période en cours est acceptée, sans délai de grâce ; laisse terminée ou pas commencée = `leash_expired` ; structure stricte (5 champs en v1, 6 en v2 avec `v` entier = 2, entiers non booléens, ancre de 96 hex) ; vérifiée AVANT la consommation du nonce. La graine ne doit JAMAIS se trouver dans un fichier lu par l'agent ou envoyé au service (`laisse.json` séparé ; l'agent ne lit que `battements.json`).
25. Anonymat de l'agent : ID dérivé avec le domaine `agent|<service>`, distinct de l'ID humain dérivé du même secret ; un mandat émis pour l'agent-chez-A est refusé s'il est présenté par l'agent-chez-B.
26. Garde-laisse (`zyon_garde`) : ne lève jamais d'exception vers l'agent (fichier absent ou corrompu = battement manquant) ; mode `observe` n'exécute jamais de blocage, mode `enforce` bloque ; les actions de réduction de risque (vente, fermeture, stop-loss, annulation) ne sont JAMAIS bloquées ; une action inconnue est traitée comme risquée. Toujours dire que c'est un fusible interne, pas une barrière contre un agent compromis.

## Méthode de revue
- Pour chaque changement, écris l'attaque qu'il pourrait ouvrir, puis un test adversarial dans `test_zyon.py` ou `test_mcp.py` qui la prouve bloquée.
- Pistes encore peu couvertes : identité rotative des agents (absente), témoins des journaux de clés (absents), témoins de journal (absents), taille des mandats hybrides face aux limites HTTP, accès concurrents à `State.consume`, écarts d'horloge (`CLOCK_SKEW_S`), JSON malformé ou géant, types inattendus (`amount` en chaîne, `scope` non liste), déni de service par croissance de l'état.
- Classe chaque constat : PROUVÉ (test qui échoue/passe), HYPOTHÈSE, INCONNU. Ne déclare jamais un protocole « sûr » : dis ce qui a été testé.
- Une faille trouvée bloque la fusion jusqu'à son test et sa correction.
