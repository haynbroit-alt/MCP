# Journal du labo Zyon

Chaque entrée suit la même forme : hypothèse → expérience la moins chère capable de la réfuter → résultat → verdict → action. Les scripts sont dans `experiences/` et se relancent par n'importe qui.

## EXP-01 — Les identifiants Zyon sont-ils assez longs pour le post-quantique ? (6 décembre 2026)
- **Hypothèse.** Un Zyon ID tronqué à 26 caractères base64 (156 bits) atteint la sécurité visée de 2^128.
- **Expérience.** `experiences/exp01_collisions_id.py` mesure le nombre d'essais avant la première collision pour des hash tronqués de 20 à 36 bits, puis compare à la loi des anniversaires.
- **Résultat (PROUVÉ).** La loi se vérifie : ratio mesuré/théorie de 0,86 à 0,93 pour 28 à 36 bits ; les écarts à 20 et 24 bits viennent du petit nombre d'essais. Extrapolé à 156 bits : collision en 2^78 environ, et préimage quantique (Grover) en 2^78 environ.
- **Verdict : hypothèse RÉFUTÉE.** 2^78 est sous la cible NIST niveau 1 (2^128).
  - **Risque pratique faible (HYPOTHÈSE).** Grover se parallélise mal, et 2^78 opérations quantiques séquentielles restent hors de portée prévisible.
  - **Contradiction avec la promesse.** Ce chiffre contredit malgré tout la promesse « post-quantique » de Zyon.
- **Action.**
  - Les identifiants passent au SHA-256 complet (256 bits, 43 caractères) : collision et Grover en 2^128.
  - Trois tests ajoutés, dont le refus d'un ancien ID tronqué.
  - Coût : 17 caractères de plus par identifiant. Les anciens identifiants changent ; c'est sans conséquence pour un prototype sans utilisateur.

## EXP-02 — Un journal neutre peut-il prouver les actions d'agents sans qu'on fasse confiance à son teneur ? (6 décembre 2026)
- **Hypothèse.** Avec un arbre de Merkle au format RFC 6962 et des témoins indépendants, n'importe qui peut vérifier qu'une preuve (AP2, Visa TAP, Mastercard, ACP, x402, Zyon) est dans le journal, que le journal n'a fait que grandir, et détecter un teneur qui montre deux histoires.
- **Expérience.** `zyon_transparence.py` + `test_transparence.py` : vérification exhaustive des preuves d'inclusion et de cohérence de 1 à 33 entrées, puis attaques (jeton modifié, tête modifiée, histoire réécrite, retour en arrière, double jeu face à deux témoins).
- **Résultat (PROUVÉ en laboratoire).** 23 tests, 0 échec. Une preuve d'inclusion tient en quelques dizaines d'octets par niveau (log2 du nombre d'entrées), sans télécharger le journal.
- **Verdict : RETENUE comme expérience.** Non prouvé : performance à des millions d'entrées (tout est en mémoire), stockage persistant, réseau de témoins réel, intérêt des acteurs à déposer leurs preuves.
- **Prochaine expérience la moins chère.** Demander à 3 acteurs de l'écosystème s'ils déposeraient l'empreinte de leurs preuves dans un journal neutre cosigné par une banque ou un auditeur. Moins d'un oui sur trois : on garde le module en recherche et on n'en fait pas une offre.

## Pistes expérimentales en attente (aucune n'est prouvée)
| Piste | Idée | Expérience la moins chère | Probabilité d'utilité (HYPOTHÈSE) |
|---|---|---|---|
| Témoins bancaires | des banques contresignent les têtes du journal, comme témoins de confiance | demander à 1 banque partenaire d'un acteur agentique | 25 % |
| Preuve pour l'assurance | les assureurs excluent l'IA ; un journal de preuves rend le risque d'un agent mesurable et assurable | 2 entretiens avec des assureurs cyber | 20 % |
| Horodatage qualifié eIDAS | ancrer la tête du journal chez un prestataire d'horodatage qualifié européen (valeur juridique) | lire le règlement eIDAS 2 et chiffrer un horodatage par jour | 35 % |
| Signatures à hash seul (SLH-DSA / LMS) | ajouter une troisième famille, celle préférée par la NSA (CNSA 2.0), pour les têtes du journal | mesurer taille et temps avec la bibliothèque `cryptography` si disponible | 30 % |
| Preuves à divulgation nulle | prouver « montant ≤ plafond » sans révéler le montant au journal | prototype avec un engagement de Pedersen et une preuve d'intervalle | 10 % |
| Journal d'appels MCP | un serveur MCP dépose l'empreinte de chaque appel d'outil sensible | adaptateur de 50 lignes sur `zyon_mcp` | 40 % |
