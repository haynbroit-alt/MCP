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
