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

## EXP-03 — Revue exigeante : Zyon tient-il hors du laboratoire ? (6 décembre 2026)
Mesures sur la machine de test (Linux, Python 3.12). PROUVÉ = mesuré ou testé ici.
| Constat | Preuve | Gravité | Statut |
|---|---|---|---|
| Le journal AP2 réécrivait tout le fichier à chaque ajout : 41 ms et 11,8 Mo réécrits à la 1000ᵉ entrée, donc environ 1,2 Go par ajout à 100 000 entrées | mesuré | élevée | **corrigé** : ajout en fin de fichier, 2 ms constants |
| Écriture des clés, du portefeuille et du journal non atomique : une coupure pouvait laisser un fichier tronqué | lecture du code | élevée | **corrigé** : fichier temporaire protégé, `fsync`, puis remplacement ; dernière ligne coupée = refus explicite |
| L'heure d'une attestation est déclarée par l'attesteur lui-même : la promesse « prouve QUAND » repose sur sa bonne foi | lecture du code | élevée | **corrigé (expérimental)** : `proven_attestation_time` ne fait confiance qu'à k témoins distincts ; reste à faire : témoins réels et horodatage qualifié eIDAS |
| Une attestation pèse environ 11,8 Ko (deux signatures hybrides) ; un mandat 7,5 Ko | mesuré | moyenne | accepté : coût du post-quantique ; à comparer à SLH-DSA/LMS |
| `zyon_transparence` garde tout en mémoire, sans fichier | lecture du code | moyenne | expérimental assumé |
| Pas de TLS, pas d'audit externe, un seul mainteneur | constat | élevée pour un usage réel | à traiter avant tout client |
| Adoption : 0 étoile, 0 fork, 0 utilisateur connu | API GitHub | **la plus grave** | seule réponse : des conversations avec de vrais acteurs |
| Signature hybride : environ 1 ms ; preuve d'inclusion sur 20 000 entrées : 10 ms | mesuré | — | suffisant pour un pilote |

## EXP-04 — Horodatage prouvé par des témoins (6 décembre 2026)
- **Hypothèse.** On peut prouver qu'une attestation existait « au plus tard à l'heure T » sans croire l'attesteur ni le teneur du journal, si k témoins indépendants cosignent une tête de journal qui la contient.
- **Expérience.** `test_horodatage.py` : attesteur qui antidate de 10 ans, faussaire de 2035 qui veut se dater de 2026, témoin menteur, témoin compté deux fois, témoin inconnu, cosignature d'une autre tête ou modifiée.
- **Résultat (PROUVÉ en laboratoire).** 13 tests, 0 échec. L'heure prouvée est la k-ième plus petite heure de témoin : jusqu'à k-1 témoins menteurs ne peuvent pas la faire reculer.
- **Limite.** On prouve « au plus tard », pas « au plus tôt » (il faudrait une source d'aléa publique datée, type balise drand). Pour « harvest now, forge later », c'est la bonne borne : le faussaire veut antidater, pas postdater. La valeur juridique dépend de qui sont les témoins : une banque ou un prestataire qualifié eIDAS vaut plus qu'un serveur anonyme.

## EXP-05 — Niveau ML-DSA-87 pour la défense (6 décembre 2026)
- **Hypothèse.** Zyon peut offrir le niveau de signature exigé par la NSA (CNSA 2.0 : ML-DSA-87) sans casser l'existant ni ouvrir de dégradation entre niveaux.
- **Expérience.** `test_cnsa.py` : clés `hyb2:` (Ed25519 + ML-DSA-87), service avec `min_pq_level=87`, et attaques (signature relabellisée, moitié 65 glissée sous une clé 87, clé relabellisée, humain, agent ou service de niveau 65 face à une politique 87).
- **Résultat (PROUVÉ, mesuré).** 16 tests, 0 échec ; toutes les anciennes suites inchangées.
| | ML-DSA-65 (défaut) | ML-DSA-87 |
|---|---|---|
| mandat | 7 462 o | 10 073 o (+35 %) |
| signer | 0,95 ms | 1,44 ms |
| vérifier | 0,45 ms | 0,71 ms |
- **Limites honnêtes (vérifiées depuis dans la FAQ NSA, voir EXP-06).** Zyon n'est pas « conforme CNSA » : CNSA 2.0 vise ML-DSA-87 seul (ou LMS/XMSS) et SHA-384/512, alors que Zyon ajoute Ed25519 (hors CNSA) et utilise SHA-256 pour les identifiants et les journaux. Pour un client défense, il faudrait un mode « ML-DSA-87 seul + SHA-384 », puis une évaluation officielle. Aucune certification n'est revendiquée.

## EXP-06 — Profil CNSA strict : ML-DSA-87 seul + SHA-384 (6 décembre 2026)
- **Source (PROUVÉ, lu).** FAQ NSA CNSA 2.0 : ML-DSA-87 pour tous les niveaux de classification ; SHA-384 ou SHA-512 ; seuls les hybrides identifiés par la NSA comptent. https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF
- **Ce qui a été fait.** Nouveau préfixe `cnsa2:` (clé et signature ML-DSA-87 seules), ID `zyon5:` en SHA-384, hachage SHA-384 des arguments, de la preuve de possession et de la chaîne de reçus quand le service est `cnsa2:`, option `cnsa_strict` côté service et client. Le mode par défaut est inchangé.
- **Résultat (PROUVÉ, mesuré).** `test_cnsa.py` : 33 tests, 0 échec (17 nouveaux, dont 10 adversariaux : relabellisation de signature ou de clé dans les deux sens, ajout d'une clé Ed25519, humain, agent ou service hybride refusé, preuve de possession en SHA-256 refusée). Toutes les autres suites inchangées. Mandat CNSA : 9 966 o ; signer 1,9 ms ; vérifier 0,6 ms.
- **Limites (PROUVÉ).** Le journal d'attestations AP2 et le journal de transparence restent en SHA-256 et en hybride : ils ne font pas partie du profil strict. L'identité rotative (pré-rotation) n'a pas de variante CNSA.
- **Statut.** Aligné sur les algorithmes de CNSA 2.0. NON évalué, NON certifié (pas de CMVP/FIPS 140-3 de la bibliothèque utilisée dans ce contexte, pas d'homologation). Ne jamais écrire « conforme ».


## EXP-07 — Validation FIPS 140-3 de ML-DSA (6 décembre 2026)
- **Question.** Une bibliothèque ML-DSA validée FIPS 140-3 existe-t-elle, et Zyon l'utilise-t-il ?
- **Modules validés trouvés (PROUVÉ, pages NIST CMVP lues).** Tous FIPS 140-3, niveau 1, actifs, ML-DSA KeyGen/SigGen/SigVer dans la liste approuvée :
  - #5586 OpenSSL FIPS Provider (OpenSSL Corporation), validé le 13/11/2026, fin 12/11/2031. SHA2-384 aussi approuvé.
  - #5595 AWS-LC 4 Cryptographic Module, fin 18/11/2031.
  - #5523 Chainguard FIPS Provider for OpenSSL, fin 14/09/2031.
- **Non confirmé (INCONNU).** Les pages CMVP ne nomment pas les jeux de paramètres : ML-DSA-87 n'y est pas écrit noir sur blanc (à lire dans le certificat d'algorithme CAVP associé).
- **Zyon aujourd'hui (PROUVÉ, mesuré).** `cryptography` 50.0.1 avec son OpenSSL 4.0.2 embarqué : ce n'est PAS un module validé. Le profil CNSA strict tourne donc hors périmètre FIPS.
- **Chemin (HYPOTHÈSE, à tester).** Construire `cryptography` contre un OpenSSL système qui charge le fournisseur FIPS 3.5.9 (#5586) en mode approuvé, puis vérifier que ML-DSA-87 et SHA-384 passent par ce fournisseur. Alternative : une image Chainguard avec le fournisseur #5523.

## EXP-08 — ZML, le langage des mandats (6 décembre 2026)
- **Hypothèse.** Un humain non développeur peut écrire et relire un mandat sans JSON, et ce qu'il lit est exactement ce qu'il signe.
- **Ce qui a été fait.** `zyon_langage.py` : `parse`, `compile_mandate`, `render`, `explain` ; commandes `zyon-wallet zml` et `zyon-wallet show`.
- **Résultat (PROUVÉ, testé).** `test_langage.py` : 50 tests, 0 échec, dont un aller-retour texte → mandat signé → texte et 40 cas refusés (doublons, plafond négatif, infini ou booléen, durée hors limites, lettre cyrillique, caractère d'inversion de sens, valeur de verrou objet ou nulle, mandat modifié après signature).
- **Faille trouvée et corrigée pendant l'expérience (PROUVÉ).** Une deuxième ligne `plafond` écrasait la première au lieu d'être refusée. Un agent qui prépare le texte aurait pu cacher un plafond énorme en bas du fichier. Corrigé, test ajouté.
- **Limites (HYPOTHÈSE).** La lisibilité par un non-développeur n'a pas été testée sur de vraies personnes. Pas de budget cumulé ni de conditions (« seulement le lundi ») : un mandat reste un appel unique.

## EXP-09 — Pseudonymes par service (6 décembre 2026)
- **Hypothèse.** Un humain peut avoir une identité différente et sans lien chez chaque service, sans rien stocker de plus et sans changer le protocole, tout en gardant la possibilité de prouver lui-même le lien en cas de litige.
- **Ce qui a été fait.** `zyon_anonyme.py` : secret maître, dérivation HKDF-SHA-384 d'une clé hybride (ou CNSA) par service, preuve de lien volontaire signée par les deux pseudonymes.
- **Résultat (PROUVÉ, testé).** `test_anonyme.py` : 20 tests, 0 échec, dont 9 adversariaux (pseudonyme de A refusé chez B, usurpation du pseudonyme d'autrui, preuve à une seule signature, déclaration modifiée, mauvais ID attendus).
- **Antériorité (de mémoire, HYPOTHÈSE).** Les identifiants « par relation » existent ailleurs (DID par paire, adresses e-mail masquées, dérivation de clés de portefeuilles). La nouveauté tentée ici est leur application aux mandats d'agents, en post-quantique, avec une preuve de lien à la demande.
- **Limites (PROUVÉ par construction).** L'anonymat porte sur la clé seulement : un même agent, un IBAN verrouillé, des montants ou des heures permettent de recouper. Le secret maître est un point unique de perte. L'impossibilité de relier deux pseudonymes repose sur HKDF et n'a pas fait l'objet d'une analyse externe.

## EXP-10 — La laisse (battement humain) et l'anonymat de l'agent (6 décembre 2026)
- **Problème.** Un agent autonome garde ses pouvoirs tant que ses mandats ne sont pas expirés ou révoqués un par un, service par service. Si l'humain disparaît (téléphone volé, hôpital, voyage) ou si l'agent dérape, personne ne coupe.
- **Idée.** Chaque mandat peut porter l'ancre d'une chaîne de hachage. Chaque période, l'humain donne à l'agent la valeur suivante de la chaîne (le « battement ») ; le service accepte seulement si le battement correspond à la période en cours. Arrêter de battre coupe tout, partout, sans contacter personne.
- **Antériorité (de mémoire, HYPOTHÈSE).** Les chaînes de hachage sont anciennes (Lamport 1981, S/KEY, PayWord). NOVOMODO (Micali, 2002) les utilise pour la validité quotidienne de certificats. À ma connaissance, aucun protocole de mandats d'agents (AP2, ACP, x402, Visa TAP, Mastercard VI) n'a de « laisse de l'homme mort » ; à vérifier par une recherche dédiée.
- **Résultat (PROUVÉ, testé).** `test_laisse.py` : 39 tests, 0 échec (battement absent, d'hier, inventé, d'une autre laisse, mal formé ; laisse terminée ou future ; laisse remplacée ou retirée du mandat ; structures invalides ; profil CNSA ; coût maximal 3 650 périodes). `test_mcp.py` : la laisse marche à travers le pont MCP, et la graine n'est dans aucun fichier lu par l'agent. ZML : directive `laisse N x PERIODE`, affichée par `explain`.
- **Deux failles trouvées et corrigées pendant l'expérience (PROUVÉ).** (1) `True` accepté comme nombre de périodes. (2) Conception : la graine allait être rangée dans `wallet.json`, que lit l'agent ; il aurait pu fabriquer ses propres battements. Graine déplacée dans `laisse.json`.
- **Anonymat de l'agent (PROUVÉ, testé).** ID de l'agent différent par service ; avec les pseudonymes humains et des graines de laisse dérivées par service, ce que voit A ne contient aucun identifiant utilisé chez B.
- **Limites (HYPOTHÈSE).** Si l'agent tourne sur la même machine avec accès à `laisse.json` ou `human.key`, la laisse ne protège pas : la graine doit vivre sur le téléphone de l'humain. Le service doit avoir une horloge juste (tolérance : aucune). Une laisse ne remplace pas la révocation immédiate : elle borne le pire cas à une période.

## EXP-11 — Antériorité de la laisse (6 décembre 2026)
- **Verdict : REFORMULÉE.** Le principe « l'agent perd ses droits quand les battements cessent » existe déjà. Ce qui reste propre à Zyon est une combinaison, pas le principe.
- **Antériorité la plus proche (PROUVÉ, lue).** HBHC, « Heartbeat-Bound Hierarchical Credentials: Cryptographic Revocation for AI Agent Swarms », arXiv:2605.20704 (mai 2026) : un agent parent signe un battement (ECDSA + SHA-256) à chaque période ; ses descendants perdent leurs droits quand il s'arrête ; vérification hors ligne. Les auteurs excluent explicitement l'adversaire quantique. Battement émis par un agent orchestrateur, pas par un humain ; pas de paiements, pas de pseudonymes.
- **Antériorité encore plus proche, trouvée ensuite (PROUVÉ, lue).** Proposition A2A n° 2323 « Autonomy Envelope + liveness-gated authority » (7 octobre 2026, un auteur indépendant, non adoptée) : l'autorité de l'agent, y compris un plafond par transaction et un budget cumulé, est suspendue quand ses battements cessent. Battements signés EdDSA par la clé de l'AGENT (pas de l'humain), pas de post-quantique, pas de pseudonymes. L'auteur précise qu'un battement prouve l'usage récent de la clé de l'agent, pas sa sûreté.
- **Autres (PROUVÉ, lus).** RedSwitch (service hébergé, l'humain confirme par e-mail ou Telegram, aucune cryptographie, vérification par leur serveur). Delego (contrat Stellar : battement du propriétaire, une adresse de secours reprend l'allocation ; vérification sur chaîne). Brevet USPTO 12650895 « Deactivating malfunctioning AI agents » (battements d'agents, titre seul lu).
- **Ce que Zyon a et que ces travaux n'ont pas (d'après ce qui a été lu).** (1) Le battement vient de l'HUMAIN (chez A2A n° 2323 et HBHC, c'est un agent qui bat : la laisse y prouve que l'agent est vivant, chez Zyon que l'humain est présent) et est scellé dans un mandat de dépense signé par lui. (2) Chaîne de hachage SHA-384 : post-quantique, aucune signature par battement, 48 octets, compatible CNSA. (3) Vérification par le service sans aucun contact ni échange de défi. (4) Laisse dérivée par service : battements non reliables entre services. (5) Affichée dans le texte ZML que l'humain relit.
- **Faiblesse commune (PROUVÉ par construction).** Voler la graine (Zyon) ou la clé de battement (HBHC) permet de battre à la place du propriétaire. Un humain peut aussi donner d'avance des battements futurs, ce qui allonge la laisse.
- **Probabilité que personne n'ait publié exactement cette combinaison : 50 % (HYPOTHÈSE, revue à la baisse après A2A n° 2323).** Recherche faite sur le web ouvert, pas dans les bases de brevets.

## EXP-12 — Garde-laisse pour agents hors Zyon (6 décembre 2026)
- **Besoin.** Tester la laisse sur un agent réel qui dépense de l'argent sur un service qui ne connaît pas Zyon, sans risque de casser son fonctionnement.
- **Ce qui a été fait.** `zyon_garde.py` : l'agent consulte la laisse avant chaque action. Mode observation (24 h recommandées) : rien n'est bloqué, chaque décision est notée « autorisé » ou « aurait bloqué » avec sa raison ; `bilan()` résume. Mode blocage ensuite.
- **Règle de sûreté (PROUVÉ, testée).** Vendre, fermer une position, stop-loss, annuler : jamais bloqués, pour qu'une laisse ne puisse pas empêcher de sortir d'un marché.
- **Résultat (PROUVÉ, testé).** `test_garde.py` : 18 tests, 0 échec (fichier de battements absent ou corrompu, battement d'une autre laisse, laisse terminée, mode inconnu, laisse mal formée).
- **Limite (PROUVÉ par construction).** Garde interne = fusible contre une panne ou un humain absent, pas contre un agent compromis qui l'ignore.


## EXP-13 — Faille de la période 0 de la laisse (7 décembre 2026)
- **Constat (PROUVÉ en test réel)** : en v1, l'ancre vaut H^n(graine) et le battement de la période i vaut H^(n−i)(graine). À i = 0, le battement **est** l'ancre, écrite dans le mandat que l'agent lit. Pendant toute la première période, un agent pouvait donc se fabriquer le battement sans l'humain.
- **Découverte** : en vérifiant un battement transmis lors du test en mode observe d'un agent réel : il était identique à l'ancre.
- **Correction** : laisse v2 (`"v": 2`), ancre = H^(n+1)(graine), vérification H^(i+1)(battement) = ancre. Aucun battement n'est public. Les laisses v1 restent lues mais leur période 0 est refusée (`leash_first_period_public`) ; à partir de la période 1, elles restent sûres.
- **Tests** : 15 nouveaux tests dans `test_laisse.py` (ancre présentée comme battement, versions invalides, v1 en période 0 et 1) ; page `tools/battement.html` vérifiée contre Python dans les deux sens.
- **Leçon** : une chaîne de hachage doit toujours garder un cran entre l'ancre publique et le premier secret révélé.
