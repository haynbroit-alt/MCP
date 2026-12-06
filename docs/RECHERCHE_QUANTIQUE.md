# Zyon face au quantique : recherche et verdicts (décembre 2026)

Légende : **PROUVÉ** (test exécuté ou source citée) · **HYPOTHÈSE** · **INCONNU** · *(mémoire)* = cité de mémoire, à vérifier.

## Conclusion d'abord
| Axe | Verdict | Statut |
|---|---|---|
| 1. Cryptographie post-quantique | **RETENUE** | implémentée en v0.3 (hybride Ed25519 + ML-DSA-65), 19 nouveaux tests |
| 2. « Identité quantique » (QKD, authentification quantique) | **ÉCARTÉE**, puis **REFORMULÉE** en « identité post-quantique avec rotation des clés » | **implémentée en v0.4 (ZYON Q)**, 18 nouveaux tests |
| 3. « Preuves quantiques » | **REFORMULÉE** en « preuves d'exécution post-quantiques » | première brique en v0.3 (journal chaîné par hash) |

---

## 1. Cryptographie post-quantique : RETENUE et implémentée

**Ce qui est vraiment menacé.** Un ordinateur quantique capable de faire tourner l'algorithme de Shor casserait Ed25519 : il pourrait forger des signatures. Mais les mandats Zyon vivent quelques minutes ou quelques heures. Le vrai risque est ailleurs :
- **Les identités sont permanentes.** Un Zyon ID est le hash d'une clé, et il dure des années.
- **Les reçus servent de preuves pendant des années.** Un reçu signé en 2027 doit encore prouver quelque chose en 2040. Si Ed25519 tombe, n'importe qui pourra fabriquer de « vrais » faux reçus du passé. **C'est la raison principale de passer au post-quantique.**

**Calendrier (PROUVÉ via des sources secondaires).** Selon des analyses de la version finale du NIST IR 8547 (octobre 2026), les signatures RSA, ECDSA et EdDSA sont dépréciées après 2030 et interdites après 2035. Les schémas hybrides ne seraient pas visés par cette interdiction. Je n'ai pas lu le texte final du NIST lui-même ; il reste à le confirmer.
Sources : [CSA Research Note](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/) · [postquantum.com](https://postquantum.com/security-pqc/nist-ir-8547-final/) · [Entrust (version brouillon 2024)](https://www.entrust.com/es/blog/2024/12/nists-urgent-call-deprecating-traditional-crypto-by-2030)

**Choix technique : hybride Ed25519 + ML-DSA-65 (FIPS 204).**
- **Pourquoi hybride.** ML-DSA est récent : une faille d'implémentation ou une avancée de cryptanalyse reste possible. Avec l'hybride, un faussaire doit casser **les deux** algorithmes.
- **Pourquoi ML-DSA-65.** C'est le niveau intermédiaire du standard, et il est disponible nativement dans `cryptography` 50 (OpenSSL 4.0). Il n'ajoute aucune dépendance.

**Ce que la v0.3 garantit (PROUVÉ, tests exécutés) :**
- Une clé hybride exige une signature hybride. Une signature amputée de sa moitié ML-DSA est refusée.
- Une moitié valide ne suffit pas : Ed25519 valide avec ML-DSA faux est refusé, et l'inverse aussi.
- L'ID engage la clé entière. Remplacer la moitié ML-DSA par la sienne change l'ID, donc c'est refusé.
- **Protection contre la dégradation.** Par défaut (`require_pq=True`), le service refuse un humain ou un agent qui signe en classique seul, et le client refuse un service non post-quantique.
- La compatibilité v0.2 reste possible si on la demande explicitement, et les anciennes clés se relisent.

**Coût mesuré (PROUVÉ, sur cette machine) :**
| | Classique (v0.2) | Hybride (v0.3) |
|---|---|---|
| Taille d'un mandat | 400 o | 7 428 o (×18) |
| Signer | 0,03 ms | 0,80 ms |
| Vérifier | 0,09 ms | 0,25 ms |
| Signature ML-DSA-65 seule | — | 3 309 o (conforme FIPS 204) |

La différence est négligeable pour un appel réseau. La taille compte si on stocke des millions de reçus (voir l'axe 3).

**Reste à faire.** Rotation et migration des clés (voir l'axe 2). Option SLH-DSA (FIPS 205, fondée uniquement sur des hash, la plus conservatrice) pour les reçus archivés à très long terme, au prix de signatures bien plus grosses *(mémoire : environ 8 Ko pour le jeu de paramètres le plus compact)*.

---

## 2. « Identité quantique » : ÉCARTÉE, puis REFORMULÉE

**Idée examinée.** Identifier les agents et les services par des mécanismes quantiques : distribution quantique de clés (QKD), authentification quantique, états impossibles à cloner.

**Procès.**
- **Physique et infrastructure.** La QKD exige du matériel photonique dédié (sources de photons uniques, détecteurs), souvent une liaison point à point. Elle ne peut pas tourner sur un ordinateur classique. Un agent IA vit dans un centre de données ou sur un téléphone : aucun accès à un canal quantique.
- **Position des agences (PROUVÉ).** En janvier 2024, l'ANSSI, le BSI, la NLNCSA et l'agence suédoise ont publié une position commune. La QKD n'y est utilisable que dans des cas de niche, elle n'est pas encore assez mûre côté sécurité, et la priorité reste la migration vers la cryptographie post-quantique.
  Sources : [ANSSI — Position Paper on QKD](https://cyber.gouv.fr/en/publications/jointly-led-international-publications/position-paper-on-quantum-key-distribution/) · [BSI](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Quantum_Positionspapier.html) · [ANSSI — usages et limites](https://cyber.gouv.fr/actualites/la-distribution-quantique-de-cle-son-utilisation-et-ses-limites)
- **Logique.** La QKD sert à échanger des clés, pas à prouver une identité. Elle a elle-même besoin d'un canal classique authentifié, donc on retombe sur des signatures, post-quantiques de préférence.

**Verdict : ÉCARTÉE** pour Zyon (inscrite au cimetière).

**Version reformulée, RETENUE : identité post-quantique avec rotation des clés.**
- **Problème réel.** Un Zyon ID est lié à une seule clé. Si la clé fuit, l'identité meurt. Et on ne peut pas migrer vers un futur algorithme sans changer d'identité.
- **Solution envisagée.** Un journal d'événements de clé : l'ID initial engage le hash de la **prochaine** clé (pré-rotation), et chaque rotation est signée par l'ancienne clé et révèle la nouvelle.
  - Un voleur de la clé courante ne peut pas prendre le contrôle, car il ne connaît pas la clé suivante, dont seul le hash est publié.
  - Le mécanisme ne repose que sur des hash, déjà considérés comme résistants au quantique.
  - Il permet de changer d'algorithme sans changer d'identité (agilité).
- **Antériorité.** KERI (Key Event Receipt Infrastructure) utilise déjà la pré-rotation *(mémoire)*. Zyon doit s'en inspirer ou s'y raccorder, pas le réinventer.
- **Probabilité que ce soit utile aux premiers clients : 40 % (HYPOTHÈSE).** C'est surtout utile pour des identités de service de longue durée.

### Implémentée en v0.4 « ZYON Q » (PROUVÉ, tests exécutés)
- **Identité stable.** Une identité `zyonr:` est le hash de l'événement de naissance ; elle ne change jamais, même quand la clé change.
- **Pré-rotation.** Chaque rotation révèle une clé dont le hash avait été engagé, et l'événement est signé par cette nouvelle clé. Un voleur de la clé courante ne peut pas prendre l'identité.
- **Migration post-quantique sans rupture.** Une identité née avec une clé classique migre vers l'hybride en gardant son ID. Elle est refusée par les services tant qu'elle n'a pas migré.
- **Résistance à un attaquant quantique futur.** S'il casse la clé classique d'origine, il ne peut pas migrer à la place du propriétaire : il lui faudrait une clé dont le hash correspond à l'engagement, et le hash (SHA-256) résiste. Après la migration, la clé cassée est inutilisable.
- **Duplicité.** Si la clé pré-engagée fuit et que deux histoires valides divergent, le service le détecte et garde les deux versions comme preuve de compromission.
- **Sécurité du journal.** Un journal de clés modifié ou raccourci (retour en arrière) est refusé. Le journal est conservé après un redémarrage, et une identité rotative peut révoquer ses mandats.
- **Limites.**
  - Les agents n'ont pas encore d'identité rotative ; seuls les humains et les émetteurs en ont.
  - Il n'existe pas de témoins indépendants pour diffuser les journaux de clés.
  - Un mandat signé avant une rotation devient invalide et doit être réémis.

## ZYON Q : où en est l'intégration post-quantique
| Couche | Menace quantique | État |
|---|---|---|
| Signatures (mandats, reçus, manifestes, preuves de possession) | contrefaçon (Shor) | **fait** : hybride Ed25519 + ML-DSA-65 |
| Identité dans la durée | clé cassée = identité volée | **fait** : pré-rotation par hash et migration |
| Journal de reçus | réécriture de l'historique | **fait** : chaînage SHA-256 |
| Transport (confidentialité des mandats en transit) | « récolter maintenant, déchiffrer plus tard » | **à déployer** : HTTPS avec échange de clés hybride X25519MLKEM768. Le Python de cette machine embarque OpenSSL 3.5.9, qui le gère normalement (HYPOTHÈSE, non testé ici). C'est une affaire de configuration du serveur, pas de code Zyon. |
| Archivage très long terme | cryptanalyse future de ML-DSA | **option** : SLH-DSA (hash seulement) pour les reçus archivés |
| Agents à identité rotative | même risque que pour les humains | **à faire** |

---

## 3. « Preuves quantiques » : REFORMULÉE en preuves d'exécution post-quantiques

**Idée examinée.** Utiliser des « preuves quantiques » (preuves de quantumness, hasard certifié) pour prouver ce qu'un agent ou un service a fait.

**Procès.** Ces protocoles prouvent qu'un appareil *est* quantique ou qu'un nombre est vraiment aléatoire. Ils ne prouvent pas qu'une action a été exécutée correctement, et exigent un ordinateur quantique. **Partie quantique : ÉCARTÉE.**

**Question réelle.** Comment prouver ce qu'un service a exécuté, d'une façon qui résiste aux futurs ordinateurs quantiques ? Il y a trois niveaux, du moins cher au plus ambitieux.

| Niveau | Ce que ça prouve | Résistance quantique | Statut |
|---|---|---|---|
| A. Reçus signés en hybride | le service affirme avoir exécuté X | oui (hybride) | **fait** (v0.3) |
| B. Journal chaîné par hash | le service ne peut ni effacer, ni réécrire, ni montrer deux versions sans être pris | oui (SHA-256) | **fait** (v0.3) |
| C. Preuve d'exécution correcte (zk-STARK) | le calcul a vraiment respecté la règle (ex. montant ≤ plafond), sans révéler les données | plausible : STARK = hash seulement (HYPOTHÈSE) | à étudier |

**Ce que fait la v0.3 (PROUVÉ, tests exécutés).** Chaque reçu porte un numéro et le hash du reçu précédent ; la tête du journal est signée.
- Un reçu supprimé ou réécrit est détecté.
- Une **double version** (le service signe deux contenus différents sous le même numéro) devient une **preuve de mensonge** portable : deux reçus signés suffisent à accuser le service.
- 20 appels simultanés gardent des numéros uniques, et la chaîne survit au redémarrage.
- C'est le principe de Certificate Transparency, utilisé pour les certificats web *(mémoire : RFC 6962 / 9162)*.

**Limites honnêtes.**
- **Ce qui manque au journal.** Il prouve la *cohérence* des déclarations du service, pas que l'action a eu lieu dans le monde réel (que le colis est parti, par exemple).
- **Témoins.** Pour attraper une double version, deux clients doivent comparer leurs reçus. Il faut donc des « témoins » qui publient les têtes de journal. C'est à construire.
- **Le niveau C est cher aujourd'hui.** Générer une preuve STARK prend de quelques secondes à quelques minutes selon le calcul (HYPOTHÈSE, ordre de grandeur à mesurer). C'est réservé aux actions à forte valeur.
- **Les enclaves matérielles ne sont pas une échappatoire.** Les attestations d'enclaves (Intel TDX, AMD SEV-SNP, etc.) reposent aujourd'hui sur des signatures classiques. Elles ne sont donc pas post-quantiques (HYPOTHÈSE *(mémoire)*, à vérifier fournisseur par fournisseur).

---

## Hypothèses clés et expériences les moins chères
| Hypothèse | Probabilité (estimation) | Expérience la moins chère pour la réfuter |
|---|---|---|
| Des clients paieront pour des mandats « post-quantiques » dès maintenant | 15 % | Ajouter la question aux 10 entretiens : « le post-quantique compte-t-il dans votre choix ? » |
| Les reçus servant de preuves sur des années sont un vrai besoin (audit, litiges, conformité) | 45 % | Demander à 5 personnes en conformité ou audit combien de temps elles conservent les preuves d'actions automatisées |
| Le journal chaîné suffit sans témoins pour un premier client | 50 % | Proposer le journal seul à un pilote ; mesurer s'il demande une vérification indépendante |
| Une preuve STARK d'une règle simple (montant ≤ plafond) se génère en moins de 10 s sur un portable | 60 % | Prototype avec une bibliothèque STARK libre, 1 journée, 0 € |

**Point le plus faible de tout l'axe quantique.** Personne n'achète aujourd'hui « résistant au quantique » pour des agents IA. C'est une assurance, pas une douleur actuelle. Le post-quantique doit être un argument de confiance et de durabilité de Zyon, pas son pitch principal.

---

## Cimetière
| Idée | Cause de mort | Condition de retour |
|---|---|---|
| Nouveau protocole réseau ZPTP | concurrence de MCP et A2A, aucune adoption possible | un grand acteur l'adopte |
| QKD / authentification quantique pour identifier les agents | matériel photonique dédié, liaison point à point, agences européennes : niche et priorité au post-quantique | QKD disponible comme service courant, avec API authentifiée standard, jusqu'aux centres de données |
| Preuves de quantumness / hasard certifié comme preuves d'exécution | ne prouvent pas qu'une action a été exécutée ; exigent un ordinateur quantique | un usage précis de hasard vérifiable apparaît chez un client (tirage au sort, enchères) |
