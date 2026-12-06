# Positionnement de Zyon : une couche neutre, pas un concurrent (décembre 2026)

> **Règle.** Zyon ne se présente jamais comme concurrent d'AP2, de Visa, de Mastercard, de Stripe ou des projets libres ci-dessous. Il est la **couche de preuve neutre** qu'ils peuvent tous utiliser : il ajoute la signature post-quantique, le journal de transparence et les témoins indépendants, sans toucher à leur protocole. Le rôle visé est celui de *Certificate Transparency* pour le web : une infrastructure commune, que personne n'a intérêt à construire seul, et qui rend les preuves de tous vérifiables par tous.

## Conclusion d'abord
**Les mandats signés pour agents ne sont pas une idée originale (PROUVÉ).** Google AP2, les réseaux de cartes et au moins cinq projets libres font déjà de la délégation signée. Zyon ne peut pas gagner sur « mandat signé ». Il ne peut se différencier que sur ce que les autres semblent ne pas faire :
1. **Post-quantique de bout en bout** (signatures hybrides ML-DSA-65).
2. **Migration d'identité sans rupture** (pré-rotation : une identité née classique passe au post-quantique en gardant son ID).
3. **Preuves d'exécution vérifiables** (journal de reçus chaîné, preuve portable de mensonge d'un service).
4. **Pont MCP où le LLM ne peut pas s'autoriser lui-même.**

**Positionnement recommandé (HYPOTHÈSE).** Ne pas concurrencer AP2 ni les jetons de capacité. Devenir une **couche de confiance post-quantique et de preuve** compatible avec eux : « ZYON Q ».
**Point le plus faible.** Que AP2 ou les standards IETF ajoutent eux-mêmes le post-quantique et la transparence. C'est probable à terme, car le NIST pousse la transition d'ici 2030-2035.

## Carte de l'écosystème (protocoles que Zyon complète)
| Acteur | Ce qu'il fait | Ce que Zyon leur ajoute | Source |
|---|---|---|---|
| **Google AP2** (Agent Payments Protocol) | mandats signés en verifiable credentials (Intent Mandate, Cart Mandate), piste d'audit non répudiable, cartes, virements, stablecoins | contre-signature post-quantique des mandats ES256, journal de transparence (`zyon_ap2`) | [Google Cloud](https://cloud.google.com/blog/products/ai-machine-learning/announcing-agents-to-payments-ap2-protocol/?hl=en) · [VentureBeat](https://venturebeat.com/ai/googles-new-agent-payments-protocol-ap2-allows-ai-agents-to-complete) · [doc dépôt](https://docsearch.algolia.com/mcp/docs/repo/google-agentic-commerce/ap2) |
| **Visa Intelligent Commerce** | passerelle multi-protocoles (avril 2026) : TAP, MPP, ACP, UCP | preuve neutre et post-quantique de chaque requête TAP | [Visa](https://corporate.visa.com/en/sites/visa-perspectives/press-releases/visa-intelligent-commerce-connect-ai-shopping-for-businesses.html) |
| **Mastercard Agent Pay** | standards d'authentification avec OpenAI, Google, Cloudflare | journal de transparence commun aux réseaux | [Mastercard](https://www.mastercard.com/us/en/business/artificial-intelligence/mastercard-agent-pay/insights/how-agentic-commerce-protocols-enable-secure-ai-payments.html) · [Digital Commerce 360](https://www.digitalcommerce360.com/2026/04/02/visa-mastercard-in-agentic-commerce/) |
| **Stripe** (Shared Payment Tokens, Machine Payments Protocol) | jetons de paiement délégués | empreinte des jetons délégués dans un journal témoin | même source Digital Commerce 360 |
| **Ephyr** (libre, Go) | jetons de capacité type macaroons, chaînage HMAC | signature hybride au-dessus des caveats HMAC | [GitHub](https://github.com/EphyrAI/Ephyr) |
| **Legant** (libre, Go) | OAuth 2.1 + RFC 8693 pour agents | reçus chaînés et preuve d'exécution | [GitHub](https://github.com/legant-dev/legant) |
| **AgentVault** (libre) | jetons Biscuit pour outils MCP | journal de transparence des appels d'outils MCP | [GitHub](https://github.com/Su760/mcpvault) |
| **OAAF** (libre) | cadre d'interopérabilité de délégation | format de preuve commun | [GitHub](https://github.com/kkkhs/oaaf) |
| **IBCT** (article arXiv 2603.24775) | JWT pour MCP, Biscuit pour chaînes de délégation, implémentations Python et Rust | implémentation post-quantique de référence | [arXiv](https://arxiv.org/html/2603.24775v1) |
| **Brouillons IETF** (SADP delegation, OpenA2A AAP) | chaînes de délégation, jetons de capacité | profil post-quantique des chaînes de délégation | [SADP](https://www.ietf.org/archive/id/draft-atakora-wimse-sadp-delegation-00.html) · [AAP](https://www.ietf.org/archive/id/draft-fane-opena2a-aap-02.html) |
| **Spécification d'autorisation MCP** | le serveur valide les jetons émis pour lui | socle sur lequel Zyon s'appuie | [AAIF](https://aaif.io/blog/agent-identity-and-delegated-access-in-mcp-systems) |

**INCONNU** (non vérifié) : est-ce que AP2 ou ces projets utilisent des signatures post-quantiques, la pré-rotation ou un journal de transparence ? C'est à vérifier dans leur code avant toute affirmation publique de différenciation.

## Conséquences
- **Pitch** : abandonner « mandats signés pour agents ». Dire plutôt : « des mandats et des preuves qui resteront valides après l'arrivée des ordinateurs quantiques, compatibles avec ce que vous utilisez déjà (MCP, AP2) ».
- **Entretiens** : interroger en priorité les auteurs de ces projets. Ce sont ceux qui ressentent le mieux le problème : les aborder comme futurs utilisateurs ou contributeurs de la couche neutre, jamais comme rivaux.
- **Technique (prochaine étape candidate)** : un adaptateur qui ajoute la signature hybride et le reçu chaîné à un mandat AP2 ou à un jeton Biscuit existant.

## Le meilleur chemin (HYPOTHÈSE, décembre 2026)
Vendre « un protocole de mandats de plus » met Zyon face à Google et aux réseaux de cartes : chemin perdant. Le chemin plus fort :
1. **Couche neutre multi-protocoles.** Un même journal accepte les preuves AP2, Mastercard Verifiable Intent, Visa TAP, ACP, x402 et Zyon (`zyon_transparence`, expérimental). Plus il y a de protocoles, plus le journal a de valeur : effet de réseau sans concurrencer personne.
2. **Témoins indépendants.** Banques, auditeurs ou régulateurs contresignent les têtes du journal. Le teneur du journal ne peut plus réécrire l'histoire sans être pris. C'est ce qui rend la preuve recevable en litige.
3. **Contribution ouverte.** Proposer le profil post-quantique et le format de preuve au groupe de travail qui gère AP2 (FIDO) et à l'IETF : si le standard l'adopte, Zyon devient l'implémentation de référence au lieu d'être contourné.
4. **Revenu** : journal et témoin hébergés, export d'audit, intégration. Pas de péage sur le protocole.
