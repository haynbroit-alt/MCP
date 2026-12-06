# Concurrence et positionnement de Zyon (décembre 2026)

## Conclusion d'abord
**Les mandats signés pour agents ne sont pas une idée originale (PROUVÉ).** Google AP2, les réseaux de cartes et au moins cinq projets libres font déjà de la délégation signée. Zyon ne peut pas gagner sur « mandat signé ». Il ne peut se différencier que sur ce que les autres semblent ne pas faire :
1. **Post-quantique de bout en bout** (signatures hybrides ML-DSA-65).
2. **Migration d'identité sans rupture** (pré-rotation : une identité née classique passe au post-quantique en gardant son ID).
3. **Preuves d'exécution vérifiables** (journal de reçus chaîné, preuve portable de mensonge d'un service).
4. **Pont MCP où le LLM ne peut pas s'autoriser lui-même.**

**Positionnement recommandé (HYPOTHÈSE).** Ne pas concurrencer AP2 ni les jetons de capacité. Devenir une **couche de confiance post-quantique et de preuve** compatible avec eux : « ZYON Q ».
**Point le plus faible.** Que AP2 ou les standards IETF ajoutent eux-mêmes le post-quantique et la transparence. C'est probable à terme, car le NIST pousse la transition d'ici 2030-2035.

## Carte des concurrents
| Acteur | Ce qu'il fait | Recouvrement avec Zyon | Source |
|---|---|---|---|
| **Google AP2** (Agent Payments Protocol) | mandats signés en verifiable credentials (Intent Mandate, Cart Mandate), piste d'audit non répudiable, cartes, virements, stablecoins | **fort** sur le mandat et l'audit | [Google Cloud](https://cloud.google.com/blog/products/ai-machine-learning/announcing-agents-to-payments-ap2-protocol/?hl=en) · [VentureBeat](https://venturebeat.com/ai/googles-new-agent-payments-protocol-ap2-allows-ai-agents-to-complete) · [doc dépôt](https://docsearch.algolia.com/mcp/docs/repo/google-agentic-commerce/ap2) |
| **Visa Intelligent Commerce** | passerelle multi-protocoles (avril 2026) : TAP, MPP, ACP, UCP | moyen (paiement seulement) | [Visa](https://corporate.visa.com/en/sites/visa-perspectives/press-releases/visa-intelligent-commerce-connect-ai-shopping-for-businesses.html) |
| **Mastercard Agent Pay** | standards d'authentification avec OpenAI, Google, Cloudflare | moyen | [Mastercard](https://www.mastercard.com/us/en/business/artificial-intelligence/mastercard-agent-pay/insights/how-agentic-commerce-protocols-enable-secure-ai-payments.html) · [Digital Commerce 360](https://www.digitalcommerce360.com/2026/04/02/visa-mastercard-in-agentic-commerce/) |
| **Stripe** (Shared Payment Tokens, Machine Payments Protocol) | jetons de paiement délégués | moyen | même source Digital Commerce 360 |
| **Ephyr** (libre, Go) | jetons de capacité type macaroons, chaînage HMAC | fort (délégation) | [GitHub](https://github.com/EphyrAI/Ephyr) |
| **Legant** (libre, Go) | OAuth 2.1 + RFC 8693 pour agents | fort (délégation) | [GitHub](https://github.com/legant-dev/legant) |
| **AgentVault** (libre) | jetons Biscuit pour outils MCP | fort (MCP) | [GitHub](https://github.com/Su760/mcpvault) |
| **OAAF** (libre) | cadre d'interopérabilité de délégation | moyen | [GitHub](https://github.com/kkkhs/oaaf) |
| **IBCT** (article arXiv 2603.24775) | JWT pour MCP, Biscuit pour chaînes de délégation, implémentations Python et Rust | fort | [arXiv](https://arxiv.org/html/2603.24775v1) |
| **Brouillons IETF** (SADP delegation, OpenA2A AAP) | chaînes de délégation, jetons de capacité | moyen à fort | [SADP](https://www.ietf.org/archive/id/draft-atakora-wimse-sadp-delegation-00.html) · [AAP](https://www.ietf.org/archive/id/draft-fane-opena2a-aap-02.html) |
| **Spécification d'autorisation MCP** | le serveur valide les jetons émis pour lui | base commune | [AAIF](https://aaif.io/blog/agent-identity-and-delegated-access-in-mcp-systems) |

**INCONNU** (non vérifié) : est-ce que AP2 ou ces projets utilisent des signatures post-quantiques, la pré-rotation ou un journal de transparence ? C'est à vérifier dans leur code avant toute affirmation publique de différenciation.

## Conséquences
- **Pitch** : abandonner « mandats signés pour agents ». Dire plutôt : « des mandats et des preuves qui resteront valides après l'arrivée des ordinateurs quantiques, compatibles avec ce que vous utilisez déjà (MCP, AP2) ».
- **Entretiens** : interroger en priorité les auteurs de ces projets. Ce sont ceux qui ressentent le mieux le problème, et ce sont aussi des partenaires ou des concurrents.
- **Technique (prochaine étape candidate)** : un adaptateur qui ajoute la signature hybride et le reçu chaîné à un mandat AP2 ou à un jeton Biscuit existant.
