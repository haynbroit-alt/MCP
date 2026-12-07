# Zyon — mandats signés pour agents IA (extension MCP)

**Problème.** Quand un agent IA agit pour toi (acheter, réserver, payer), trois questions restent sans réponse standard :
1. **À qui parle l'agent ?** Le service est-il bien celui qu'il prétend être ?
2. **A-t-il le droit ?** Cette action précise, ce montant, maintenant ?
3. **Qu'a-t-il fait ?** Quelle preuve vérifiable en reste ?

OAuth répond « cette appli a accès à ton compte ». Zyon répond « cet agent-là peut faire *une* fois *cette* action, jusqu'à *ce* montant, avant *cette* heure, et voici le reçu signé ».

**Propriété clé : le LLM ne peut pas s'autoriser lui-même.** Les mandats sont signés par l'humain, hors du LLM. Une injection de prompt ne peut ni en créer, ni en élargir, ni en réutiliser.

## Ce que fait le prototype (ZYON Q, v0.6)
| Brique | Rôle |
|---|---|
| Zyon ID | identité = hash SHA-256 complet (256 bits) de la clé publique **hybride Ed25519 + ML-DSA-65** (post-quantique, FIPS 204), aucun domaine ni CA requis |
| Post-quantique | toute signature est hybride : un faussaire doit casser les deux algorithmes ; le classique seul est refusé par défaut |
| Niveau 5 (option) | `Identity(level=87)` : Ed25519 + ML-DSA-87, l'algorithme de signature de la NSA CNSA 2.0 ; `min_pq_level=87` refuse tout niveau inférieur. Mandat de 10 Ko au lieu de 7,5. Pas de certification revendiquée |
| Profil CNSA strict (option) | `Identity(level="cnsa")` + `cnsa_strict=True` : ML-DSA-87 **seul** (pas d'Ed25519), SHA-384 pour identifiants, arguments et reçus. Aligné sur les algorithmes CNSA 2.0 ; ni évalué ni certifié. Le journal AP2 et la transparence restent en SHA-256 |
| Identité rotative | `zyonr:` : l'ID ne change jamais ; pré-rotation par hash ; migration classique vers post-quantique sans changer d'identité (disponible pour les services et les humains, pas encore branchée sur les agents) |
| Manifeste | `/.well-known/zyon.json` signé, liste les capacités (`read` / `write`) |
| Mandat | signé par l'humain : agent précis, service précis, portée, plafond **par paiement**, expiration, usage unique, et en option des arguments verrouillés (`bind` : bénéficiaire, n° de facture) |
| Preuve de possession | à chaque appel, l'agent signe (nonce + capacité + hash des arguments) |
| Révocation | l'humain annule un mandat avant usage |
| Reçu | signé par le service, vérifié par l'agent, **numéroté et chaîné par hash** (journal infalsifiable) |
| Équivocation | deux reçus signés au même numéro = preuve portable que le service a menti |
| Pont MCP | 4 outils (`zyon_whoami`, `zyon_discover`, `zyon_list_mandates`, `zyon_call`) |
| Transparence (expérimental) | `zyon_transparence` : journal de Merkle (RFC 6962) multi-protocoles, preuves d'inclusion et de cohérence, témoins qui détectent le double jeu |
| Attestation AP2 | `zyon_ap2` : contre-signature post-quantique de mandats et reçus Google AP2 (ES256) + journal chaîné |
| Gateway | page HTTP classique vers document structuré, marqué `verified: false` |

## Installation
```bash
pip install "git+https://github.com/haynbroit-alt/MCP"              # cœur seul (dépend uniquement de cryptography)
pip install "zyon[mcp] @ git+https://github.com/haynbroit-alt/MCP"  # avec le pont MCP
```
Testé sur Linux, macOS et Windows, Python 3.10 à 3.13. Commandes installées : `zyon-wallet` (portefeuille de l'humain) et `zyon-mcp` (serveur MCP stdio).

## Démarrage en Python (20 lignes)
```python
from zyon import Identity, ZyonService, ZyonClient, ZyonError, make_mandate

human = Identity()                      # l'humain (en vrai : Identity.load_or_create("human.key"))
agent = ZyonClient()                    # l'agent, avec sa propre clé

def write_note(text, amount):           # le plafond du mandat s'applique au champ "amount"
    return {"saved": text}

svc = ZyonService("notes", {"write_note": {"fn": write_note, "risk": "write", "description": "écrit une note"}},
                  trusted_users=[human.id])
url = svc.serve()                       # démarre le service sur 127.0.0.1, port libre

manifest = agent.discover(url, expect_id=svc.ident.id)                    # manifeste signé vérifié
mandat = make_mandate(human, agent.ident.id, manifest["id"], ["write_note"], 10, 300)  # 10 max, 5 min

print(agent.call(url, manifest, "write_note", {"text": "bonjour", "amount": 5}, mandat)["result"])
try: agent.call(url, manifest, "write_note", {"text": "encore", "amount": 5}, mandat)
except ZyonError as e: print("refusé :", e)                               # refusé : mandate_replayed
```
Sortie attendue : `{'saved': 'bonjour'}` puis `refusé : mandate_replayed`. La signature du reçu est dans `agent.last_signed_receipt`.

**Capacités.** `{"fn": fonction, "risk": "read" | "write", "description": texte, "amount_field": "amount"}`. Une capacité `write` exige un mandat. Le plafond porte sur le champ nommé par `amount_field` (par défaut `amount`) : s'il est absent, négatif, non numérique, NaN ou infini, l'appel est refusé. Une capacité sans montant (suppression…) doit le déclarer : `"amount_field": None`. Des arguments qui ne correspondent pas à la fonction sont refusés (`bad_args`) **sans** consommer le mandat.

**Un mandat = un appel.** « Plafond 100 » veut dire *un* paiement d'au plus 100, pas un budget de 100 : il faut un mandat par paiement. Le montant d'un mandat ne se « dépense » pas en plusieurs fois.

**Verrouiller le bénéficiaire.** Par défaut, un mandat `pay_invoice` plafonné à 100 permet de payer *n'importe qui* jusqu'à 100. Pour l'interdire, l'humain fixe les arguments sensibles dans le mandat :
```python
mandat = make_mandate(human, agent.ident.id, manifest["id"], ["pay_invoice"], 100, 3600,
                      bind={"iban": "FR7612345", "invoice": "F-42"})   # autre IBAN ou autre facture -> mandate_bind_mismatch
```
En ligne de commande : `zyon-wallet issue URL AGENT_ID pay_invoice 100 3600 f42 iban=FR7612345 invoice=F-42` (valeurs texte).

**Erreurs fréquentes.** `mandate_missing` : aucun mandat fourni. `mandate_not_in_wallet` (pont MCP) : `mandate_id` inconnu. `mandate_bad_signature` : mandat modifié ou forgé (là, c'est une attaque ou un bug).

**Fichiers.** Les clés et le portefeuille sont créés dans le dossier courant, lisibles par leur seul propriétaire : `human.key`, `wallet.json`, `agent.key`. Pour les placer ailleurs : variables `ZYON_HUMAN_KEY`, `ZYON_WALLET`, `ZYON_AGENT_KEY`. Lancer la commande depuis un autre dossier crée une **nouvelle** identité.

## Brancher `zyon-mcp` dans un client MCP
`zyon-mcp --help` affiche l'aide sans rien créer. Configuration type (Claude Desktop, `claude_desktop_config.json`) :
```json
{"mcpServers": {"zyon": {"command": "zyon-mcp",
  "env": {"ZYON_AGENT_KEY": "/chemin/agent.key", "ZYON_WALLET": "/chemin/wallet.json"}}}}
```
`ZYON_WALLET` doit être **le même fichier** que celui de `zyon-wallet`. Outils exposés :
| Outil | Arguments | Rôle |
|---|---|---|
| `zyon_whoami` | — | ID de l'agent (à donner à `zyon-wallet issue`) |
| `zyon_discover` | `url`, `expect_id` (optionnel) | vérifie le manifeste signé, liste les capacités |
| `zyon_list_mandates` | — | mandats disponibles (noms, portée, plafond), sans les signatures |
| `zyon_call` | `url`, `capability`, `args` (objet), `mandate_id` (pour `write`) | appel signé, renvoie le reçu vérifié |

Client Python officiel (`mcp` ≥ 2) :
```python
import asyncio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
async def main():
    async with stdio_client(StdioServerParameters(command="zyon-mcp")) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            print(await s.call_tool("zyon_whoami", {}))
            print(await s.call_tool("zyon_call", {"url": "http://127.0.0.1:8765", "capability": "buy",
                                                  "args": {"item": "casque", "amount": 30}, "mandate_id": "m1"}))
asyncio.run(main())
```

## ZML : écrire un mandat comme une phrase

ZML est le langage des mandats Zyon. Principe : **ce que tu lis est exactement ce que tu signes.**

```
mandat
agent    zyon:AbC...            # l'agent autorisé
service  zyon:XyZ...            # le service où il peut agir
autorise payer_facture          # une ou plusieurs capacités, séparées par des virgules
plafond  250                    # pour CE paiement unique
duree    2h                     # s, m, h ou j ; 30 jours maximum
verrou   iban = "FR7612345678901234567890123"
verrou   facture = "F-2026-042"
```

```
zyon-wallet zml facture.zml f42    # signe le mandat
zyon-wallet show f42               # relit le mandat SIGNÉ, signature vérifiée
```

Le langage est volontairement strict : mot inconnu, ligne en double, plafond négatif ou infini, durée hors limites, lettre déguisée (cyrillique) ou caractère invisible = refus. `show` réécrit le texte depuis le mandat signé, jamais depuis un texte fourni par l'agent.

## La laisse : l'agent n'agit que tant que l'humain est là

Un mandat peut porter une **laisse** : chaque jour (ou chaque heure), l'humain donne à l'agent un « battement » que lui seul peut produire. Sans battement frais, le mandat ne vaut plus rien, **chez tous les services à la fois, sans les contacter**, même hors ligne.

```
mandat
agent    zyon:AbC...
service  zyon:XyZ...
autorise payer_facture
plafond  250
duree    30j
laisse   30 x 1j       # un battement par jour pendant 30 jours
```

```
zyon-wallet zml facture.zml f42   # signe ; la graine secrète reste dans laisse.json (jamais lu par l'agent)
zyon-wallet pulse f42             # battement du jour, posé dans battements.json pour l'agent
```

À quoi ça sert : téléphone volé, humain injoignable, agent qui dérape, clé d'agent copiée. Il suffit d'arrêter de battre : au plus une période plus tard, l'agent n'a plus aucun pouvoir. Technique : chaîne de hachage SHA-384 (post-quantique, sans signature supplémentaire), le battement de demain est impossible à calculer depuis celui d'aujourd'hui.

Antériorité : le principe du battement existe (par ex. HBHC, arXiv:2605.20704, entre agents, en ECDSA). Zyon l'applique au mandat de dépense signé par l'humain, en post-quantique, sans contact avec un tiers et sans lien entre services. Détails : `docs/LABO_JOURNAL.md`, EXP-11.

Agent qui agit hors de Zyon (bot de trading, publication automatique) : `zyon_garde.Garde` consulte la laisse avant chaque action. Mode `observe` = ne bloque rien, note « aurait bloqué » ; mode `enforce` = bloque. Vendre, fermer une position ou un stop-loss ne sont jamais bloqués. C'est un fusible, pas une barrière : un agent compromis peut l'ignorer.

Anonymat de l'agent : `zyon_anonyme.PseudonymousAgent` donne aussi à l'agent un ID différent chez chaque service. Avec les pseudonymes humains et une laisse dérivée par service, deux services ne partagent plus aucun identifiant.

**Page Battement** (`tools/battement.html`) : une page pour téléphone qui crée une laisse et calcule le battement du jour dans le navigateur (SHA-384, même chaîne que `zyon.pulse`). Le secret ne quitte pas l'appareil.

> Laisse v2 (7 déc. 2026) : l'ancre est H^(n+1)(graine), aucun battement n'est égal à l'ancre publique. Les anciennes laisses (sans `"v"`) refusent leur première période. Détail : `docs/LABO_JOURNAL.md`, EXP-13.

## Expérimental : un pseudonyme par service

Un seul secret maître (32 octets, jamais montré) donne à l'humain une identité **différente chez chaque service**. Les services ne peuvent plus recouper ses achats en comparant les ID. Rien à stocker par service, et le protocole ne change pas.

```python
from zyon_anonyme import MasterSecret, link_proof
moi = MasterSecret.load_or_create("maitre.key")
chez_a = moi.pseudonym(service_a_id)      # à donner au service A
preuve = link_proof(moi, service_a_id, service_b_id, purpose="litige")   # seulement si TU le décides
```

Limite : l'anonymat porte sur la clé, pas sur le comportement. Un IBAN verrouillé, un montant, une heure ou le même agent partout peuvent suffire à recouper.

## Zyon pour AP2 : preuve post-quantique des mandats Google AP2
AP2 signe ses mandats et reçus en ES256 (courbe P-256), un algorithme que le NIST déprécie après 2030 et interdit après 2035 (NIST IR 8547). Or ces preuves de consentement se conservent des années. `zyon_ap2` ne remplace pas AP2 : il **contre-signe** chaque jeton en hybride Ed25519 + ML-DSA-65 et range l'attestation dans un journal numéroté et chaîné.
```python
from zyon import Identity
from zyon_ap2 import attest, verify_attestation, AttestationLedger
moi = Identity.load_or_create("attesteur.key")
journal = AttestationLedger(moi, "ap2_journal.jsonl")
journal.append(attest(moi, jeton_ap2, "cart_mandate", {"commande": "C-1"}))  # jeton_ap2 : la chaîne SD-JWT reçue
verify_attestation(journal.find(jeton_ap2)[0]["entry"]["attestation"], jeton_ap2)   # True
tete = journal.head()     # tête signée à publier ou faire contresigner, pour figer l'historique
```
Le jeton n'est pas stocké, seulement son empreinte SHA-256. **Heure prouvée** : l'heure écrite par l'attesteur n'est qu'une déclaration ; `proven_attestation_time` renvoie l'heure « au plus tard » garantie par k témoins indépendants qui ont cosigné le journal de transparence (expérimental, `test_horodatage.py`). Aucune dépendance au SDK AP2. Tests : `python3 test_ap2.py` (24 tests dont 13 attaques). Limite : prouve **quel** jeton existait et **quand** il a été attesté, pas que la signature ES256 d'origine était valide (à vérifier avec le SDK AP2 avant d'attester).

## Démo complète (nécessite le dépôt : `git clone https://github.com/haynbroit-alt/MCP && cd MCP`)
```bash
python3 test_zyon.py      # tests du cœur (attaques comprises)
python3 test_mcp.py       # 14 tests de bout en bout, 4 processus séparés
python3 test_ap2.py       # attestation AP2
python3 test_transparence.py  # journal de transparence (expérimental)
python3 test_horodatage.py    # heure prouvée par témoins (expérimental)
python3 test_cnsa.py          # niveau ML-DSA-87
python3 test_langage.py       # langage ZML
python3 test_anonyme.py       # pseudonymes par service (expérimental)
python3 test_laisse.py        # laisse (battement humain) et anonymat de l'agent
python3 test_garde.py         # garde-laisse pour agents hors Zyon (observation puis blocage)
zyon-wallet id                                                 # ton ID humain
python3 demo_shop.py 8765 <TON_ID> &                           # boutique fictive (fichier du dépôt)
# brancher zyon-mcp comme serveur MCP stdio dans ton client (même ZYON_WALLET que zyon-wallet), puis demander zyon_whoami
zyon-wallet issue http://127.0.0.1:8765 <AGENT_ID> buy 50 3600 m1
# demander à l'agent : "achète un casque avec le mandat m1"
zyon-wallet revoke http://127.0.0.1:8765 m1                    # annuler
```

## Attaques testées et bloquées
rejeu · achat sans mandat · mandat inventé par le LLM · plafond dépassé · mauvaise portée · mandat expiré · mandat pour un autre service · mandat falsifié · émetteur non autorisé · usurpation du service · reçu modifié en transit · **vol du portefeuille complet par un autre agent** · fausse preuve de possession · arguments modifiés après signature · copie d'un mandat révoqué · rejeu après redémarrage du service · **dégradation vers une signature classique · moitié ML-DSA retirée ou fausse · moitié Ed25519 fausse · clé hybride bricolée · reçu supprimé ou réécrit dans le journal · double version d'un reçu · vol de la clé courante pour prendre l'identité · attaquant quantique ayant cassé la clé classique d'origine · journal de clés modifié, raccourci ou divergent · plafond contourné par un autre champ, NaN, infini, négatif ou texte · mandat brûlé par de mauvais arguments · paiement à un autre bénéficiaire que celui verrouillé · argument verrouillé modifié après signature · attestation AP2 sur un jeton modifié, antidatée ou d'un attesteur usurpé · journal AP2 tronqué, réordonné ou réécrit · journal de transparence réécrit, ramené en arrière ou montrant deux histoires.**

## Limites connues (honnêtes)
- Prototype : pas de TLS intégré (à mettre derrière HTTPS), clés et portefeuille en fichiers locaux (mode 600) non chiffrés.
- Confiance « humain vers service » : le service doit connaître l'ID de l'humain. Il n'y a pas encore d'annuaire ni de liaison avec un compte existant.
- Un nonce est consommé si la fonction du service échoue pendant l'action (choix prudent ; les arguments, eux, sont vérifiés avant).
- Le plafond porte sur le champ déclaré (`amount_field`) : le service doit y mettre son vrai prix (la démo refuse un prix inexact).
- Pas de budget cumulé : un mandat = un appel.
- Aucun audit de sécurité externe.
- Post-quantique : un mandat passe de 400 o à environ 7,4 Ko. Les agents n'utilisent pas encore l'identité rotative. Le journal prouve la cohérence du service, pas l'exécution dans le monde réel. Voir [`docs/RECHERCHE_QUANTIQUE.md`](docs/RECHERCHE_QUANTIQUE.md).

---

## Licence
Apache 2.0 (voir [`LICENSE`](LICENSE) et [`NOTICE`](NOTICE)) : usage commercial libre, attribution obligatoire, et licence explicite sur les brevets des contributeurs.

## Journal du labo
Hypothèses testées par des expériences reproductibles : [`docs/LABO_JOURNAL.md`](docs/LABO_JOURNAL.md) (scripts dans `experiences/`).

## Positionnement : une couche neutre
Zyon ne remplace aucun protocole de paiement ou d'autorisation d'agents (Google AP2, Mastercard, Visa, Stripe, jetons de capacité libres). Il leur ajoute ce qu'aucun ne fournit seul : signature post-quantique, journal de transparence commun et témoins indépendants. Voir [`docs/CONCURRENCE.md`](docs/CONCURRENCE.md).

## Entretiens développeurs
Script et seuils de décision : [`docs/ENTRETIENS.md`](docs/ENTRETIENS.md).

---

## Pour Claude Code
Le dépôt contient des consignes (`CLAUDE.md`) et cinq skills dans `.claude/skills/` :
| Skill | Usage |
|---|---|
| `zyon-tests` | lancer et interpréter les deux suites de tests |
| `zyon-demo` | dérouler la démo de 2 minutes |
| `zyon-securite` | invariants de sécurité et revue avant fusion |
| `zyon-entretiens` | préparer et analyser les 10 entretiens développeurs |
| `modern-web-guidance` | bonnes pratiques web à jour (GoogleChrome, Apache-2.0), pour toute future page web |

L'intégration continue (`.github/workflows/tests.yml`) lance les deux suites à chaque push et pull request.
