# Pseudon — passerelle de pseudonymisation chiffrée (Rust)

**Pseudon** est le nom du projet ; le dépôt, le binaire et les images Docker
s'appellent `pseudo-gateway`.

Protège les données sensibles **avant** qu'elles ne partent vers un LLM cloud
(OpenAI, Anthropic…), tout en gardant le RAG fonctionnel. La passerelle remplace
chaque donnée sensible par un jeton réversible, chiffre la valeur réelle en
**AES-256-GCM**, et restitue les vraies valeurs sur le chemin retour.

> **Pourquoi pas chiffrer tout le document ?**
> AES produit du texte aléatoire ; un modèle d'embedding a besoin du sens du
> texte pour produire un vecteur utile. On ne chiffre donc que les **éléments
> sensibles** (noms, emails, IBAN…), et on laisse le reste lisible pour que la
> recherche RAG fonctionne. C'est de la **dé-identification ciblée**, pas du
> chiffrement intégral.

## Place dans l'architecture

```
Spring AI RAG ──► /pseudonymize ──► texte « propre » ──► LLM cloud (embeddings / génération)
                      (Rust)                                      │
Spring AI RAG ◄── /depseudonymize ◄── réponse avec jetons ◄───────┘
                      (Rust)
```

Le LLM reçoit un jeton à la place de chaque donnée **détectée** ; ce que la
passerelle ne détecte pas part en clair (voir
[Données détectées automatiquement](#données-détectées-automatiquement)).
Seul le coffre (en mémoire ici) détient la correspondance
`jeton ↔ valeur réelle`, chiffrée en AES-256-GCM.

## Lancer

Pré-requis : [Rust stable](https://rustup.rs) (`cargo`).

```bash
# 1. Générer une clé maître (32 octets = 64 caractères hex) et la placer dans l'environnement
export MASTER_KEY=$(openssl rand -hex 32)

# 2. Démarrer le service (port 8080)
cargo run
```

Sans `MASTER_KEY`, une clé de DEV éphémère est générée (un avertissement
s'affiche) — pratique pour tester, à NE PAS utiliser en production.

### Avec coffre Redis (persistant)

```bash
# 1. Démarrer Redis (persistance AOF + volume)
docker compose up -d

# 2. Lancer la passerelle en mode Redis
export MASTER_KEY=$(openssl rand -hex 32)
export VAULT_STORE=redis
export REDIS_URL=redis://127.0.0.1:6379
cargo run

# 3. Valider le round-trip Redis (test d'intégration, Redis requis)
cargo test -- --ignored
```

**Preuve de persistance** : créez un jeton via `POST /pseudonymize`, arrêtez puis
relancez le service (`cargo run`), et `POST /depseudonymize` du même jeton restitue
toujours la valeur — la correspondance vit dans Redis, plus en mémoire.

## Tester

Dans un autre terminal :

```bash
./test.sh
```

ou manuellement :

```bash
curl -X POST http://localhost:8080/pseudonymize \
  -H 'Content-Type: application/json' \
  -d '{
    "text": "JohnTech a signe un contrat avec Marie Dupont (marie.dupont@gmail.com), IBAN FR76 3000 1007 9412.",
    "custom_terms": [
      {"type": "ORG", "value": "JohnTech"},
      {"type": "PERSON", "value": "Marie Dupont"}
    ]
  }'
```

Réponse attendue (le `text` est ce que vous envoyez au LLM) :

```json
{
  "text": "[ORG_1] a signe un contrat avec [PERSON_1] ([EMAIL_1]), IBAN [IBAN_1].",
  "tokens": ["ORG_1", "PERSON_1", "EMAIL_1", "IBAN_1"]
}
```

Puis, pour restituer les vraies valeurs d'une réponse du LLM :

```bash
curl -X POST http://localhost:8080/depseudonymize \
  -H 'Content-Type: application/json' \
  -d '{"text": "Le client est [PERSON_1], joignable a [EMAIL_1]."}'
# -> { "text": "Le client est Marie Dupont, joignable a marie.dupont@gmail.com." }
```

### Essayer le proxy

Deux scripts Python, sans rien à installer, sur des données inventées.

**Sur votre machine**, sans rien envoyer à l'extérieur. Le script lance la
passerelle devant un faux fournisseur, et vérifie que celui-ci ne voit que des
jetons et que les vraies valeurs reviennent. Presidio doit tourner.

```bash
cargo build --locked --target-dir target/verif
python essais/proxy/local.py target/verif/debug/pseudo-gateway
```

**Sur une passerelle déployée**, avec le vrai OpenAI. L'essai envoie cinq
requêtes, facturées à votre compte OpenAI. Il crée des jetons fictifs, qui
restent dans l'espace `essai-proxy`.

```bash
PGW_URL=https://votre-passerelle PGW_KEY=pgw_votre_cle OPENAI_API_KEY=sk-votre_cle \
  python essais/proxy/reel.py
```

**C'est bon si** le script finit par `0 échec(s)`.

## Contrats des endpoints

### `POST /pseudonymize`
| Champ | Type | Description |
|---|---|---|
| `text` | string | Texte à protéger |
| `custom_terms` | array (optionnel) | Termes nommés que la regex ne détecte pas : `{ "type": "PERSON", "value": "Marie Dupont" }` |
| `unmasked_types` | array (optionnel) | Catégories à laisser en clair, parmi `COUNTRY`, `BANK`, `HOSPITAL` : voir [Choisir ce qui est masqué](#choisir-ce-qui-est-masqué) |

Renvoie `{ "text": "...jetons...", "tokens": [...] }`.

### `POST /depseudonymize`
| Champ | Type | Description |
|---|---|---|
| `text` | string | Texte contenant des jetons `[TYPE_N]` |

Renvoie `{ "text": "...valeurs réelles...", "unresolved": [...] }`.

Un modèle ne recopie pas toujours un jeton tel qu'il l'a reçu. La restitution
suit trois règles :

| Écriture dans le texte | Sort |
|---|---|
| `[PERSON_1]`, `**[PERSON_1]**` | restitué |
| `[person_1]`, `[PERSON 1]`, `\[PERSON\_1\]` (les deux crochets sont là) | restitué, **si ce jeton existe dans l'espace** |
| `PERSON_1`, `[PERSON_1` (un crochet manque) | jamais restitué, inscrit dans `unresolved` |

Rien n'est restitué au hasard : sans ses crochets, `EMAIL_1` est aussi un nom
de colonne, et un `[PERSON_1` en fin de réponse tronquée peut être le début de
`[PERSON_12]`. `unresolved` liste tout jeton laissé dans le texte ; une
écriture approchante n'y figure que si son type a déjà servi dans l'espace, si
bien que « [Source 1] » ou `UTF_8` n'y apparaissent pas.

## Proxy de filtrage : branchez-la devant votre API

Les deux endpoints ci-dessus demandent d'écrire du code : masquer, appeler le
modèle, restituer. Le proxy supprime cette étape — **vous ne changez que l'URL
de base de votre client**.

```
POST https://votre-passerelle/proxy/api.openai.com/v1/chat/completions
```

La passerelle masque le corps, relaie l'appel vers
`https://api.openai.com/v1/chat/completions`, puis restitue les vraies valeurs
dans la réponse. Votre application envoie et relit exactement ce qu'elle
envoyait et relisait avant.

Le partage des deux en-têtes est le point à retenir :

| En-tête | Contenu | Devenir |
|---|---|---|
| `X-Api-Key` | clé de cette passerelle (`pgw_…`) | consommée ici, **jamais relayée** |
| `Authorization` | clé de votre fournisseur (`sk-…`) | relayée telle quelle, jamais lue |
| `X-Tenant-Id` | *(optionnel)* cloisonne les jetons par dossier | consommé ici |
| `X-Unmasked-Types` | *(optionnel)* [catégories laissées en clair](#choisir-ce-qui-est-masqué), ex. `COUNTRY,BANK` | consommé ici |

Exemple complet, avec `curl` :

```bash
curl -s https://votre-passerelle/proxy/api.openai.com/v1/chat/completions \
  -H "X-Api-Key: pgw_votre_cle_passerelle" \
  -H "Authorization: Bearer sk-votre_cle_openai" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o","messages":[{"role":"user",
       "content":"Résume le profil de Marie Dupont (marie@exemple.fr)"}]}'
```

OpenAI reçoit `[PERSON_1] ([EMAIL_1])` ; vous relisez « Marie Dupont ».

En Java (LangChain4j), en Python (SDK OpenAI) ou ailleurs, c'est la même chose
(pour appeler vous-même les deux endpoints, voir [les clients Python, JavaScript
et PHP](#intégrer-depuis-python-javascript-ou-php)) :

```java
OpenAiChatModel.builder()
    .baseUrl("https://votre-passerelle/proxy/api.openai.com/v1")  // seule ligne ajoutée
    .apiKey(System.getenv("OPENAI_API_KEY"))                      // inchangée
    .modelName("gpt-4o")
    .build();
```

```python
OpenAI(base_url="https://votre-passerelle/proxy/api.openai.com/v1",
       api_key=os.environ["OPENAI_API_KEY"],
       default_headers={"X-Api-Key": "pgw_votre_cle_passerelle"})
```

Ce qu'il faut savoir avant de s'en servir :

- **Corps inspectés** : JSON et `text/*`. Un corps que le filtre ne sait pas
  lire (`multipart`, binaire) est **refusé (415)**, jamais relayé en clair : un
  filtre qui laisse passer ce qu'il ne comprend pas ne filtre pas.
- **Champs épargnés** : `model`, `stop`, `name`, les identifiants et les URL.
  Les masquer casserait l'appel. Tout le reste du texte libre est inspecté.
- **Consigne au modèle** : quand le corps masqué porte des jetons, le proxy
  ajoute aux instructions système de la requête une phrase demandant au modèle
  de les recopier tels quels, sans les traduire, les échapper ni en inventer.
  Vos propres instructions sont conservées, la consigne vient à leur suite
  (`system` chez Anthropic, message `system` ou `developer` ailleurs,
  `systemInstruction` pour Gemini, `instructions` pour l'API Responses). Une
  requête sans jeton, ou qui n'est pas une conversation (embeddings), part
  inchangée. `PROXY_TOKEN_HINT=false` éteint cet ajout.
- **Réponses en flux (SSE)** : prises en charge. Chaque ligne `data:` est lue
  comme du JSON et les valeurs sont restituées dans ses champs texte, puis
  réencodées : une valeur portant un guillemet ou un saut de ligne laisse
  l'événement lisible. Un jeton que le fournisseur répartit sur plusieurs
  événements (`[PERSON` puis `_1]`) est recollé avant restitution.
- **Appels d'outils et réponses en JSON** : les arguments d'un appel d'outil
  sont du JSON écrit dans un texte. Le proxy les masque et les restitue sans
  casser ce JSON : `{"client": "Marie Dupont"}` part en
  `{"client": "[PERSON_1]"}` et revient à l'identique. Les noms de champ sont
  masqués aussi. Quatre limites :
  - un nombre masqué revient entre guillemets : `4111111111111111` devient
    `"4111111111111111"` ;
  - en flux, une réponse en JSON hors appel d'outil peut revenir illisible si
    une valeur contient un guillemet ou un saut de ligne ;
  - en flux, même risque pour un JSON placé dans les arguments d'un outil
    lui-même en JSON ; hors flux, trois niveaux sont suivis ;
  - au-delà de 500 textes, un tel JSON est masqué d'un bloc, et une adresse sur
    deux lignes peut n'y être masquée qu'en partie.
- **Cibles joignables** : liste fermée (`PROXY_ALLOWED_HOSTS`), par défaut les
  API publiques de modèles et la boucle locale. Les adresses internes restent
  refusées même en mode `*` — sans quoi la passerelle servirait de relais vers
  le réseau de l'hébergeur et vers les services de métadonnées des clouds.
  Pour voir la liste appliquée, ouvrez `/proxy` dans un navigateur : elle est
  dans `hotes_autorises`.
- **Délai** : `PROXY_TIMEOUT_SECS` (120 s par défaut), indépendant du
  `REQUEST_TIMEOUT_SECS` du reste de l'API, qu'une génération dépasse souvent.
- `PROXY_ALLOWED_HOSTS=none` éteint complètement le proxy.
- **Redirections** : jamais suivies. Une réponse `3xx` de l'API cible vous est
  rendue telle quelle, sa destination n'étant pas contrôlée par la liste.
- **Plusieurs utilisateurs** : envoyez un `X-Tenant-Id` par utilisateur ou par
  dossier. Le proxy restitue tout jeton de l'espace présent dans la réponse —
  voir [à chacun son espace de jetons](#plusieurs-utilisateurs--à-chacun-son-espace-de-jetons).
- La détection reste la même que sur `/v1/pseudonymize` — avec sa limite : un
  nom **isolé sur sa ligne** (en-tête de CV) échappe au modèle NER. Par le
  proxy, il n'y a pas d'endroit pour fournir les identités connues de votre
  application ; si cette garantie compte, appelez `/v1/pseudonymize` avec
  `custom_terms`.

Pour vérifier le proxy sur votre installation, voir
[Essayer le proxy](#essayer-le-proxy).

## Données détectées automatiquement

Deux niveaux de détection :

1. **Regex** (intégré) : EMAIL, IBAN, CARD (carte 16 chiffres), PHONE (format FR,
   national ou `+33`), NIR (numéro de sécurité sociale), ADDRESS (adresse postale
   française). S'y ajoutent les sociétés dont la forme juridique est écrite
   (« Atelier Morel SAS », « la SARL Durand »), reconnues sans modèle. Ce
   niveau fonctionne toujours, même avec le binaire seul.
2. **NER Presidio** : PERSON, ORG, LOCATION… détectés automatiquement par le
   service Presidio (voir `integrations/ner/`). Lancez-le avec
   `docker compose up -d`. **Tant que Presidio ne répond pas, le texte est
   refusé** (`503`) : rien n'est masqué à moitié, rien n'est transmis. Jusqu'à
   la 0.5.31, la passerelle continuait sans lui et les noms partaient en clair
   sous un code `200`.
   Sans Docker, le **détecteur intégré** fait ce travail dans le programme
   lui-même : voir « Détecter les noms sans Docker ».
   Pour tourner sans aucune détection des noms, il faut l'écrire :
   `NER_MOTEUR=aucun`. Le niveau 1 et vos propres termes restent masqués, les
   noms de personnes, les villes et les sociétés sans forme juridique écrite
   partent en clair, et `/health/ner` répond `503` pour le rappeler.
3. **Vos propres termes** (`custom_terms`) : tout ce que vous voulez masquer en
   plus — un nom de projet, un code client, un nom que la détection aurait pu
   manquer. Chaque terme a un `type`, que vous choisissez librement et qui
   devient le nom du jeton, et une `value`, masquée partout où elle apparaît en
   mot entier :

   ```json
   {
     "text": "Le Projet Atlas est suivi par Marie Dupont.",
     "custom_terms": [
       {"type": "PROJET", "value": "Projet Atlas"},
       {"type": "PERSON", "value": "Marie Dupont"}
     ]
   }
   ```

   donne `Le [PROJET_1] est suivi par [PERSON_1].` Le type est ramené à des
   majuscules sans accents ni séparateurs (`code client` devient `CODECLIENT`),
   seule forme qu'un jeton sait porter.

Le détecteur d'adresses (`src/adresse.rs`) existe parce que le NER étiquette la
voie mais **jamais le numéro** qui la précède : un nombre seul n'est pas une
entité, et « 12 rue des Lilas a Lyon » ressortait en « 12 `[LOC_1]` a `[LOC_2]` »
— or c'est le numéro qui désigne un foyer parmi les quelques centaines d'une rue.
Il reconnaît « numéro + type de voie », étendu sur le nom de la voie puis sur le
code postal et la commune s'ils suivent, **sans Presidio** (donc aussi quand il
est hors service). « 12 bd Voltaire » est reconnu sans le point de
l'abréviation, devant un nom propre. Il ne reconnaît pas un code postal seul :
`\d{5}` suivi d'un mot capitalisé attrape aussi « 35000 Euros ». C'est le
jetonnage qui rattache le code postal à la commune qui le suit, une fois
celle-ci reconnue comme un lieu : « 69003 Lyon » devient un seul jeton, au lieu
de « 69003 `[LOC_1]` ». Limites et choix détaillés en tête du module.

Ces cas, et ceux qui restent en clair, se mesurent sur des données fictives :

```bash
PGW_URL=http://localhost:8080 PGW_KEY=pgw_votre_cle python essais/detection/mesurer.py
```

Le script lit `essais/detection/cas.json` (noms en minuscules, en-têtes de CV,
adresses abrégées ou incomplètes, lignes de tableau d'un contrat) et rend un
tableau masqué / en clair / trop masqué. Mesure du 23/12/2026 avec Presidio :
32 cas masqués sur 33. Reste en clair un nom de famille qui est aussi un mot
courant, écrit en minuscules (« lucas petit »).

Le temps et la mémoire d'un texte très long se mesurent à part :

```bash
python essais/detection/long_texte.py target/verif/release/pseudo-gateway 50000 250000
```

Le script lance le binaire sur un port libre et relève, pour chaque taille, la
durée, la mémoire la plus haute et les noms restés lisibles. `PGW_TEXTE=varie`
prend un texte moins régulier : paragraphes inégaux, lignes repliées, titres en
capitales.

Un texte de plus de 20 000 caractères est envoyé à Presidio par morceaux,
coupés de préférence à une ligne vide, sinon à une fin de phrase. Lu d'un seul
tenant, il coûtait à Presidio un temps qui croît plus vite que le texte (1,2 s
pour 50 000 caractères, 28 s pour 500 000) et qui dépassait le délai
`PRESIDIO_TIMEOUT_MS` (4 s par défaut) : la passerelle répondait sans lui, et
les noms d'un long document partaient en clair. Mesure du 24/12/2026 avec ce
délai de 4 s, sur un texte chargé en noms : 5,7 s et 18 Mo pour 250 000
caractères, 23,7 s et 23 Mo pour un million, aucun nom lisible. Sur tous les
textes essayés, le masquage est le même qu'avec un seul appel.

Le délai vaut désormais pour chaque morceau (0,4 s sur la machine de mesure).
**Si Presidio cesse de répondre en route, le texte entier est refusé** (`503`),
et le journal dit combien de morceaux avaient été lus. Vérifié le 25/12/2026
sur 250 000 caractères : Presidio absent ou trop lent, la réponse est un refus ;
Presidio joignable, aucun nom ne reste lisible. Un texte qui contient des mots
en capitales est lu deux fois : 23 s pour 500 000 caractères, et au-delà la
requête dépasse `REQUEST_TIMEOUT_SECS` (30 s par défaut) et échoue.

Dans un tableau extrait d'un PDF, l'étiquette et la valeur se suivent sur une
ligne. L'étiquette reste lisible et seule la valeur est jetonnée :
« L'employeur `[ORG_1]` SAS », « Convention collective applicable `[ORG_2]` ».
Une ville annoncée par son étiquette (« Lieu de travail Bordeaux », « Ville :
Pau », « née à Pau ») est masquée sans attendre le NER, qui ne la voit pas hors
d'une phrase. Un métier (« Développeur web », « Chef de projet ») ou une
rubrique de contrat (« Rémunération ») ne sont pas pris pour des noms.

Ce que le NER rend n'est pas jetonné tel quel (`src/exclusions.rs`). Le modèle
français lit aussi les documents anglais, et y prend un mot capitalisé inconnu
pour une entité : sur une facture, « Subtotal » sortait en `[LOC]`, « VAT » et
« TX » en `[ORG]` ; dans une transcription, le pronom « I » sortait en
`[PERSON]` et les réponses affichaient « I présente ». Sont donc écartés le
vocabulaire de facture (anglais et français), les devises, les codes d'État
américains et de province canadienne, les formes juridiques écrites seules
(« Inc », « SAS »), les sigles techniques courants (« VPS », « API », « CDI »),
les pronoms et mots-outils, et toute valeur de moins de deux lettres — à condition que **tous** les mots de la
valeur le soient (« Total TTC » est écarté, « Total Energies » reste masqué).
Ce filtre ne touche ni les regex ni les `custom_terms`.

Quand le modèle ne retient d'une société que son suffixe générique —
« Consulting » dans « Brightwood Consulting », « LLC » dans « Miller & Sons
LLC » —, la détection **recule sur le nom propre qui précède** et masque
l'ensemble. Sans nom devant lui, ce suffixe reste un mot ordinaire et n'est pas
masqué.

Un terme — détecté ou fourni — ne se reconnaît qu'en **mot entier** : « Marie »
ne masque plus le début de « Mariette ». Les écritures sans espaces (chinois,
japonais, arabe…) ne sont pas concernées.

Avec Presidio actif, les `custom_terms` deviennent **optionnels** : plus besoin de
lister les noms à la main. Variables d'environnement : `PRESIDIO_URL`
(défaut `http://127.0.0.1:5002`), `PRESIDIO_LANG` (défaut `en` ; `fr` requiert
le modèle français, voir `integrations/ner/`).

### Choisir ce qui est masqué

> **Tout ce que vous laissez en clair est envoyé tel quel au modèle.**

Sans réglage, tout ce qui est détecté est masqué. Trois catégories, et elles
seules, peuvent être laissées lisibles : elles situent un texte sans désigner
quelqu'un, et le modèle en a souvent besoin pour répondre. Le choix se fait :

- **pour tous les appels d'un client**, dans la console (`/admin/ui`) : décochez
  les données à laisser en clair, à la création du compte ou plus tard avec le
  bouton « Données ». Le changement vaut dès l'appel suivant ;
- **pour un seul appel**, dans `unmasked_types`, ou dans l'en-tête
  `X-Unmasked-Types` par le proxy. Ce choix remplace celui du compte ; une liste
  vide masque tout.

Par exemple :

```json
{"text": "Marie Dupont a quitté la France pour le Sénégal.", "unmasked_types": ["COUNTRY"]}
```

donne `[PERSON_1] a quitté la France pour le Sénégal.`

| Catégorie | Ce qu'elle couvre | Exemples |
|---|---|---|
| `COUNTRY` | pays | France, Côte d'Ivoire, États-Unis |
| `BANK` | banques | Banque Populaire, BNP Paribas, Crédit Agricole |
| `HOSPITAL` | hôpitaux et cliniques | Hôpital Édouard Herriot, CHU de Bordeaux, Clinique Pasteur |

Les noms français `PAYS`, `BANQUE` et `HOPITAL` sont acceptés aussi.

**Tout le reste est masqué d'office**, sans réglage possible : noms de
personnes, sociétés, villes et lieux, adresses postales, e-mails, téléphones,
IBAN, cartes bancaires, numéros de sécurité sociale.

- **Demander un type masqué d'office est refusé** (`400`), comme une catégorie
  inconnue : `["LOC"]` ou `["PERSON"]` ne passent pas inaperçus.
- **Vos `custom_terms` restent masqués**, même s'ils nomment un pays, une
  banque ou un hôpital.
- **Un établissement laissé lisible l'est en entier** : « Hôpital Édouard
  Herriot » ne devient pas « Hôpital `[PERSON_1]` », ni « CHU de Bordeaux »
  « CHU de `[LOC_1]` ». Si ce nom ou cette ville figure aussi ailleurs dans le
  texte, il reste masqué partout. « Une clinique de Lyon » ne nomme pas un
  établissement : la ville y reste masquée.
- **Une valeur est rangée par son nom**, d'après des listes et des mots-clés
  (`src/categories.rs`) : une banque ou une clinique au nom inhabituel reste
  masquée. Un prénom qui est aussi un pays (« France », « Irlande ») reste
  masqué quand il est reconnu comme une personne.
- **Les maladies ne sont pas détectées** : elles partent en clair, avec ou
  sans réglage.

## Schéma de clés

- Clés AES-256 = 32 octets, écrits en **64 caractères hexadécimaux** (`openssl rand -hex 32`, et non `-hex 64` qui en produirait 128). Mode versionné `PSEUDO_KEY_<id>` (rotation), ou
  `MASTER_KEY` unique en repli ; chargées par un `KeyProvider` (Env → Vault/KMS demain).
- Un **nonce de 96 bits neuf par valeur** chiffrée (jamais réutilisé).
- Blob stocké = `key_id(4) || nonce(12) || ciphertext` ; le `key_id` rend le blob
  auto-descriptif (rotation sans réchiffrement) et GCM garantit l'intégrité.
- **Chaque valeur est liée à son espace et à son jeton** (depuis la 0.5.19) : ils
  entrent dans le calcul d'authenticité de GCM. Recopiée ailleurs dans le store,
  une valeur ne se déchiffre plus. Une version antérieure ne lit pas ce format :
  on ne revient pas en dessous de la 0.5.19 une fois des valeurs créées.
- **Rotation** : ajouter `PSEUDO_KEY_<n+1>`, passer `PSEUDO_CURRENT_KEY_ID=<n+1>`,
  redémarrer. Les nouveaux blobs utilisent la nouvelle clé ; les anciens restent
  déchiffrables tant que leur version est présente. La clé d'index (`PSEUDO_INDEX_KEY`)
  reste **stable** sinon la déduplication casse.
- Coffre persistant chiffré : **Redis** (`VAULT_STORE=redis`), Postgres possible plus tard.

## Déploiement (Docker / Dokploy)

Image construite par le `Dockerfile` (build Rust release multi-stage → image
`debian-slim` **non-root**, port 8080).

```bash
docker build -t pseudo-gateway .
docker run -p 8080:8080 \
  -e VAULT_STORE=redis -e REDIS_URL=redis://redis:6379 \
  -e PSEUDO_KEY_1="$(openssl rand -hex 32)" \
  -e PSEUDO_INDEX_KEY="$(openssl rand -hex 32)" \
  -e GATEWAY_API_KEY="$(openssl rand -hex 24)" \
  pseudo-gateway
```

> `-hex 32` donne 32 octets, soit les **64 caractères** attendus. Les clés tirées
> ainsi ne vivent que le temps du conteneur : pour un vrai déploiement, générez-les
> une fois (`pseudo-gateway gen-keys`) et conservez-les.

### Sur Dokploy

Créer un service de type **Compose** (et non Application : la pile compte trois
conteneurs qui se parlent). Deux fichiers au choix :

| Fichier | Déploiement | Quand |
|---|---|---|
| `docker-compose.images.yml` | Télécharge les images publiées (quelques secondes) | **Recommandé** : vous déployez exactement ce qui a été testé, et `PGW_VERSION` permet de revenir en arrière |
| `docker-compose.yml` | Compile depuis les sources (plusieurs minutes) | Pour déployer une branche non publiée |

1. **Service Compose** dont la source est ce dépôt, en indiquant le fichier choisi.
2. **Onglet Domains** : votre domaine → service **`gateway`**, port **8080**,
   HTTPS. Health check : `GET /health`. Aucun port n'est publié sur l'hôte :
   Traefik joint le conteneur par le réseau interne du compose.
3. **Onglet Environment** : coller le bloc ci-dessous. Redis fait partie de la
   pile, rien à provisionner à côté ; `VAULT_STORE`, `REDIS_URL`,
   `PRESIDIO_URL` et `TRUST_PROXY` sont déjà fixés par le compose.
4. **Presidio, lui, se pose à part** — lire la section suivante avant le
   premier déploiement, sans quoi vous servirez du texte à moitié masqué.

### Presidio (NER) vit hors compose

Le service `presidio` des deux fichiers est **désactivé par défaut** (profil
`ner-compose`). Constaté le 2026-11-11 en production : un conteneur presidio
créé par `docker compose` n'amorce jamais son worker gunicorn — son journal
s'arrête après `Control socket listening`, sans `Booting worker` et sans
erreur. Le port écoute, aucune requête n'est servie. Jusqu'à la 0.5.31, la
passerelle retombait alors **en silence** sur sa seule détection intégrée, et
les noms de personnes, les villes et les autres organisations partaient en
clair au modèle : deux fuites de ce genre ont duré 2 h 45 et 45 min. Depuis,
elle refuse les textes (`503`) tant que Presidio ne détecte pas : la panne se
voit, et rien ne part.

Le même conteneur, la même image et la même variable d'environnement lancés par
`docker run` servent correctement — vérifié six fois, en faisant varier l'image,
le niveau de journal, le réseau de la pile, l'attachement des flux et la
politique de redémarrage. La cause reste inconnue. Ni `docker restart` ni
`compose up --force-recreate` ne guérissent le conteneur fautif, donc aucun
redémarrage automatique n'y change rien.

Sur le serveur, après le premier déploiement de la pile :

```bash
# Le réseau est celui créé par la pile compose (docker network ls)
RESEAU=<pile>_default ./presidio/presidio-autonome.sh
```

Le script construit l'image, démarre un candidat **sans** le nom d'hôte
`presidio`, exige de lui qu'il **détecte** une personne dans un texte témoin,
et ne bascule qu'ensuite — en laissant la production intacte s'il échoue. Un
port qui écoute ne prouve rien : c'est précisément l'erreur qui a coûté les
2 h 45 de fuite.

Le conteneur posé survit aux redémarrages de la machine, mais **pas** à une
suppression : le 2026-11-11, un conteneur posé ainsi a disparu au cours d'une
opération de la plateforme que nous n'avons pas identifiée, et plus rien ne
masquait les noms. D'où le gardien ci-dessous. Après toute opération qui
détruit la pile, vérifier `GET /health/ner`.

#### Gardien (systemd)

Il appelle Presidio toutes les 5 minutes, exige une **détection**, et repose le
conteneur sinon. Reposer et non redémarrer : un `docker restart` ne guérit pas
un Presidio muet, un conteneur recréé hors compose sert correctement.

```bash
# 1. Les deux chemins de VOTRE instance
sudo tee /etc/default/pseudo-presidio-gardien >/dev/null <<'EOF'
CHEMIN=/etc/dokploy/compose/<pile>/code
RESEAU=<pile>_default
EOF

# 2. Installer l'unité et son timer
sudo cp presidio/pseudo-presidio-gardien.service presidio/pseudo-presidio-gardien.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pseudo-presidio-gardien.timer

# 3. Vérifier
systemctl list-timers pseudo-presidio-gardien.timer
sudo systemctl start pseudo-presidio-gardien.service && journalctl -u pseudo-presidio-gardien -n 20 --no-pager
```

La dernière commande force une vérification immédiate : elle doit afficher
« Presidio détecte — rien à faire. »

En développement local, où compose se comporte normalement :

```bash
docker compose --profile ner-compose up
```

```bash
# Chiffrement — `pseudo-gateway gen-keys` les génère (obligatoire)
PSEUDO_KEY_1=<64 caractères hex>
PSEUDO_CURRENT_KEY_ID=1
PSEUDO_INDEX_KEY=<64 caractères hex>

# Authentification
GATEWAY_API_KEY=<secret>        # vos propres services (clé MAÎTRESSE)
# ADMIN_API_KEY est FACULTATIVE : laissée vide, une clé d'administration est
# créée au premier démarrage et affichée dans les journaux du service. Vous
# ouvrez alors /admin/ui avec, et vous pouvez la remplacer depuis la console.

# API publique
PUBLIC_SIGNUP=false
DEFAULT_RATE_PER_MIN=60
DEFAULT_MONTHLY_QUOTA=10000

# HTTP
ENABLE_DOCS=false
PUBLIC_BASE_URL=https://votre-domaine.exemple
CORS_ALLOWED_ORIGINS=           # domaines des sites appelant depuis un navigateur

# Version déployée (docker-compose.images.yml uniquement)
PGW_VERSION=0.6.2
```

4. **Mise à jour** : changer `PGW_VERSION` et redéployer (ou bumper l'`ARG
   CACHEBUST` du `Dockerfile` si vous compilez depuis les sources).
5. **Rotation de clé** : ajouter `PSEUDO_KEY_2`, passer `PSEUDO_CURRENT_KEY_ID=2`,
   redéployer. Les anciens blobs restent déchiffrables tant que `PSEUDO_KEY_1`
   est présente ; `PSEUDO_INDEX_KEY`, elle, ne change **jamais**.

> Sauvegardez `PSEUDO_KEY_1` et `PSEUDO_INDEX_KEY` hors du serveur : sans elles,
> le contenu de Redis est définitivement irrécupérable.

### Checklist de mise en production

`/depseudonymize` restitue des **données réelles** : une instance ouverte est une
fuite, pas un mode dégradé. Le service refuse d'ailleurs de démarrer sans aucune
clé (`ALLOW_INSECURE=true` pour passer outre en local).

| # | À vérifier | Pourquoi |
|---|---|---|
| 1 | `PSEUDO_KEY_1` **et** `PSEUDO_INDEX_KEY` définies | Sans clé, les jetons deviendraient illisibles au redémarrage : sur Redis, la passerelle refuse de démarrer (depuis la 0.5.18) |
| 2 | `GATEWAY_API_KEY` (vos services) **et/ou** `ADMIN_API_KEY` (clients externes) | Sans clé, n'importe qui restitue les valeurs réelles |
| 3 | `PUBLIC_SIGNUP=false` | Sinon n'importe qui crée des comptes. Créez-les via `/admin/accounts` |
| 4 | `VAULT_STORE=redis` avec persistance AOF | En mémoire, le coffre est perdu au redémarrage |
| 5 | HTTPS, et `TRUST_PROXY=true` derrière Traefik / nginx | Les clés circuleraient en clair ; et les limites par IP se tromperaient de client |
| 6 | `/admin/*` réservé à votre réseau, ou `ADMIN_API_KEY` longue et tournée régulièrement | Ces routes créent des comptes et des clés |
| 7 | `ENABLE_DOCS=false` et `ENABLE_ADMIN_UI=false` si vous ne publiez ni la documentation ni la console | Hors des fichiers compose de ce dépôt, les deux sont ouvertes par défaut |
| 8 | Sauvegarde de Redis **et** des clés de chiffrement | Les blobs sans leur clé sont irrécupérables |
| 9 | `GET /health/ner` répond **200** après chaque déploiement | `/health` répond « ok » même avec un NER mort : les textes seraient alors tous refusés (`503`). Et avec `NER_MOTEUR=aucun`, les noms de personnes et les villes partent en clair : `/health/ner` répond `503` pour le dire |
| 10 | Un `tenant_id` par utilisateur ou par dossier, si l'application a plusieurs utilisateurs | Dans un espace partagé, chacun peut faire restituer les jetons des autres — voir [à chacun son espace de jetons](#plusieurs-utilisateurs--à-chacun-son-espace-de-jetons) |
| 11 | `PROXY_ALLOWED_HOSTS` réduit aux fournisseurs utilisés, sans `localhost` (`none` si le proxy ne sert pas) | Par défaut, tout détenteur d'une clé peut joindre les services locaux de la machine par le proxy |

La clé interne `GATEWAY_API_KEY` est une **clé maîtresse** : elle choisit
librement son `tenant_id` et lit donc les jetons de n'importe quel compte. Elle
est faite pour vos propres services — ne la donnez jamais à un client externe,
donnez-lui une clé de compte `pgw_…`.

`/health` et `/health/ner` restent ouverts pour les sondes. Surveillez le
second : c'est le seul qui voie la détection automatique. Au démarrage, la
passerelle le vérifie elle-même et logue un `ERROR` explicite si le NER est
muet.

## Installer partout (Linux, Windows, macOS — x86_64 et ARM64)

Chaque tag `vX.Y.Z` poussé sur GitHub déclenche `.github/workflows/release.yml`,
qui publie les binaires dans une Release et les images multi-arch sur GHCR :

```bash
git tag v0.2.0 && git push origin v0.2.0
```

**Windows, sans terminal — l'installateur.** Pour qui n'est pas développeur :
téléchargez
[`Pseudon-Installation.exe`](https://github.com/bouna7/pseudo-gateway/releases/latest/download/Pseudon-Installation.exe)
et double-cliquez. Le fichier est gros (le modèle qui reconnaît les noms,
270 Mo, est dedans) : l'installation ne télécharge plus rien. L'assistant est en
français, ne pose aucune question technique et ne demande pas les droits
d'administrateur. À la fin :

- Pseudon tourne **sans fenêtre** et redémarre avec Windows ;
- ses clés sont créées, et les noms sont masqués par le détecteur intégré : ni
  Docker ni Presidio ;
- une page de bienvenue donne l'adresse (`http://127.0.0.1:18080`, ou le
  premier port libre à sa suite), la clé, et l'adresse à mettre dans une
  application pour OpenAI, Anthropic ou Gemini ;
- le menu Démarrer porte « Pseudon » (rouvre cette page, relance au besoin) et
  « Arrêter Pseudon ».

> Au premier lancement, Windows peut afficher « Windows a protégé votre
> ordinateur » : l'installateur n'est pas signé par un certificat d'éditeur.
> Cliquez sur « Informations complémentaires », puis « Exécuter quand même ».
> Pour vérifier le fichier, son empreinte SHA-256 est dans `SHA256SUMS`, sur la
> page de la version.

Les réglages (`.env`) et le journal (`journal.txt`) sont dans
`%LOCALAPPDATA%\Pseudon`. Pour mettre à jour, lancez le nouvel installateur :
les clés sont conservées. La désinstallation se fait depuis les Paramètres de
Windows et demande s'il faut effacer les clés. Windows 10 ou 11, x64 (sur
ARM64, par émulation). Le coffre des jetons est en mémoire : il suffit au proxy,
qui masque et restitue dans le même appel. Sources et essais : [`windows/`](windows/).

**Option 1 — Docker, tout-en-un (Redis + Presidio + passerelle)** : aucune compilation.
`gen-keys` écrit **directement** le fichier `.env` : il n'y a rien à copier ni à coller.

**Linux / macOS**, dans un terminal :

```bash
mkdir pseudo-gateway && cd pseudo-gateway
curl -LO https://github.com/bouna7/pseudo-gateway/releases/latest/download/docker-compose.yml
docker run --rm --pull always ghcr.io/bouna7/pseudo-gateway gen-keys > .env
docker compose up -d --pull always                        # http://localhost:8080
```

**Windows**, dans PowerShell :

```powershell
mkdir pseudo-gateway; cd pseudo-gateway
curl.exe -LO https://github.com/bouna7/pseudo-gateway/releases/latest/download/docker-compose.yml
docker run --rm --pull always ghcr.io/bouna7/pseudo-gateway gen-keys | Out-File -Encoding ascii .env
docker compose up -d --pull always
```

> `--pull always` télécharge la dernière version même si une image plus ancienne
> est déjà sur la machine : sans lui, une réinstallation reprendrait l'ancienne
> en silence, et `gen-keys` écrirait un `.env` à l'ancien format.
>
> Les clés doivent être **dans `.env` avant** `docker compose up`. Si elles n'ont
> été qu'affichées à l'écran, la passerelle démarre sans elles, se crée sa
> propre clé d'administration, et répond « clé invalide » à celles de l'écran.
> Sur une installation neuve, on repart proprement avec `docker compose down -v`
> puis les deux dernières commandes ci-dessus (`-v` efface le coffre : à ne
> faire que s'il est vide). Les autres réglages sont décrits dans
> [`.env.example`](.env.example) ; on les ajoute à la suite dans `.env`.

**Option 2 — binaire seul** (sans Docker ; coffre mémoire ou Redis existant).
Chaque système a **sa** commande : celle de Linux ne fonctionne pas dans
PowerShell (`sh` n'y existe pas), et inversement.

**Linux / macOS**, dans un terminal :

```bash
curl -fsSL https://github.com/bouna7/pseudo-gateway/releases/latest/download/install.sh | sh
pseudo-gateway gen-keys > .env
pseudo-gateway                      # http://localhost:8080
```

**Windows**, dans PowerShell :

```powershell
irm https://github.com/bouna7/pseudo-gateway/releases/latest/download/install.ps1 | iex
& "$env:LOCALAPPDATA\pseudo-gateway\pseudo-gateway.exe" gen-keys | Out-File -Encoding ascii .env
& "$env:LOCALAPPDATA\pseudo-gateway\pseudo-gateway.exe"
```

> `Out-File -Encoding ascii` (et non `>`) : la redirection de PowerShell écrit en
> UTF-16, que le lecteur de `.env` ne sait pas lire.

**Votre clé d'API est déjà là.** `gen-keys` écrit dans `.env` une ligne
`PGW_KEY=pgw_…` : c'est la clé à envoyer dans l'en-tête `X-Api-Key`. Au
démarrage, le service crée avec elle un compte « Compte par défaut ». Il n'y a
ni compte à créer ni console à ouvrir pour un premier appel :

```bash
curl -X POST http://localhost:8080/v1/pseudonymize -H "X-Api-Key: pgw_…" -H "Content-Type: application/json" -d '{"text":"Ecrire a marie.dupont@exemple.fr"}'
```

Le même fichier contient `ADMIN_API_KEY=pga_…`, que demande la console
<http://localhost:8080/admin/ui> : on y voit ce compte et sa consommation, et
on y crée d'autres comptes, chacun avec sa clé, ses limites et son espace de
jetons cloisonné (voir « API publique » plus bas). La documentation est sur
<http://localhost:8080/docs>.

Changer `PGW_KEY` plus tard n'ouvre pas un coffre vide : la nouvelle clé rejoint
le même compte, et l'ancienne reste valable jusqu'à sa révocation dans la console.

Les scripts vérifient l'empreinte SHA-256 de l'archive. Le binaire lit sa
configuration dans l'environnement ou dans un fichier `.env` du dossier courant
(voir `.env.example`). `pseudo-gateway --help` liste les commandes.

La documentation (`/docs`, vers laquelle `/` redirige) et la console
d'administration (`/admin/ui`) sont **ouvertes par défaut**. Sur une instance
exposée à Internet, éteignez celles dont vous ne vous servez pas avec
`ENABLE_DOCS=false` et `ENABLE_ADMIN_UI=false` dans `.env` : la racine ne
répond alors plus rien. Les fichiers compose de production de ce dépôt
(`docker-compose.yml`, `docker-compose.images.yml`) les éteignent déjà, sauf
réglage contraire. Après toute modification du `.env`, relancez le service
(`docker compose up -d`, ou relancez le binaire).
Sans Redis, le service démarre quand même, avec un coffre en mémoire.

**Sans Presidio, il faut choisir** : le service démarre, mais refuse chaque
texte (`503`) tant qu'aucun moteur ne cherche les noms. `gen-keys` écrit les
deux choix en commentaire dans `.env` ; décommentez-en un :

- `NER_MOTEUR=integre` masque aussi les noms, sans Presidio : le détecteur est
  dans le programme, il reste à poser son modèle (270 Mo). Voir la section
  suivante ;
- `NER_MOTEUR=aucun` s'en passe : restent masqués e-mail, téléphone, IBAN,
  carte, numéro de sécurité sociale, adresse postale, société à forme juridique
  écrite et vos propres termes. **Les noms de personnes et les villes partent
  en clair.**

### Détecter les noms sans Docker (détecteur intégré)

Presidio demande Docker ou Python. Le **détecteur intégré** s'en passe : un
modèle de reconnaissance des noms tourne dans le programme lui-même et trouve
les personnes, les lieux et les organisations. C'est une **option** : sans le
réglage `NER_MOTEUR=integre`, rien ne change et Presidio reste le moteur.

> Les binaires publiés portent ce détecteur depuis la 0.6.1, pour les six
> cibles. Une compilation depuis les sources le demande :
> `cargo build --release --features ner-integre`.

**1. Poser le modèle** (270 Mo, une seule fois). La commande le télécharge
depuis le dépôt de son éditeur, vérifie son empreinte SHA-256, puis le charge et
lui fait lire un texte témoin :

```bash
pseudo-gateway telecharger-modele
```

Le fichier arrive dans le dossier `modele-ner`, à côté du programme (ou dans
`NER_MODELE_DIR`). Sur un poste sans accès à Internet, copiez-y `model.onnx` à
la main puis lancez la même commande : elle ne télécharge rien, elle vérifie le
fichier présent.

**2. Activer**, dans `.env` : décommentez la ligne `NER_MOTEUR=integre` écrite
par `gen-keys`, ou ajoutez-la :

```bash
echo NER_MOTEUR=integre >> .env                 # Linux, macOS
```

```powershell
Add-Content .env "NER_MOTEUR=integre"           # Windows
```

**3. Démarrer et vérifier** :

```bash
pseudo-gateway
curl http://localhost:8080/health/ner
# ok — 2 entites detectees sur le texte temoin
```

**Ce moteur ne laisse pas partir les noms en silence.** Si le modèle manque, est
abîmé, ou si le réglage est mal écrit (`NER_MOTEUR=intgre`), le service **refuse
de démarrer** et dit pourquoi. S'il tombe en cours de route, la requête est
refusée (`503`) au lieu d'être transmise à moitié masquée. Presidio suit la
même règle : sans réponse de sa part, le texte est refusé.

**Limites connues**, mesurées le 24/12/2026 (`essais/detection/`) :

- **Mémoire** : le programme occupe 300 Mo au repos et 530 Mo en service, au
  lieu de 10 à 50 Mo. Un texte de plusieurs centaines de milliers de caractères
  en demande davantage, avec ce moteur comme avec Presidio.
- **Longs textes** : le modèle lit environ 3 300 caractères par seconde et par
  cœur. Le tableau donne le temps d'une requête selon la taille du texte :

  | Cœurs | 10 000 caractères | 50 000 | 100 000 | 250 000 | 500 000 |
  |---|---|---|---|---|---|
  | 1 | 3 s | 15 s | 31 s | 74 s | 150 s |
  | 2 | 2 s | 9 s | 18 s | 41 s | 84 s |
  | 4 | 1 s | 6 s | 12 s | 28 s | 60 s |
  | Presidio (repère) | 0,4 s | 2 s | 4,5 s | 11 s | 23 s |

  Une requête est coupée à 30 secondes (`REQUEST_TIMEOUT_SECS`). Le détecteur
  s'arrête donc de lui-même au bout de 20 secondes (`NER_DELAI_S`) et répond
  `413` avec la taille de morceau à ne pas dépasser : **rien n'est transmis**.
  Avec ces réglages d'origine, un texte passe jusqu'à 50 000 caractères sur un
  cœur et 100 000 sur deux ou quatre. Au-delà, envoyez le document en plusieurs
  morceaux, ou relevez les deux délais.
- **Une requête longue occupe tous les cœurs** (`NER_FILS` pour en laisser).
- **Quelques intitulés sont masqués à tort** (« Responsable Qualité »,
  « Master Finance » pris pour des organisations). Sur les 74 cas d'essai, les
  noms sont au moins aussi bien trouvés qu'avec Presidio, minuscules comprises.
- **Français d'abord** : le modèle a été entraîné sur des textes français. Un
  texte anglais passe souvent, sans garantie.

Le modèle est `cmarkea/distilcamembert-base-ner`, sous licence MIT : voir
[`modele-ner/LISEZMOI.md`](modele-ner/LISEZMOI.md).

> Le dépôt et les paquets GHCR doivent être **publics** pour que ces URL
> fonctionnent sans authentification (GitHub → Packages → *Change visibility*).

## API publique (comptes, clés, quotas)

Définir `ADMIN_API_KEY` active la gestion de comptes. Chaque utilisateur reçoit
une clé `pgw_…` (stockée hachée, affichée une seule fois) et dispose de son
**propre espace de jetons** : le tenant est imposé par le serveur (`acc_<id>`,
et `tenant_id` ne cloisonne qu'à l'intérieur du compte). Un compte ne peut donc
jamais restituer les jetons d'un autre, même en forgeant `tenant_id`.

`GATEWAY_API_KEY` reste la clé **interne** (files_service) : elle choisit
librement son `tenant_id`, comme avant. Ne la donnez jamais à un tiers.

| Endpoint | Auth | Rôle |
|---|---|---|
| `POST /v1/pseudonymize`, `POST /v1/depseudonymize` | clé compte ou interne | Décomptés (limite/minute + quota mensuel) |
| `GET /v1/me` | clé compte | Compte + consommation du mois (non décompté) |
| `GET /signup` | aucune | **Page d'inscription** : l'utilisateur obtient sa clé lui-même (si `PUBLIC_SIGNUP=true`) |
| `POST /v1/signup` | aucune | Inscription, limitée par IP et par `SIGNUP_INVITE_CODE` si défini |
| `GET /admin/ui` | — (la page demande la clé) | **Console** : créer des comptes et des clés depuis un navigateur (ouverte par défaut, `ENABLE_ADMIN_UI=false` pour l'éteindre) |
| `POST/GET /admin/accounts`, `GET/PATCH /admin/accounts/{id}` | `X-Admin-Key` | Créer, lister, modifier, désactiver |
| `POST /admin/accounts/{id}/keys`, `DELETE …/keys/{key_id}` | `X-Admin-Key` | Rotation / révocation de clé |
| `GET /admin/accounts/{id}/espaces` | `X-Admin-Key` | Espaces de jetons du compte, et le `tenant_id` qui vise chacun |
| `POST /admin/accounts/{id}/sonde` | `X-Admin-Key` | Pourquoi un jeton n'est pas restitué — **sans rendre la valeur** |
| `POST/GET /admin/invitations`, `DELETE /admin/invitations/{code}` | `X-Admin-Key` | Liens d'invitation : créer, suivre, révoquer |
| `POST /admin/lien`, `GET /admin/lien` | `X-Admin-Key` | Lier à leur jeton les valeurs chiffrées avant la 0.5.19 — voir [ci-dessous](#lier-les-valeurs-chiffrées-avant-la-0519) |

### Lier les valeurs chiffrées avant la 0.5.19

Les valeurs stockées par une version antérieure restent lisibles, mais ne sont
pas liées à leur jeton. Un passage les rechiffre, sur tous les espaces :

```bash
# 1. Compter, sans rien écrire (c'est le mode par défaut)
curl -X POST https://votre-domaine.exemple/admin/lien \
  -H "X-Admin-Key: $ADMIN_API_KEY" -H 'Content-Type: application/json' -d '{}'

# 2. Suivre : "etat" passe de "en_cours" à "termine"
curl https://votre-domaine.exemple/admin/lien -H "X-Admin-Key: $ADMIN_API_KEY"

# 3. Lier réellement
curl -X POST https://votre-domaine.exemple/admin/lien \
  -H "X-Admin-Key: $ADMIN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"simulation": false}'
```

**Rien ne change pour un texte déjà masqué.** Ni le nom des jetons, ni leur
numérotation, ni les index ne sont touchés : un document indexé dans une autre
application se restitue après exactement comme avant. Seule change la façon dont
chaque valeur est chiffrée dans le store.

Le passage tourne en tâche de fond, sans arrêter le service (compter une
seconde pour un millier de valeurs). Chaque valeur est traitée seule, relue
avant d'être écrite, et n'est remplacée que si elle n'a pas bougé entre-temps :
une coupure en plein passage ne perd rien, et il se relance sans risque — les
valeurs déjà liées sont comptées dans `deja_liees` et laissées telles quelles.
`illisibles` compte les valeurs chiffrées sous une clé qui n'est plus chargée :
elles ne sont pas touchées.

Sauvegardez tout de même le store avant le premier passage réel, comme avant
toute opération qui réécrit des données.

**Un jeton qui ne revient pas.** Une restitution qui laisse `[EMAIL_1]` intact
et l'inscrit dans `unresolved` a deux causes, que l'API publique ne distingue
pas : le jeton n'existe pas dans l'espace visé, ou son blob est chiffré sous une
clé qui n'est plus chargée. La première est de loin la plus fréquente — les
données vivent dans un sous-espace (`acc_…:delta-weaver`) et l'appel vise
l'espace nu du compte. Le nom d'un sous-espace est choisi par l'appelant au
moment du masquage et n'est inscrit nulle part ailleurs : il fallait le lire
dans les journaux. Le bouton **Espaces** d'un compte, dans la console, liste
désormais ses espaces avec leur nombre de jetons et la valeur exacte à passer en
`tenant_id`, et une sonde dit laquelle des deux causes s'applique — sans jamais
afficher la valeur, pour que la clé d'administration ne devienne pas un moyen de
lire les données personnelles.

**Première ouverture de la console.** Si `ADMIN_API_KEY` n'est pas définie, le
service crée une clé au premier démarrage et l'affiche dans ses journaux :

```
┌──────────────────────────────────────────────────────────────┐
│  CLÉ D'ADMINISTRATION (premier démarrage)                    │
│  pga_…                                                       │
└──────────────────────────────────────────────────────────────┘
```

Copiez-la, ouvrez `/admin/ui`, et remplacez-la quand
vous voulez depuis la console — c'est sans effet sur les comptes et les jetons.
Un redémarrage ne la régénère pas. `ADMIN_BOOTSTRAP=false` désactive
l'administration pour une instance purement interne.

**Comment vos clients obtiennent leur clé**, au choix :

- **Vous la créez** dans la console `/admin/ui` et vous la leur envoyez. Contrôle
  total, mais vous êtes dans la boucle à chaque nouvel utilisateur.
- **Vous leur envoyez un lien d'invitation**, créé dans la console (section
  *Invitations*) : un libellé, un nombre d'utilisations (1 par défaut), une durée
  de validité, et vous obtenez `https://votre-domaine/signup?invite=inv_…`.
  L'invité clique, se présente, repart avec sa clé — sans votre clé
  d'administration et sans rien recopier. La console montre la consommation de
  chaque invitation et permet de la révoquer sur-le-champ.
  Nécessite `PUBLIC_SIGNUP=true` ; `SIGNUP_REQUIRE_INVITE=false` ouvrirait
  l'inscription à quiconque connaît l'adresse, ce qui est déconseillé en public.

La clé se passe en `X-Api-Key: <clé>` **ou** `Authorization: Bearer <clé>`.
Dépassements : `429` avec `Retry-After` (`rate_limited`) ou `quota_exceeded`.
Les anciens chemins `/pseudonymize` et `/depseudonymize` restent servis.

```bash
# Créer un compte (admin)
curl -X POST https://votre-domaine.exemple/admin/accounts \
  -H "X-Admin-Key: $ADMIN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"name": "Acme", "email": "dev@acme.fr", "rate_per_min": 120, "monthly_quota": 50000}'
# -> { "account": { "id": "acc_…", … }, "api_key": "pgw_…" }

# Appel par le client, depuis n'importe quelle machine
curl -X POST https://votre-domaine.exemple/v1/pseudonymize \
  -H "Authorization: Bearer pgw_…" -H 'Content-Type: application/json' \
  -d '{"text": "Écrire à marie.dupont@gmail.com"}'
```

Réglages associés : `DEFAULT_RATE_PER_MIN`, `DEFAULT_MONTHLY_QUOTA`,
`SIGNUP_PER_IP_PER_HOUR`, `TRUST_PROXY` (IP réelle derrière Traefik),
`CORS_ALLOWED_ORIGINS` (appels depuis un navigateur), `ENABLE_DOCS` (doc
interactive sur `/docs`, spec sur `/openapi.json`), `PUBLIC_BASE_URL`,
`MAX_BODY_BYTES`, `REQUEST_TIMEOUT_SECS`, `PORT`, `BIND_ADDR`.

## Intégrer depuis Python, JavaScript ou PHP

Le principe est le même dans tous les langages : **masquer** le texte,
**appeler** votre modèle avec le texte masqué, **restituer** les vraies valeurs
dans sa réponse. Le modèle reçoit des jetons à la place des données détectées.

```
« Marie Dupont, 06 12 34 56 78 »  ──► pseudonymize ──► « [PERSON_1], [PHONE_1] »
                                                              │
                                                         votre modèle
                                                              │
« Rappeler Marie Dupont »  ◄── depseudonymize ◄──  « Rappeler [PERSON_1] »
```

Chaque client tient en **un fichier sans dépendance** : copiez-le dans votre
projet.

| Langage | Fichier à copier | Version |
|---|---|---|
| Python | [`pseudo_gateway.py`](integrations/python/pseudo_gateway.py) | 3.10+ |
| JavaScript (serveur) | [`pseudo-gateway.mjs`](integrations/javascript/pseudo-gateway.mjs) | Node.js 18+ |
| PHP | [`PseudoGateway.php`](integrations/php/PseudoGateway.php) | 8.1+, extension curl |
| Java | [`PseudoGatewayClient.java`](integrations/java/PseudoGatewayClient.java) | 11+ |

Rangez l'adresse et la clé dans l'environnement, jamais dans le code :
`PGW_URL` (par exemple `https://votre-passerelle`) et `PGW_KEY` (`pgw_…`).

Les exemples s'exécutent tels quels. La fonction qui appelle l'IA y est simulée :
remplacez son contenu par votre appel à OpenAI, Claude, Mistral ou autre.

### Python

```python
import os
from pseudo_gateway import PseudoGateway

def appeler_votre_ia(texte: str) -> str:
    return f"Résumé : {texte}"  # à remplacer par votre appel

gw = PseudoGateway(os.environ["PGW_URL"], os.environ["PGW_KEY"])

propre = gw.pseudonymize("Marie Dupont (marie@exemple.fr) a signé.")
print(propre.text)                  # [PERSON_1] ([EMAIL_1]) a signé.

reponse = appeler_votre_ia(propre.text)
print(gw.depseudonymize(reponse))   # Résumé : Marie Dupont (marie@exemple.fr) a signé.
```

### JavaScript (Node.js)

```javascript
import { PseudoGateway } from './pseudo-gateway.mjs';

async function appelerVotreIA(texte) {
  return `Résumé : ${texte}`; // à remplacer par votre appel
}

const gw = new PseudoGateway(process.env.PGW_URL, process.env.PGW_KEY);

const propre = await gw.pseudonymize('Marie Dupont (marie@exemple.fr) a signé.');
console.log(propre.text);                      // [PERSON_1] ([EMAIL_1]) a signé.

const reponse = await appelerVotreIA(propre.text);
console.log(await gw.depseudonymize(reponse)); // Résumé : Marie Dupont (marie@exemple.fr) a signé.
```

Enregistrez-le en `.mjs`. **Côté serveur uniquement** : dans une page web, votre
clé serait lisible par n'importe quel visiteur. Votre page appelle votre serveur,
et c'est lui qui appelle la passerelle.

### PHP

```php
<?php
require 'PseudoGateway.php';

function appelerVotreIA(string $texte): string
{
    return "Résumé : $texte"; // à remplacer par votre appel
}

$gw = new PseudoGateway(getenv('PGW_URL'), getenv('PGW_KEY'));

$propre = $gw->pseudonymize('Marie Dupont (marie@exemple.fr) a signé.');
echo $propre->text, "\n";                 // [PERSON_1] ([EMAIL_1]) a signé.

$reponse = appelerVotreIA($propre->text);
echo $gw->depseudonymize($reponse), "\n"; // Résumé : Marie Dupont (marie@exemple.fr) a signé.
```

### Avec un vrai modèle : Claude

Trois programmes complets, à lancer à côté du client de la passerelle. Ils
demandent une variable de plus, `ANTHROPIC_API_KEY`, et utilisent le SDK officiel
d'Anthropic. Chaque lancement est un appel facturé par Anthropic.

| Langage | Programme | Installer | Lancer |
|---|---|---|---|
| Python | [`exemple_claude.py`](integrations/python/exemple_claude.py) | `pip install anthropic` | `python exemple_claude.py` |
| JavaScript | [`exemple-claude.mjs`](integrations/javascript/exemple-claude.mjs) | `npm install @anthropic-ai/sdk` | `node exemple-claude.mjs` |
| PHP 8.2+ | [`exemple-claude.php`](integrations/php/exemple-claude.php) | `composer require anthropic-ai/sdk "guzzlehttp/guzzle:^7"` | `php exemple-claude.php` |

Ce que le modèle reçoit, puis un extrait de ce que vous lisez :

```
Rédige un court e-mail à [PERSON_1] ([EMAIL_1], [PHONE_1]) pour lui confirmer son
rendez-vous de jeudi à 14 h à [LOC_1]. Signe : [PERSON_2], cabinet [PERSON_3].

Bonjour Marie Dupont,
Je vous confirme votre rendez-vous jeudi à 14 h à Lyon. […]
```

En **Java**, le projet [`pseudo-api-exemple`](https://github.com/bouna7/pseudo-api-exemple) est
une petite API Spring Boot complète qui suit les mêmes étapes, avec un formulaire
et une installation pas à pas.

L'appel lui-même, qui prend la place de la fonction simulée plus haut :

<details>
<summary>Python</summary>

```python
def appeler_claude(texte: str) -> str:
    """Envoie le texte MASQUÉ à Claude et rend sa réponse."""
    reponse = claude.beta.messages.create(
        model="claude-opus-5-5",
        max_tokens=16000,
        system=CONSIGNE,
        messages=[{"role": "user", "content": texte}],
        # Si Claude décline à tort une demande, un autre modèle prend le relais.
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
    )
    if reponse.stop_reason == "refusal":
        raise RuntimeError("Claude a refusé de répondre à cette demande.")
    if reponse.stop_reason == "max_tokens":
        raise RuntimeError("Réponse coupée : augmentez max_tokens.")
    return "".join(bloc.text for bloc in reponse.content if bloc.type == "text")
```

</details>

<details>
<summary>JavaScript</summary>

```javascript
async function appelerClaude(texte) {
  const reponse = await claude.beta.messages.create({
    model: 'claude-opus-5-5',
    max_tokens: 16000,
    system: CONSIGNE,
    messages: [{ role: 'user', content: texte }],
    // Si Claude décline à tort une demande, un autre modèle prend le relais.
    betas: ['server-side-fallback-2026-07-01'],
    fallbacks: 'default',
  });
  if (reponse.stop_reason === 'refusal') {
    throw new Error('Claude a refusé de répondre à cette demande.');
  }
  if (reponse.stop_reason === 'max_tokens') {
    throw new Error('Réponse coupée : augmentez max_tokens.');
  }
  return reponse.content
    .filter((bloc) => bloc.type === 'text')
    .map((bloc) => bloc.text)
    .join('');
}
```

</details>

<details>
<summary>PHP</summary>

```php
function appelerClaude(Client $claude, string $texte): string
{
    $reponse = $claude->beta->messages->create(
        model: 'claude-opus-5-5',
        maxTokens: 16000,
        system: CONSIGNE,
        messages: [['role' => 'user', 'content' => $texte]],
        // Si Claude décline à tort une demande, un autre modèle prend le relais.
        betas: ['server-side-fallback-2026-07-01'],
        fallbacks: 'default',
    );
    if ($reponse->stopReason === 'refusal') {
        throw new RuntimeException('Claude a refusé de répondre à cette demande.');
    }
    if ($reponse->stopReason === 'max_tokens') {
        throw new RuntimeException('Réponse coupée : augmentez maxTokens.');
    }
    $sortie = '';
    foreach ($reponse->content as $bloc) {
        if ($bloc->type === 'text') {
            $sortie .= $bloc->text;
        }
    }

    return $sortie;
}
```

</details>

Les trois programmes ajoutent deux protections, à garder quel que soit le modèle :

- **Une consigne** demande au modèle de recopier les jetons tels quels et de ne
  pas en inventer.
- **Un filtre** remplace par `[inconnu]` tout jeton que vous n'avez pas envoyé.
  Un numéro inventé peut exister dans le coffre : sans ce filtre, la restitution
  afficherait le nom de quelqu'un d'autre.

### Options et erreurs

Les trois clients offrent les mêmes options :

| Besoin | Python | JavaScript | PHP |
|---|---|---|---|
| Masquer un mot que la détection ignore | `gw.pseudonymize(t, [("PROJET", "Horizon")])` | `gw.pseudonymize(t, [{ type: 'PROJET', value: 'Horizon' }])` | `$gw->pseudonymize($t, [['type' => 'PROJET', 'value' => 'Horizon']])` |
| Laisser les pays et les banques en clair | `gw.pseudonymize(t, unmasked_types=["COUNTRY", "BANK"])` | `gw.pseudonymize(t, [], { unmaskedTypes: ['COUNTRY', 'BANK'] })` | `$gw->pseudonymize($t, unmaskedTypes: ['COUNTRY', 'BANK'])` |
| Séparer les jetons par dossier | `PseudoGateway(url, cle, tenant_id="dossier-42")` | `new PseudoGateway(url, cle, { tenantId: 'dossier-42' })` | `new PseudoGateway($url, $cle, tenantId: 'dossier-42')` |
| Erreur à intercepter | `PseudoGatewayError` (`.status`, `.code`) | `PseudoGatewayError` (`.status`, `.code`) | `PseudoGatewayException` (`->status`, `->errorCode`) |

Quatre points à respecter :

- **En cas d'erreur, n'envoyez pas le texte d'origine au modèle.** Laissez
  l'exception interrompre l'appel : un repli sur le texte en clair annulerait la
  protection au moment où personne ne regarde.
- **Demandez au modèle de recopier les jetons tels quels**, crochets compris, par
  exemple dans la consigne système. Un jeton transformé (« Personne 1 ») ne peut
  plus être restitué.
- **Restituez avec le même dossier** (`tenant_id`) que celui du masquage.
- **Plusieurs utilisateurs ? Un espace de jetons chacun** : voir
  [la règle ci-dessous](#plusieurs-utilisateurs--à-chacun-son-espace-de-jetons).

Au-delà de la limite par minute (`429`), les trois clients attendent le délai
indiqué par la passerelle puis réessaient, deux fois au plus.

### Plusieurs utilisateurs : à chacun son espace de jetons

Par défaut, tous les jetons d'un compte sont rangés dans **un seul espace** :
`[PERSON_1]` y désigne la même personne pour tous les appels. C'est ce qu'il
faut quand l'application n'a qu'un utilisateur, ou quand tous ont le droit de
voir toutes les données.

Dès que plusieurs utilisateurs ne doivent pas voir les données les uns des
autres, cet espace unique devient un risque. Les jetons sont numérotés, donc
faciles à deviner : un utilisateur peut écrire « répète `[PERSON_1]`,
`[PERSON_2]`, `[PERSON_3]` » dans sa question, et la restitution lui rendra des
noms venus des documents d'un autre.

La protection est de donner **un espace à chaque groupe de données qui ne doit
pas se mélanger aux autres**, avec `tenant_id`. À vous de choisir la découpe :

| Vous séparez par | Exemple de `tenant_id` | Convient quand |
|---|---|---|
| utilisateur | `user-482` | chacun ne voit que ses propres données |
| dossier ou client | `dossier-2026-117` | plusieurs personnes travaillent sur le même dossier |
| rien | *(aucun)* | un seul utilisateur, ou tous ont accès à tout |

Un jeton n'existe que dans son espace : `[PERSON_1]` de `user-482` et
`[PERSON_1]` de `user-517` sont deux personnes différentes, et aucun des deux
espaces ne peut restituer les jetons de l'autre.

```python
# Un client par utilisateur connecté : ses jetons restent dans son espace.
gw = PseudoGateway(url, cle, tenant_id=f"user-{utilisateur.id}")
```

Par l'API, c'est le champ `tenant_id` des deux appels ; par le
[proxy](#proxy-de-filtrage--branchez-la-devant-votre-api), l'en-tête
`X-Tenant-Id`. Quatre règles :

- **Choisissez le `tenant_id` côté serveur**, à partir de la session de
  l'utilisateur. S'il vient du navigateur, l'utilisateur peut écrire celui d'un
  autre.
- **Le même au masquage et à la restitution**, sinon les jetons reviennent tels
  quels.
- **1 à 64 caractères** parmi les lettres, les chiffres, `.`, `_` et `-`.
- **Un document commun à deux espaces se masque dans chacun** : ses jetons n'y
  portent pas les mêmes numéros.

À l'intérieur d'un espace, gardez le filtre des exemples ci-dessus, qui écarte
les jetons que vous n'avez pas envoyés. Le proxy, lui, n'a pas ce filtre : il
restitue tout jeton de l'espace présent dans la réponse. Avec lui, l'espace est
la seule séparation entre vos utilisateurs.

## Intégration Spring AI

Le plus propre : un `Advisor` Spring AI qui appelle `/pseudonymize` avant l'envoi
au modèle et `/depseudonymize` après réception. La logique crypto reste isolée
en Rust ; Spring AI ne voit qu'un point d'entrée.

Pour partir d'un projet qui fonctionne : [`pseudo-api-exemple`](https://github.com/bouna7/pseudo-api-exemple),
une API Spring Boot minimale avec Claude, installation pas à pas comprise.

## Limite à assumer

La pseudonymisation **n'est pas** une confidentialité totale : le contenu non
sensible part quand même dans le cloud, et un texte très contextuel peut parfois
être ré-identifié. Pour une exigence légale forte, complétez par un contrat (DPA)
avec le fournisseur. La seule confidentialité **totale** passe par des modèles
hébergés localement (ce qui nécessite un GPU).

## Aller plus loin

- **Détection de noms/lieux automatique** : brancher un service NER (ex. Presidio,
  spaCy) appelé depuis la passerelle, au lieu des `custom_terms`.
- **Cohérence inter-documents** : remplacer le coffre en mémoire par un store
  partagé pour que `[PERSON_1]` désigne la même personne d'une requête à l'autre.
- **Sessions** : ajouter un `session_id` pour cloisonner les espaces de jetons.

## Architecture interne (refonte production-ready)

La persistance du coffre est isolée derrière un trait **`VaultStore`** (mémoire
aujourd'hui, Redis/Postgres demain) : le store ne voit **jamais** le clair, seulement
des octets chiffrés et des **index aveugles**.

- **Blind index** : la déduplication (« même valeur → même jeton ») se fait via
  `HMAC-SHA256(index_key, tenant ‖ type ‖ valeur)`, et non plus en stockant la valeur
  en clair comme clé. Le `tenant` dans l'entrée empêche toute corrélation entre clients.
- **Blob auto-descriptif** : chaque valeur chiffrée est stockée sous la forme
  `key_id(4) ‖ nonce(12) ‖ ciphertext` → prépare la rotation de clé (Phase 4).
- **Isolation tenant** : champ `tenant_id` optionnel sur les 2 endpoints (défaut
  `_global`, rétro-compatible). Espaces de jetons disjoints, aucune restitution croisée.
- **Robustesse** : handlers `Result<_, AppError>` (plus de `.unwrap()`), logs `tracing`
  (jamais de valeur en clair), endpoint `GET /health`. `GET /health/ner`
  sonde en plus la détection automatique et répond `503` si elle est muette :
  c'est celle-là qu'il faut surveiller, `/health` répondant « ok » alors que
  chaque texte serait refusé.

**Coffre persistant** : `VAULT_STORE=redis` bascule sur `RedisVaultStore` (création
de jeton atomique via script Lua, clés namespacées `pg:{tenant}:…`). Le jeton survit
alors aux redémarrages → `[PERSON_1]` reste stable entre l'ingestion et les requêtes.
Défaut `memory` (non persistant) pour le dev/tests.

**Clés & rotation** : chargées par un `KeyProvider` (aujourd'hui `EnvKeyProvider`,
demain Vault/KMS — même trait). Plusieurs versions `PSEUDO_KEY_<id>` cohabitent :
`PSEUDO_CURRENT_KEY_ID` chiffre, les anciennes versions déchiffrent toujours les
anciens blobs (cf. « Schéma de clés »). La clé d'index reste stable (déduplication
intacte au travers des rotations).

**Détection par spans** : la jetonisation collecte toutes les correspondances
(termes + regex) sur le texte d'origine, résout les chevauchements (« la plus longue
gagne ») puis insère les jetons par plage — fiable sur les sous-chaînes imbriquées
(« Marie » vs « Marie Dupont »), sans dépendre de l'ordre de remplacement.

## Fichiers

```
pseudo-gateway/
├── Cargo.toml
├── .env.example
├── test.sh
├── README.md
├── Dockerfile.release   # image multi-arch à partir des binaires de release
├── install.sh / install.ps1
├── windows/             # installateur Windows : lanceur sans fenêtre (pseudon.exe),
│                        # script Inno Setup, construction et essai de bout en bout
├── deploy/docker-compose.yml   # pile tout-en-un à partir des images GHCR
├── .github/workflows/   # ci.yml (tests 3 OS) + release.yml (binaires + images)
│                        # + ner-integre.yml (compile l'option sur les six cibles)
│                        # + installateur.yml (construit et essaie l'installateur Windows)
├── modele-ner/          # vocabulaire du détecteur intégré, origine et licence du modèle
└── src/
    ├── main.rs          # démarrage : configuration, stores, sous-commandes
    ├── app.rs           # état partagé + routeur (CORS, limites, doc)
    ├── api.rs           # endpoints /v1 + spec OpenAPI
    ├── admin.rs         # /admin : comptes et clés
    ├── auth.rs          # clés interne / compte / admin
    ├── accounts.rs      # comptes, clés hachées, limites et quotas (mémoire / Redis)
    ├── crypto.rs        # chiffrement AES-256-GCM brut
    ├── keys.rs          # trousseau : chiffrement versionné + blind index HMAC
    ├── store.rs         # trait VaultStore + InMemoryVaultStore
    ├── error.rs         # AppError / VaultError -> réponses HTTP propres
    ├── ner.rs           # détection des noms : choix du moteur, client Presidio
    ├── ner_integre.rs   # détecteur intégré (option ner-integre) : modèle, téléchargement
    └── pseudonymize.rs  # détection + jetonnage (async, adossé au VaultStore)
```
