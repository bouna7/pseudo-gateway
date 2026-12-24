//! Proxy de filtrage : on le branche devant une API existante, il masque.
//!
//! `POST /proxy/api.openai.com/v1/chat/completions` relaie l'appel vers
//! `https://api.openai.com/v1/chat/completions`, en remplaçant les données
//! sensibles du corps par des jetons à l'aller, et en restituant les vraies
//! valeurs dans la réponse au retour. Côté appelant, une seule chose change :
//! l'URL de base de son client. Aucun appel à `/v1/pseudonymize`, aucun code de
//! masquage à écrire, rien à changer dans la lecture de la réponse.
//!
//! Les deux en-têtes ont des rôles distincts, et c'est le point à retenir :
//!
//! | En-tête | Contenu | Devenir |
//! |---|---|---|
//! | `X-Api-Key` | clé de la passerelle (`pgw_…`) | consommée ici, **jamais relayée** |
//! | `Authorization` | clé de votre fournisseur | relayée telle quelle, jamais lue |
//!
//! Choix assumé : **si le corps ne peut pas être inspecté, la requête est
//! refusée** (415) au lieu d'être relayée en clair. Un proxy de filtrage qui
//! laisse passer ce qu'il ne comprend pas ne filtre pas, il donne l'illusion de
//! filtrer.
//!
//! Quand le corps masqué porte des jetons, le proxy ajoute aux instructions
//! système de la requête une consigne demandant au modèle de les recopier
//! tels quels (voir [`CONSIGNE`], `PROXY_TOKEN_HINT=false` pour l'éteindre).

use crate::app::AppState;
use crate::auth::Principal;
use crate::error::{AppError, VaultError};
use crate::ner;
use crate::pseudonymize::{self, CustomTerm, TypesEnClair};
use axum::body::{Body, Bytes};
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::Extension;
use futures_util::StreamExt;
use once_cell::sync::Lazy;
use serde_json::Value;

/// Valeur de `PROXY_ALLOWED_HOSTS` qui éteint le proxy (route non montée).
pub const DESACTIVE: &str = "none";

/// Cibles joignables sans configuration : les API publiques de modèles, plus la
/// boucle locale pour un modèle servi sur la machine (Ollama, LM Studio).
///
/// Une liste fermée, et non « tout ouvert », parce qu'un proxy qui relaie
/// n'importe quelle adresse laisse atteindre depuis l'extérieur ce que seule la
/// passerelle voit : réseau interne de l'hébergeur, et surtout les services de
/// métadonnées des clouds (`169.254.169.254`), qui distribuent des jetons
/// d'identité. `PROXY_ALLOWED_HOSTS` remplace cette liste.
pub const HOTES_PAR_DEFAUT: &[&str] = &[
    "api.openai.com",
    "api.anthropic.com",
    "api.mistral.ai",
    "api.groq.com",
    "api.cerebras.ai",
    "api.deepseek.com",
    "api.cohere.ai",
    "api.together.xyz",
    "api.perplexity.ai",
    "generativelanguage.googleapis.com",
    "openrouter.ai",
    "localhost",
    "127.0.0.1",
];

/// Consigne ajoutée aux instructions système d'une requête relayée.
///
/// # Pourquoi
///
/// La restitution ne reconnaît qu'un jeton recopié fidèlement. Un modèle qui
/// ne sait pas ce qu'est `[PERSON_1]` le traduit, l'échappe, lui retire ses
/// crochets ou en invente un autre ; l'appelant d'un proxy, lui, ne peut pas le
/// prévenir, puisqu'il ne sait pas que son texte a été masqué. Vérifié le
/// 22/12/2026 : le proxy n'ajoutait rien à la requête.
///
/// # Ce qu'elle évite de dire
///
/// Aucun exemple de jeton réel. Écrire « comme [PERSON_1] » inviterait le
/// modèle à citer ce jeton-là, et un jeton cité à tort est restitué comme un
/// autre : c'est une vraie personne qui apparaîtrait dans la réponse.
/// `[TYPE_N]` n'est pas un jeton, la restitution le laisse intact.
///
/// En anglais : c'est la langue que tous les modèles relayés suivent le mieux
/// pour une instruction, quelle que soit celle de la conversation.
pub const CONSIGNE: &str = "Privacy filter notice: some personal data in this conversation has \
been replaced by placeholders written as an uppercase word, an underscore and a number inside \
square brackets, in the form [TYPE_N]. Treat each placeholder as the value it stands for. \
Whenever you refer to one, copy it exactly, character for character, brackets included: do not \
translate, reformat, escape, split or renumber it, and never write a placeholder that does not \
appear in the conversation.";

/// Ajoute [`CONSIGNE`] aux instructions système d'une requête de conversation.
/// Renvoie `false`, sans rien toucher, si le corps n'en est pas une.
///
/// Une requête qui porte déjà des instructions système les garde : la consigne
/// est ajoutée **à la suite**, dans le même emplacement. Un second message
/// système serait refusé par certains modèles locaux, et placer le nôtre
/// devant décalerait le préfixe que les fournisseurs mettent en cache.
///
/// | Forme du corps | Emplacement |
/// |---|---|
/// | `messages`, chemin en `/messages` ou clé `system` (Anthropic) | `system` |
/// | `messages` (OpenAI, Mistral, Groq, Ollama…) | message de rôle `system` ou `developer` |
/// | `contents` (Gemini) | `systemInstruction.parts` |
/// | `input`, chemin en `/responses` (OpenAI Responses) | `instructions` |
///
/// Tout le reste — embeddings, complétion simple, transcription — n'a pas
/// d'instructions système : la requête part telle quelle.
fn ajouter_consigne(document: &mut Value, chemin: &str) -> bool {
    let Some(corps) = document.as_object_mut() else {
        return false;
    };
    let dernier = chemin
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let bloc = || serde_json::json!({"type": "text", "text": CONSIGNE});
    // Texte, ou liste de blocs de texte : les deux formes qu'acceptent les API.
    let completer = |valeur: &mut Value| -> bool {
        match valeur {
            Value::String(s) if s.contains(CONSIGNE) => true,
            Value::String(s) => {
                if !s.trim().is_empty() {
                    s.push_str("\n\n");
                }
                s.push_str(CONSIGNE);
                true
            }
            Value::Array(blocs) => {
                blocs.push(bloc());
                true
            }
            _ => false,
        }
    };

    if corps.get("messages").is_some_and(Value::is_array) {
        if dernier == "messages" || corps.contains_key("system") {
            return match corps.get_mut("system") {
                None | Some(Value::Null) => {
                    corps.insert("system".into(), Value::String(CONSIGNE.into()));
                    true
                }
                Some(existant) => completer(existant),
            };
        }
        let Some(Value::Array(messages)) = corps.get_mut("messages") else {
            return false;
        };
        let systeme = messages.iter_mut().find(|m| {
            matches!(m.get("role").and_then(Value::as_str), Some("system" | "developer"))
        });
        if let Some(contenu) = systeme.and_then(|m| m.get_mut("content")) {
            if completer(contenu) {
                return true;
            }
        }
        messages.insert(0, serde_json::json!({"role": "system", "content": CONSIGNE}));
        return true;
    }

    if corps.get("contents").is_some_and(Value::is_array) {
        let cle = if corps.contains_key("system_instruction") {
            "system_instruction"
        } else {
            "systemInstruction"
        };
        return match corps.get_mut(cle) {
            None | Some(Value::Null) => {
                corps.insert(cle.into(), serde_json::json!({"parts": [{"text": CONSIGNE}]}));
                true
            }
            Some(existant) => match existant.get_mut("parts") {
                Some(Value::Array(parts)) => {
                    parts.push(serde_json::json!({"text": CONSIGNE}));
                    true
                }
                _ => false,
            },
        };
    }

    if dernier == "responses" && corps.contains_key("input") {
        return match corps.get_mut("instructions") {
            None | Some(Value::Null) => {
                corps.insert("instructions".into(), Value::String(CONSIGNE.into()));
                true
            }
            Some(Value::String(s)) => {
                if !s.contains(CONSIGNE) {
                    if !s.trim().is_empty() {
                        s.push_str("\n\n");
                    }
                    s.push_str(CONSIGNE);
                }
                true
            }
            Some(_) => false,
        };
    }
    false
}

/// Clés JSON dont la valeur n'est **jamais** du texte libre : la masquer
/// casserait l'appel. `model` choisit le modèle, `stop` est une séquence
/// littérale, `name` désigne une fonction dans un appel d'outil, `url` une
/// ressource. Le filtre les traverse sans les toucher.
const CLES_TECHNIQUES: &[&str] = &[
    "model",
    "id",
    "object",
    "type",
    "role",
    "url",
    "href",
    "key",
    "api_key",
    "apikey",
    "token",
    "secret",
    "password",
    "finish_reason",
    "format",
    "encoding",
    "mime",
    "tool_call_id",
    "name",
    "stop",
    "b64_json",
    "detail",
    "voice",
    "fingerprint",
];

/// Suffixes techniques : `session_id`, `callback_url`, `response_format`…
const SUFFIXES_TECHNIQUES: &[&str] = &[
    "_id",
    "_key",
    "_token",
    "_url",
    "_type",
    "_format",
    "_secret",
    "_fingerprint",
];

/// En-têtes jamais relayés vers l'API cible.
///
/// `x-api-key`, `x-tenant-id` et `x-unmasked-types` nous appartiennent — relayer la clé de la
/// passerelle à un tiers serait une fuite. `accept-encoding` est retiré pour
/// obtenir une réponse non compressée, seule forme dans laquelle on peut
/// restituer les valeurs. Les autres sont les en-têtes « saut par saut », qui
/// décrivent *cette* connexion et pas la suivante.
const EN_TETES_NON_RELAYES: &[&str] = &[
    "host",
    "x-api-key",
    "x-tenant-id",
    "x-unmasked-types",
    "content-length",
    "accept-encoding",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "expect",
    "proxy-authenticate",
    "proxy-authorization",
];

/// En-têtes de réponse non recopiés : le corps change de taille et d'encodage
/// après restitution, annoncer l'ancienne longueur casserait la lecture.
const EN_TETES_REPONSE_IGNORES: &[&str] = &[
    "content-length",
    "content-encoding",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "trailer",
    "te",
    "upgrade",
];

/// Garde-fous sur le corps : au-delà, on refuse plutôt que de masquer à moitié.
const MAX_CHAINES: usize = 500;
const MAX_PROFONDEUR: usize = 64;
/// Du JSON dans du JSON dans du JSON : on ne descend pas plus bas.
const MAX_IMBRICATION: usize = 3;
/// Plafond de la réponse chargée en mémoire (hors flux SSE, lui jamais stocké).
const MAX_REPONSE: usize = 32 * 1024 * 1024;

/// Un client réutilisé : rétablir TLS à chaque appel ajouterait un aller-retour
/// complet à chaque requête. Le délai est fixé par appel, pas ici.
static CLIENT: Lazy<reqwest::Client> = Lazy::new(|| {
    reqwest::Client::builder()
        // On restitue les valeurs dans le corps : il doit arriver en clair.
        .no_gzip()
        .no_brotli()
        .no_deflate()
        // Une redirection n'est jamais suivie : sa destination échapperait à
        // la liste d'hôtes. Une cible autorisée qui répondait « 302 vers
        // http://169.254.169.254/ » y envoyait la passerelle (mesuré le
        // 19/12/2026). Le 3xx est rendu tel quel à l'appelant.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
});

/// Liste d'hôtes autorisés, lue depuis la configuration.
/// `None` = proxy éteint.
pub fn hotes_autorises(brut: Option<&str>) -> Option<Vec<String>> {
    match brut.map(str::trim) {
        Some(v) if v.eq_ignore_ascii_case(DESACTIVE) => None,
        None | Some("") => Some(HOTES_PAR_DEFAUT.iter().map(|h| h.to_string()).collect()),
        Some(v) => {
            let liste: Vec<String> = v
                .split(',')
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty())
                .collect();
            if liste.is_empty() {
                None
            } else {
                Some(liste)
            }
        }
    }
}

/// `true` si l'hôte demandé est joignable. Une entrée commençant par un point
/// couvre un domaine entier (`.openai.com`), `*` ouvre tout — auquel cas les
/// adresses internes restent refusées, elles ne sont jamais une cible légitime
/// d'un appel sortant.
fn hote_autorise(hote: &str, liste: &[String]) -> bool {
    let hote = hote.to_ascii_lowercase();
    let sans_port = hote_nu(&hote).to_string();
    if liste.iter().any(|e| e == "*") {
        return !adresse_interne(&sans_port);
    }
    liste.iter().any(|e| {
        if let Some(domaine) = e.strip_prefix('.') {
            sans_port == domaine || sans_port.ends_with(&format!(".{domaine}"))
        } else {
            *e == hote || *e == sans_port
        }
    })
}

/// La seule forme admise pour l'hôte cible : `nom-ou-adresse[:port]`, ou une
/// adresse IPv6 entre crochets.
///
/// # Pourquoi
///
/// L'hôte est recopié dans l'URL de l'appel sortant. Avec
/// `/proxy/localhost:1@169.254.169.254/…`, le contrôle lisait « localhost »
/// — tout ce qui précède le premier « : » — alors que le client HTTP lisait
/// `localhost:1` comme un identifiant et joignait `169.254.169.254`. N'importe
/// quel détenteur d'une clé de compte atteignait ainsi le réseau interne de
/// l'hébergeur et le service de métadonnées du cloud (mesuré le 19/12/2026).
/// Aucun caractère capable de déplacer l'hôte (`@`, `\`, `#`, `?`, `%`,
/// espace) n'est donc accepté.
fn hote_bien_forme(hote: &str) -> bool {
    let port_valide = |p: &str| p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok();
    if let Some(reste) = hote.strip_prefix('[') {
        let Some((adresse, suite)) = reste.split_once(']') else {
            return false;
        };
        return adresse.parse::<std::net::Ipv6Addr>().is_ok()
            && (suite.is_empty() || suite.strip_prefix(':').is_some_and(port_valide));
    }
    let (nom, port) = match hote.split_once(':') {
        Some((nom, port)) => (nom, Some(port)),
        None => (hote, None),
    };
    !nom.is_empty()
        && nom.len() <= 253
        && nom.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !nom.starts_with(['.', '-'])
        && !nom.ends_with(['.', '-'])
        && port.is_none_or(port_valide)
}

/// L'URL de l'appel sortant, ou le refus.
///
/// Le dernier contrôle porte sur l'hôte **tel que le client HTTP le lira** :
/// une écriture que l'analyse d'URL transforme (`2130706433` devient
/// `127.0.0.1`) ne passe pas, même si sa forme brute était acceptable.
fn url_cible(
    hote: &str,
    chemin: &str,
    query: Option<&str>,
    autorises: &[String],
) -> Result<reqwest::Url, AppError> {
    if !hote_bien_forme(hote) {
        return Err(AppError::BadRequest(
            "hôte cible mal formé : la forme attendue est /proxy/<hôte>[:port]/<chemin>, \
             où l'hôte est un nom de domaine ou une adresse"
                .into(),
        ));
    }
    let refus = || {
        AppError::Forbidden(format!(
            "hôte « {hote} » non autorisé par cette passerelle : demandez à \
             l'exploitant de l'ajouter à PROXY_ALLOWED_HOSTS"
        ))
    };
    if !hote_autorise(hote, autorises) {
        return Err(refus());
    }
    let brute = format!(
        "{}://{hote}/{chemin}{}",
        schema(hote),
        match query {
            Some(q) if !q.is_empty() => format!("?{q}"),
            _ => String::new(),
        }
    );
    let url = reqwest::Url::parse(&brute)
        .map_err(|_| AppError::BadRequest("adresse cible illisible".into()))?;
    let reel = url.host_str().unwrap_or("");
    let reel = reel.trim_start_matches('[').trim_end_matches(']');
    if !url.username().is_empty()
        || url.password().is_some()
        || !reel.eq_ignore_ascii_case(hote_nu(hote))
    {
        return Err(refus());
    }
    Ok(url)
}

/// Hôte débarrassé de son port, et des crochets d'une adresse IPv6.
///
/// Découper bêtement sur le premier « : » transformait `[::1]` en `[`, qui ne
/// ressemble plus à une adresse locale : la boucle locale passait alors le
/// contrôle en mode ouvert.
fn hote_nu(hote: &str) -> &str {
    if let Some(reste) = hote.strip_prefix('[') {
        return reste.split(']').next().unwrap_or(reste);
    }
    // Plus d'un « : » : adresse IPv6 écrite sans crochets, donc sans port.
    if hote.matches(':').count() > 1 {
        return hote;
    }
    hote.split(':').next().unwrap_or(hote)
}

/// Adresse de la machine ou du réseau privé. Reconnue sur la forme littérale :
/// un nom de domaine qui *résout* vers une adresse privée n'est pas détecté ici,
/// c'est le rôle de la liste d'hôtes de ne pas l'y faire figurer.
fn adresse_interne(hote: &str) -> bool {
    let hote = hote_nu(hote);
    if hote == "localhost" || hote.ends_with(".localhost") {
        return true;
    }
    // Boucle locale, réseaux privés, lien local (dont les métadonnées des
    // clouds, 169.254.169.254), « ce réseau » (0.0.0.0/8) et l'espace partagé
    // des opérateurs (100.64.0.0/10).
    let v4_interne = |v4: std::net::Ipv4Addr| {
        let o = v4.octets();
        v4.is_loopback()
            || v4.is_private()
            || v4.is_link_local()
            || v4.is_broadcast()
            || o[0] == 0
            || (o[0] == 100 && (o[1] & 0xc0) == 64)
    };
    match hote.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4_interne(v4),
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                // Lien local IPv6.
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                // Une adresse IPv4 habillée en IPv6 : `::ffff:169.254.169.254`.
                || v6.to_ipv4_mapped().is_some_and(v4_interne)
        }
        Err(_) => false,
    }
}

/// `http` pour la boucle locale et le réseau privé, `https` partout ailleurs :
/// un modèle servi en local n'a pas de certificat, une API publique l'exige.
fn schema(hote: &str) -> &'static str {
    if adresse_interne(hote) {
        "http"
    } else {
        "https"
    }
}

fn non_relaye(nom: &str) -> bool {
    let nom = nom.to_ascii_lowercase();
    EN_TETES_NON_RELAYES.contains(&nom.as_str())
}

fn cle_technique(nom: &str) -> bool {
    let nom = nom.to_ascii_lowercase();
    CLES_TECHNIQUES.contains(&nom.as_str()) || SUFFIXES_TECHNIQUES.iter().any(|s| nom.ends_with(s))
}

/// Chemin d'une chaîne dans le document JSON, pour la réécrire après masquage.
#[derive(Clone, Debug, PartialEq)]
enum Clef {
    Index(usize),
    Nom(String),
}

/// Relève toutes les chaînes de texte libre du document, avec leur emplacement.
fn collecter(valeur: &Value, chemin: Vec<Clef>, out: &mut Vec<(Vec<Clef>, String)>, niveau: usize) {
    if niveau > MAX_PROFONDEUR || out.len() > MAX_CHAINES {
        return;
    }
    match valeur {
        // Une image ou un fichier encodé n'est pas du texte : le passer aux
        // détecteurs coûterait cher pour rien et risquerait de l'abîmer.
        Value::String(s) if !s.is_empty() && !s.starts_with("data:") => {
            out.push((chemin, s.clone()));
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                let mut c = chemin.clone();
                c.push(Clef::Index(i));
                collecter(item, c, out, niveau + 1);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if cle_technique(k) {
                    continue;
                }
                let mut c = chemin.clone();
                c.push(Clef::Nom(k.clone()));
                collecter(v, c, out, niveau + 1);
            }
        }
        _ => {}
    }
}

/// Réécrit la chaîne située à `chemin`.
fn remplacer(valeur: &mut Value, chemin: &[Clef], nouvelle: String) {
    let mut courant = valeur;
    for clef in chemin {
        courant = match (clef, courant) {
            (Clef::Index(i), Value::Array(items)) => match items.get_mut(*i) {
                Some(v) => v,
                None => return,
            },
            (Clef::Nom(n), Value::Object(map)) => match map.get_mut(n) {
                Some(v) => v,
                None => return,
            },
            _ => return,
        };
    }
    *courant = Value::String(nouvelle);
}

/// Ce texte est-il, en entier, un objet ou un tableau JSON ?
fn est_un_document_json(texte: &str) -> bool {
    let debut = texte.trim_start();
    (debut.starts_with('{') || debut.starts_with('['))
        && serde_json::from_str::<Value>(texte).is_ok_and(|v| v.is_object() || v.is_array())
}

/// Repère les chaînes littérales d'un texte JSON **valide** : leurs bornes,
/// guillemets compris.
///
/// On travaille sur le texte, et non sur le document analysé, pour ne réécrire
/// que les chaînes touchées : l'ordre des clés, les espaces et les nombres
/// restent ceux de l'appelant.
fn chaines_litterales(json: &str) -> Vec<(usize, usize)> {
    let octets = json.as_bytes();
    let mut litteraux = Vec::new();
    let mut i = 0;
    while i < octets.len() {
        if octets[i] != b'"' {
            i += 1;
            continue;
        }
        let debut = i;
        i += 1;
        while i < octets.len() && octets[i] != b'"' {
            // Un caractère échappé ne ferme pas la chaîne, même `\"`.
            i += if octets[i] == b'\\' { 2 } else { 1 };
        }
        i = (i + 1).min(octets.len());
        litteraux.push((debut, i));
    }
    litteraux
}

/// Masque ce qui sépare deux chaînes d'un texte JSON : ponctuation, `true`,
/// `null`, et surtout les nombres. Un numéro de carte écrit sans guillemets
/// est reconnu par les formats stricts ; son jeton prend alors la place du
/// nombre **entre guillemets**, sans quoi `"carte": [CARD_1]` ne serait plus
/// du JSON.
async fn masquer_hors_chaines(
    st: &AppState,
    tenant: &str,
    texte: &str,
) -> Result<String, AppError> {
    static NOMBRE: Lazy<regex::Regex> = Lazy::new(|| {
        regex::Regex::new(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?").expect("regex valide")
    });
    let mut rendu = String::with_capacity(texte.len());
    let mut dernier = 0;
    for nombre in NOMBRE.find_iter(texte) {
        // Aucun format strict ne tient en moins de huit chiffres.
        if nombre.as_str().len() < 8 {
            continue;
        }
        let (masque, _) = st
            .vault
            .pseudonymize(tenant, nombre.as_str(), &[])
            .await?;
        if masque != nombre.as_str() {
            rendu.push_str(&texte[dernier..nombre.start()]);
            rendu.push_str(&Value::String(masque).to_string());
            dernier = nombre.end();
        }
    }
    rendu.push_str(&texte[dernier..]);
    Ok(rendu)
}

/// Masque un champ texte de la requête.
///
/// Quand ce champ est lui-même un document JSON — les arguments d'un appel
/// d'outil dans l'historique, un résultat d'outil — chaque chaîne est décodée,
/// masquée, puis réécrite. Les noms de champ aussi : une liste indexée par nom
/// ou par adresse e-mail porte ses données personnelles là. Masqué d'un bloc,
/// le texte JSON trompait les détecteurs : un saut de ligne y est écrit `\n`,
/// un guillemet `\"`, et une adresse sur deux lignes n'était reconnue qu'à
/// moitié.
///
/// Le détecteur de noms, lui, lit le document **une fois**, et tel qu'il est
/// écrit, ses chaînes seulement décodées sur place. L'appeler pour chaque
/// chaîne coûterait un aller-retour par champ ; lui donner les chaînes mises
/// bout à bout lui retirait le contexte (mesuré le 22/12/2026 : `"ville":
/// "Lyon"` et `"prenom": "Sophie"` n'étaient plus reconnus, deux noms voisins
/// d'une liste étaient pris pour un seul). Ce qu'il trouve est ensuite cherché
/// dans chaque chaîne, avec les formats stricts.
fn masquer_champ<'a>(
    st: &'a AppState,
    tenant: &'a str,
    texte: &'a str,
    en_clair: &'a TypesEnClair,
    niveau: usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, AppError>> + Send + 'a>> {
    Box::pin(async move {
        if niveau >= MAX_IMBRICATION || !est_un_document_json(texte) {
            return masquer_texte(st, tenant, texte, en_clair).await;
        }
        let litteraux = chaines_litterales(texte);
        if litteraux.len() > MAX_CHAINES {
            return masquer_texte(st, tenant, texte, en_clair).await;
        }
        // Même règle que pour le document principal : ni le vide ni une image
        // encodée ne sont du texte.
        let valeurs: Vec<Option<String>> = litteraux
            .iter()
            .map(|&(debut, fin)| serde_json::from_str::<String>(&texte[debut..fin]).ok())
            .map(|v| v.filter(|v| !v.is_empty() && !v.starts_with("data:")))
            .collect();
        // Un document rangé dans une de ces chaînes aura son propre passage.
        let imbrique =
            |v: &str| niveau + 1 < MAX_IMBRICATION && est_un_document_json(v);
        let mut lu = String::with_capacity(texte.len());
        let mut dernier = 0;
        for (&(debut, fin), valeur) in litteraux.iter().zip(&valeurs) {
            lu.push_str(&texte[dernier..debut]);
            dernier = fin;
            match valeur {
                Some(v) if !imbrique(v) => {
                    lu.push('"');
                    lu.push_str(v);
                    lu.push('"');
                }
                _ => lu.push_str(&texte[debut..fin]),
            }
        }
        lu.push_str(&texte[dernier..]);
        let mut trouves: Vec<CustomTerm> = Vec::new();
        ner::enrichir(&lu, &mut trouves, en_clair).await?;
        // Un nom relevé à cheval sur deux chaînes n'existe dans aucune : on en
        // garde les morceaux, de part et d'autre des guillemets, qui s'y
        // trouvent.
        let present = |cherche: &str| valeurs.iter().flatten().any(|v| v.contains(cherche));
        let termes: Vec<CustomTerm> = trouves
            .into_iter()
            .flat_map(|terme| {
                if present(&terme.value) {
                    return vec![terme];
                }
                let ponctuation = |c: char| c.is_whitespace() || ",:{}[]".contains(c);
                terme
                    .value
                    .split('"')
                    .map(|morceau| morceau.trim_matches(ponctuation))
                    .filter(|morceau| morceau.chars().count() > 1 && present(morceau))
                    .map(|morceau| CustomTerm {
                        typ: terme.typ.clone(),
                        value: morceau.to_string(),
                    })
                    .collect()
            })
            .collect();

        let mut rendu = String::with_capacity(texte.len());
        let mut dernier = 0;
        for ((debut, fin), valeur) in litteraux.into_iter().zip(valeurs) {
            rendu.push_str(&masquer_hors_chaines(st, tenant, &texte[dernier..debut]).await?);
            dernier = fin;
            let ecrit = &texte[debut..fin];
            let Some(valeur) = valeur else {
                rendu.push_str(ecrit);
                continue;
            };
            let masque = if imbrique(&valeur) {
                masquer_champ(st, tenant, &valeur, en_clair, niveau + 1).await?
            } else {
                st.vault.pseudonymize(tenant, &valeur, &termes).await?.0
            };
            if masque == valeur {
                rendu.push_str(ecrit);
            } else {
                rendu.push_str(&Value::String(masque).to_string());
            }
        }
        rendu.push_str(&masquer_hors_chaines(st, tenant, &texte[dernier..]).await?);
        Ok(rendu)
    })
}

/// Restitue un champ texte de la réponse.
///
/// Trois cas, selon ce que le champ porte :
/// - **un document JSON entier** : chaque chaîne est décodée, restituée, puis
///   réécrite — et si elle porte elle-même un document, on y descend. C'est
///   le pendant de [`masquer_champ`] : ce que l'aller a masqué au fond d'un
///   JSON rangé dans un JSON doit en revenir lisible à chaque niveau ;
/// - **un fragment de JSON** (`fragment`), qu'aucune analyse ne sait lire :
///   la valeur y est écrite échappée, une fois ;
/// - **du texte** : la valeur telle qu'elle est.
fn restituer_champ<'a>(
    st: &'a AppState,
    tenant: &'a str,
    texte: &'a str,
    fragment: bool,
    niveau: usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, VaultError>> + Send + 'a>> {
    Box::pin(async move {
        if !est_un_document_json(texte) {
            return if fragment {
                st.vault.depseudonymize_json(tenant, texte).await
            } else {
                st.vault.depseudonymize(tenant, texte).await
            };
        }
        if niveau >= MAX_IMBRICATION {
            return st.vault.depseudonymize_json(tenant, texte).await;
        }
        let mut rendu = String::with_capacity(texte.len());
        let mut dernier = 0;
        for (debut, fin) in chaines_litterales(texte) {
            rendu.push_str(&texte[dernier..debut]);
            dernier = fin;
            let ecrit = &texte[debut..fin];
            let Ok(valeur) = serde_json::from_str::<String>(ecrit) else {
                rendu.push_str(ecrit);
                continue;
            };
            let clair = restituer_champ(st, tenant, &valeur, false, niveau + 1).await?;
            if clair == valeur {
                rendu.push_str(ecrit);
            } else {
                rendu.push_str(&Value::String(clair).to_string());
            }
        }
        rendu.push_str(&texte[dernier..]);
        Ok(rendu)
    })
}

/// Ce champ texte porte-t-il du JSON, ou un fragment de JSON ?
///
/// Les arguments d'un appel d'outil sont du JSON rangé dans une chaîne, que
/// l'appelant relit avec une seconde analyse ; une réponse demandée en JSON
/// aussi. Une valeur doit y être restituée échappée : écrite telle quelle, un
/// guillemet y ferme la chaîne et un saut de ligne y est interdit.
///
/// Trois signes, du plus sûr au plus contextuel :
/// - le texte entier s'analyse comme un objet ou un tableau JSON ;
/// - le champ s'appelle `arguments` (OpenAI et les API compatibles) ou
///   `partial_json` (Anthropic) : en flux, il n'en arrive que des fragments,
///   qu'aucune analyse ne reconnaîtrait ;
/// - le champ `delta` d'un événement `…_arguments.delta` (API Responses).
fn porte_du_json(document: &Value, chemin: &[Clef], texte: &str) -> bool {
    if est_un_document_json(texte) {
        return true;
    }
    match chemin.last() {
        Some(Clef::Nom(nom)) if nom == "arguments" || nom == "partial_json" => true,
        Some(Clef::Nom(nom)) if nom == "delta" && chemin.len() == 1 => document
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.ends_with("_arguments.delta")),
        _ => false,
    }
}

/// Masque un texte libre : détecteurs stricts (regex) + NER, puis jetonnage.
async fn masquer_texte(
    st: &AppState,
    tenant: &str,
    texte: &str,
    en_clair: &TypesEnClair,
) -> Result<String, AppError> {
    let mut terms: Vec<CustomTerm> = Vec::new();
    ner::enrichir(texte, &mut terms, en_clair).await?;
    let (masque, _) = st.vault.pseudonymize(tenant, texte, &terms).await?;
    Ok(masque)
}

/// Le corps est-il du texte que l'on sait inspecter ?
fn inspectable(content_type: &str) -> Option<bool> {
    let ct = content_type.to_ascii_lowercase();
    let ct = ct.split(';').next().unwrap_or(&ct).trim().to_string();
    if ct == "application/json" || ct.ends_with("+json") {
        Some(true) // JSON : on parcourt les champs
    } else if ct.starts_with("text/") {
        Some(false) // texte brut : on masque tout le corps
    } else {
        None
    }
}

/// Masque le corps de la requête avant de la relayer. `chemin` est celui de
/// l'API cible : il dit où cette API attend ses instructions système.
async fn masquer_corps(
    st: &AppState,
    tenant: &str,
    content_type: &str,
    chemin: &str,
    corps: &Bytes,
    en_clair: &TypesEnClair,
) -> Result<Bytes, AppError> {
    if corps.is_empty() {
        return Ok(corps.clone());
    }
    let json = match inspectable(content_type) {
        Some(json) => json,
        None => {
            return Err(AppError::UnsupportedContent(format!(
                "corps « {} » : le filtre n'inspecte que JSON et text/* — relayer \
                 ce corps enverrait des données non masquées à l'API cible, la \
                 requête est donc refusée",
                if content_type.is_empty() {
                    "sans Content-Type"
                } else {
                    content_type
                }
            )))
        }
    };
    let texte = std::str::from_utf8(corps)
        .map_err(|_| AppError::BadRequest("corps annoncé en texte mais non UTF-8".into()))?;

    if !json {
        return Ok(Bytes::from(masquer_texte(st, tenant, texte, en_clair).await?));
    }

    let mut document: Value = serde_json::from_str(texte).map_err(|e| {
        AppError::BadRequest(format!(
            "corps JSON malformé : vérifiez les accolades, les virgules et les guillemets ({e})"
        ))
    })?;
    let mut chaines = Vec::new();
    collecter(&document, Vec::new(), &mut chaines, 0);
    if chaines.len() > MAX_CHAINES {
        return Err(AppError::BadRequest(format!(
            "corps trop fragmenté : plus de {MAX_CHAINES} champs texte à inspecter"
        )));
    }
    let mut jetons = false;
    for (emplacement, texte) in chaines {
        let masque = masquer_champ(st, tenant, &texte, en_clair, 0).await?;
        jetons = jetons || pseudonymize::contient_un_jeton(&masque);
        if masque != texte {
            remplacer(&mut document, &emplacement, masque);
        }
    }
    // Après le masquage, pour que la consigne ne soit pas elle-même inspectée ;
    // et seulement si le modèle va lire des jetons : une requête qui n'en
    // porte pas part exactement comme elle est arrivée.
    if jetons && st.proxy_consigne {
        ajouter_consigne(&mut document, chemin);
    }
    let corps = serde_json::to_vec(&document)
        .map_err(|e| AppError::BadRequest(format!("corps JSON non ré-encodable : {e}")))?;
    Ok(Bytes::from(corps))
}

/// Restitue les vraies valeurs dans la réponse de l'API cible.
async fn restituer_corps(
    st: &AppState,
    tenant: &str,
    content_type: &str,
    corps: &Bytes,
) -> Result<Bytes, AppError> {
    if corps.is_empty() {
        return Ok(corps.clone());
    }
    // Une réponse binaire (audio, image) ne contient aucun jeton : on la rend
    // telle quelle. Rien ne fuit, c'est la réponse du fournisseur.
    let json = match inspectable(content_type) {
        Some(json) => json,
        None => return Ok(corps.clone()),
    };
    let texte = match std::str::from_utf8(corps) {
        Ok(t) => t,
        Err(_) => return Ok(corps.clone()),
    };
    if !json {
        return Ok(Bytes::from(st.vault.depseudonymize(tenant, texte).await?));
    }
    let mut document: Value = match serde_json::from_str(texte) {
        Ok(v) => v,
        // Réponse d'erreur non JSON malgré l'en-tête : on restitue en texte,
        // plutôt que de masquer l'explication derrière une erreur de parsing.
        Err(_) => return Ok(Bytes::from(st.vault.depseudonymize(tenant, texte).await?)),
    };
    let mut chaines = Vec::new();
    collecter(&document, Vec::new(), &mut chaines, 0);
    for (chemin, texte) in chaines {
        let fragment = porte_du_json(&document, &chemin, &texte);
        let clair = restituer_champ(st, tenant, &texte, fragment, 0).await?;
        if clair != texte {
            remplacer(&mut document, &chemin, clair);
        }
    }
    let corps = serde_json::to_vec(&document)
        .map_err(|e| AppError::Upstream(format!("réponse non ré-encodable : {e}")))?;
    Ok(Bytes::from(corps))
}

/// Longueur du préfixe d'un texte que l'on peut restituer tout de suite, dans
/// un flux.
///
/// Un jeton `[PERSON_1]` arrive rarement d'un seul tenant : le fournisseur le
/// répartit sur plusieurs deltas (`[PERSON` puis `_1]`). Restituer chaque
/// moitié à part les laisserait toutes les deux méconnaissables, et le lecteur
/// verrait passer des jetons au lieu des vraies valeurs. On retient donc la
/// fin d'un texte dès qu'elle peut encore devenir un jeton.
fn coupe_sur_jeton(texte: &str) -> usize {
    // Début possible d'un jeton, écriture approchante comprise (`[person_1]`,
    // `[PERSON 1]`) : des lettres, puis un séparateur, puis des chiffres.
    static DEBUT_DE_JETON: Lazy<regex::Regex> = Lazy::new(|| {
        regex::Regex::new(r"^\[[A-Za-z]{0,32}(?:[_ ]\d{0,10})?$").expect("regex valide")
    });
    match texte.rfind('[') {
        // Un jeton se ferme par `]` : si la fermeture est là, plus rien à attendre.
        Some(i) if texte[i..].contains(']') => texte.len(),
        Some(i) if DEBUT_DE_JETON.is_match(&texte[i..]) => i,
        _ => texte.len(),
    }
}

/// Plafond d'une ligne de flux gardée en mémoire en attendant sa fin. Au-delà,
/// la ligne est relayée au fil de l'eau sans lecture de son JSON : un flux qui
/// n'envoie jamais de saut de ligne ne doit pas remplir la mémoire.
pub(crate) const MAX_LIGNE_FLUX: usize = 8 * 1024 * 1024;

/// Événements `data:` qu'un début de jeton laisse passer sans recevoir sa
/// suite, avant d'être rendu tel quel. Il en tolère quelques-uns parce qu'un
/// signal de vie (`ping`) ou le delta d'un autre choix peuvent s'intercaler
/// entre deux deltas du même texte.
const MAX_EVENEMENTS_SANS_SUITE: usize = 4;

/// Sépare une ligne de sa fin de ligne, pour la rendre avec la même.
fn sans_fin_de_ligne(ligne: &str) -> (&str, &str) {
    for fin in ["\r\n", "\n"] {
        if let Some(corps) = ligne.strip_suffix(fin) {
            return (corps, fin);
        }
    }
    (ligne, "")
}

/// Sépare le nom de champ `data:` (et l'espace qui le suit) de sa charge.
fn champ_data(ligne: &str) -> Option<(&str, &str)> {
    let reste = ligne.strip_prefix("data:")?;
    let prefixe = "data:".len() + usize::from(reste.starts_with(' '));
    Some(ligne.split_at(prefixe))
}

/// Écrit dans un champ `data:` un texte libre dont la restitution a pu amener
/// des sauts de ligne.
///
/// Un saut de ligne brut terminerait l'événement au milieu de la valeur. SSE
/// porte un texte de plusieurs lignes par autant de lignes `data:`, que le
/// lecteur recolle avec un saut de ligne.
fn donnees_en_lignes(prefixe: &str, clair: &str, fin: &str) -> String {
    let entre_lignes = if fin.is_empty() { "\n" } else { fin };
    let mut rendu = String::with_capacity(clair.len() + prefixe.len() + fin.len());
    for (i, ligne) in clair.replace("\r\n", "\n").split(['\n', '\r']).enumerate() {
        if i > 0 {
            rendu.push_str(entre_lignes);
        }
        rendu.push_str(prefixe);
        rendu.push_str(ligne);
    }
    rendu.push_str(fin);
    rendu
}

/// Nomme le texte qu'un champ alimente delta après delta : son chemin dans
/// l'événement, plus les repères (`type`, `index`, `…_index`) des objets
/// traversés.
///
/// Le chemin seul ne suffit pas. Deux choix d'une même réponse s'écrivent tous
/// les deux `choices[0].delta.content` et ne se distinguent que par `index` ;
/// le delta d'un texte et son récapitulatif final ont parfois le même chemin
/// et ne se distinguent que par `type`. Recoller la fin de l'un au début de
/// l'autre déplacerait du texte d'une réponse à l'autre.
fn voie(document: &Value, chemin: &[Clef]) -> String {
    let mut voie = String::new();
    let mut courant = Some(document);
    for clef in chemin {
        let Some(valeur) = courant else { break };
        if let Value::Object(champs) = valeur {
            for (nom, repere) in champs {
                let nom = nom.to_ascii_lowercase();
                let est_repere = nom == "type" || nom == "index" || nom.ends_with("_index");
                if est_repere && (repere.is_string() || repere.is_number()) {
                    voie.push_str(&format!("{{{nom}={repere}}}"));
                }
            }
        }
        courant = match clef {
            Clef::Nom(nom) => {
                voie.push_str(&format!("/{nom}"));
                valeur.get(nom)
            }
            Clef::Index(i) => {
                voie.push_str(&format!("/{i}"));
                valeur.get(i)
            }
        };
    }
    voie
}

/// Événement de flux gardé le temps de savoir si la fin d'un de ses champs
/// texte est le début d'un jeton.
///
/// On garde l'événement entier, et non la seule fin du texte, pour ne jamais
/// avoir à fabriquer un événement : si la suite n'arrive pas, celui-ci repart
/// avec son texte complet, et le flux est celui du fournisseur.
struct Attente {
    /// L'événement, ses autres champs texte déjà restitués.
    document: Value,
    /// La ligne telle que reçue, quand la restitution n'y a rien changé.
    origine: Option<String>,
    /// `data:` et la fin de ligne, tels que reçus.
    prefixe: String,
    fin: String,
    /// Le champ dont la fin est retenue, et le texte qu'il alimente.
    chemin: Vec<Clef>,
    voie: String,
    /// Ce champ, restitué, jusqu'au début de jeton.
    debut: String,
    /// Le début de jeton : `[PERSON`, `[PERSON_`…
    queue: String,
    /// Lignes arrivées depuis, déjà restituées, à rendre à sa suite.
    suite: String,
    /// Événements `data:` passés sans prolonger ce champ.
    passes: usize,
}

impl Attente {
    /// Rend l'événement et les lignes qui le suivent. `prolonge` : la suite
    /// du jeton est arrivée, le début de jeton part donc avec elle dans
    /// l'événement suivant ; sinon il reste ici, tel que reçu.
    fn rendre(mut self, prolonge: bool) -> String {
        let ligne = match (self.origine.take(), prolonge) {
            (Some(origine), false) => origine,
            _ => {
                let texte = if prolonge {
                    self.debut
                } else {
                    self.debut + &self.queue
                };
                remplacer(&mut self.document, &self.chemin, texte);
                format!("{}{}{}", self.prefixe, self.document, self.fin)
            }
        };
        ligne + &self.suite
    }
}

/// Restitution d'un flux SSE, ligne par ligne.
///
/// Un flux de modèle est une suite de lignes `data: {…json…}`. Les valeurs
/// sont restituées **dans les champs texte du JSON, puis l'événement est
/// réencodé** : écrite telle quelle dans le texte du flux, une valeur portant
/// un guillemet, une barre oblique inverse ou un saut de ligne (une adresse
/// sur deux lignes) rendait la ligne illisible pour le client, et un saut de
/// ligne coupait l'événement en deux.
struct FluxSse {
    st: AppState,
    tenant: String,
    /// Octets reçus ne formant pas encore un caractère UTF-8 complet.
    octets: Vec<u8>,
    /// Début d'une ligne dont la fin n'est pas encore arrivée. La découpe
    /// réseau ne suit pas les lignes : un jeton coupé en deux par elle est
    /// recollé ici, avant toute restitution.
    ligne: String,
    /// La ligne en cours a dépassé `MAX_LIGNE_FLUX`.
    hors_gabarit: bool,
    attente: Option<Attente>,
}

impl FluxSse {
    fn new(st: AppState, tenant: String) -> Self {
        Self {
            st,
            tenant,
            octets: Vec::new(),
            ligne: String::new(),
            hors_gabarit: false,
            attente: None,
        }
    }

    async fn clair(&self, texte: &str) -> Result<String, VaultError> {
        self.st.vault.depseudonymize(&self.tenant, texte).await
    }

    /// Restitue le texte d'un champ. `fragment` : ce champ porte du JSON, dont
    /// `texte` peut n'être qu'un morceau.
    async fn clair_du_champ(&self, texte: &str, fragment: bool) -> Result<String, VaultError> {
        restituer_champ(&self.st, &self.tenant, texte, fragment, 0).await
    }

    /// Décodage incrémental : un caractère accentué peut être coupé entre deux
    /// morceaux réseau.
    fn decoder(&mut self, morceau: &[u8]) -> String {
        self.octets.extend_from_slice(morceau);
        let mut texte = String::new();
        loop {
            let err = match std::str::from_utf8(&self.octets) {
                Ok(s) => {
                    texte.push_str(s);
                    self.octets.clear();
                    return texte;
                }
                Err(err) => err,
            };
            let valide = err.valid_up_to();
            texte.push_str(&String::from_utf8_lossy(&self.octets[..valide]));
            match err.error_len() {
                // Octets réellement invalides : on les écarte pour ne pas
                // bloquer le flux.
                Some(invalides) => {
                    texte.push(char::REPLACEMENT_CHARACTER);
                    self.octets.drain(..valide + invalides);
                }
                // Caractère incomplet : sa fin est dans le morceau suivant.
                None => {
                    self.octets.drain(..valide);
                    return texte;
                }
            }
        }
    }

    /// Reçoit un morceau réseau, rend ce qui peut partir tout de suite.
    async fn recevoir(&mut self, morceau: &[u8]) -> Result<String, VaultError> {
        let texte = self.decoder(morceau);
        let mut sortie = String::new();
        let mut reste = texte.as_str();
        while let Some(i) = reste.find('\n') {
            self.ligne.push_str(&reste[..=i]);
            reste = &reste[i + 1..];
            let ligne = std::mem::take(&mut self.ligne);
            if std::mem::take(&mut self.hors_gabarit) {
                sortie.push_str(&self.clair(&ligne).await?);
            } else {
                sortie.push_str(&self.restituer_ligne(&ligne).await?);
            }
        }
        self.ligne.push_str(reste);
        if self.hors_gabarit || self.ligne.len() > MAX_LIGNE_FLUX {
            if !self.hors_gabarit {
                self.hors_gabarit = true;
                // L'ordre du flux prime : ce qui attendait part d'abord.
                if let Some(attente) = self.attente.take() {
                    sortie.push_str(&attente.rendre(false));
                }
            }
            let coupe = coupe_sur_jeton(&self.ligne);
            let pret: String = self.ligne.drain(..coupe).collect();
            sortie.push_str(&self.clair(&pret).await?);
        }
        Ok(sortie)
    }

    /// Fin du flux : plus rien ne viendra compléter ce qui est retenu.
    async fn terminer(&mut self) -> Result<String, VaultError> {
        let mut ligne = std::mem::take(&mut self.ligne);
        if !self.octets.is_empty() {
            ligne.push_str(&String::from_utf8_lossy(&self.octets));
            self.octets.clear();
        }
        let mut sortie = String::new();
        if !ligne.is_empty() {
            sortie = if self.hors_gabarit {
                self.clair(&ligne).await?
            } else {
                self.restituer_ligne(&ligne).await?
            };
        }
        if let Some(attente) = self.attente.take() {
            sortie.push_str(&attente.rendre(false));
        }
        Ok(sortie)
    }

    /// Restitue une ligne complète. Rend une chaîne vide quand la ligne doit
    /// attendre derrière un événement retenu.
    async fn restituer_ligne(&mut self, ligne: &str) -> Result<String, VaultError> {
        let (corps, fin) = sans_fin_de_ligne(ligne);
        let rendu = match champ_data(corps) {
            Some((prefixe, charge)) => {
                if let Ok(document) = serde_json::from_str::<Value>(charge) {
                    return self.evenement(document, prefixe, corps, fin).await;
                }
                // Charge non JSON (`[DONE]`, texte libre) : restituée en texte.
                let clair = self.clair(charge).await?;
                if clair == charge {
                    ligne.to_string()
                } else {
                    donnees_en_lignes(prefixe, &clair, fin)
                }
            }
            // `event:`, `id:`, commentaire, ligne vide.
            None => self.clair(ligne).await?,
        };
        Ok(match self.attente.as_mut() {
            Some(attente) => {
                attente.suite.push_str(&rendu);
                String::new()
            }
            None => rendu,
        })
    }

    /// Restitue un événement JSON dans ses champs texte, en recollant le jeton
    /// qu'un fournisseur a réparti sur plusieurs deltas.
    async fn evenement(
        &mut self,
        mut document: Value,
        prefixe: &str,
        corps: &str,
        fin: &str,
    ) -> Result<String, VaultError> {
        let mut chaines = Vec::new();
        collecter(&document, Vec::new(), &mut chaines, 0);
        let mut sortie = String::new();

        // Cet événement prolonge-t-il le texte dont la fin est retenue ?
        let mut prolonge = None;
        if let Some(mut attente) = self.attente.take() {
            let suite = chaines
                .iter()
                .position(|(chemin, _)| voie(&document, chemin) == attente.voie);
            match suite {
                Some(i) => {
                    chaines[i].1.insert_str(0, &attente.queue);
                    prolonge = Some(i);
                    sortie.push_str(&attente.rendre(true));
                }
                None => {
                    attente.passes += 1;
                    if attente.passes >= MAX_EVENEMENTS_SANS_SUITE {
                        sortie.push_str(&attente.rendre(false));
                    } else {
                        self.attente = Some(attente);
                    }
                }
            }
        }

        // Un seul événement est retenu à la fois : derrière lui, les autres
        // sont restitués sans retenue.
        let libre = self.attente.is_none();
        let mut modifie = false;
        let mut retenue = None;
        for (i, (chemin, texte)) in chaines.iter().enumerate() {
            let coupe = if libre && retenue.is_none() {
                coupe_sur_jeton(texte)
            } else {
                texte.len()
            };
            // Jugé sur le champ entier, début de jeton recollé compris : la
            // partie restituée tout de suite n'en est qu'un préfixe.
            let json = porte_du_json(&document, chemin, texte);
            let clair = self.clair_du_champ(&texte[..coupe], json).await?;
            if coupe < texte.len() {
                let intact = prolonge != Some(i) && clair == texte[..coupe];
                retenue = Some((chemin.clone(), clair, texte[coupe..].to_string(), intact));
            } else if prolonge == Some(i) || clair != *texte {
                remplacer(&mut document, chemin, clair);
                modifie = true;
            }
        }

        match retenue {
            Some((chemin, debut, queue, intact)) => {
                let voie = voie(&document, &chemin);
                self.attente = Some(Attente {
                    document,
                    origine: (intact && !modifie).then(|| format!("{corps}{fin}")),
                    prefixe: prefixe.to_string(),
                    fin: fin.to_string(),
                    chemin,
                    voie,
                    debut,
                    queue,
                    suite: String::new(),
                    passes: 0,
                });
            }
            None => {
                // Rien à restituer : la ligne repart telle que reçue, sans
                // passer par un réencodage qui en changerait l'écriture.
                let rendu = if modifie {
                    format!("{prefixe}{document}{fin}")
                } else {
                    format!("{corps}{fin}")
                };
                match self.attente.as_mut() {
                    Some(attente) => attente.suite.push_str(&rendu),
                    None => sortie.push_str(&rendu),
                }
            }
        }
        Ok(sortie)
    }
}

/// Relaie une réponse en flux (SSE) en restituant les valeurs au passage.
fn flux_restitue(
    st: AppState,
    tenant: String,
    amont: reqwest::Response,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> {
    struct Etat {
        amont: std::pin::Pin<Box<dyn futures_util::Stream<Item = reqwest::Result<Bytes>> + Send>>,
        flux: FluxSse,
        termine: bool,
    }
    let etat = Etat {
        amont: Box::pin(amont.bytes_stream()),
        flux: FluxSse::new(st, tenant),
        termine: false,
    };
    futures_util::stream::unfold(etat, |mut e| async move {
        while !e.termine {
            let rendu = match e.amont.next().await {
                Some(Ok(morceau)) => e.flux.recevoir(&morceau).await,
                Some(Err(err)) => {
                    e.termine = true;
                    return Some((Err(std::io::Error::other(err.to_string())), e));
                }
                None => {
                    e.termine = true;
                    e.flux.terminer().await
                }
            };
            match rendu {
                // Tout est retenu : on attend la suite.
                Ok(texte) if texte.is_empty() => continue,
                Ok(texte) => return Some((Ok(Bytes::from(texte)), e)),
                Err(err) => {
                    e.termine = true;
                    return Some((Err(std::io::Error::other(err.to_string())), e));
                }
            }
        }
        None
    })
}

/// Relaie la requête vers l'API cible, en filtrant dans les deux sens.
pub async fn relayer(
    State(st): State<AppState>,
    Extension(principal): Extension<Principal>,
    method: Method,
    Path(cible): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    corps: Bytes,
) -> Result<Response, AppError> {
    let Some(autorises) = &st.proxy_hosts else {
        return Err(AppError::Disabled);
    };

    // /proxy/<hôte>/<chemin…> — l'hôte est le premier segment.
    let cible = cible.trim_start_matches('/');
    let (hote, chemin) = match cible.split_once('/') {
        Some((h, c)) => (h, c),
        None => (cible, ""),
    };
    if hote.is_empty() {
        return Err(AppError::BadRequest(
            "cible manquante : la forme attendue est \
             /proxy/<hôte>/<chemin> (ex. /proxy/api.openai.com/v1/chat/completions)"
                .into(),
        ));
    }
    let url = url_cible(hote, chemin, query.as_deref(), autorises)?;

    let tenant = principal.tenant(
        headers
            .get("x-tenant-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|t| !t.is_empty()),
    )?;

    // L'en-tête peut être répété ; illisible, il est refusé plutôt qu'ignoré.
    let mut types = Vec::new();
    for valeur in headers.get_all("x-unmasked-types") {
        let valeur = valeur.to_str().map_err(|_| {
            AppError::BadRequest("X-Unmasked-Types : caractères non lisibles".into())
        })?;
        types.extend(valeur.split(','));
    }
    let present = headers.contains_key("x-unmasked-types");
    let en_clair = principal
        .types_en_clair(present.then_some(types))
        .map_err(|e| AppError::BadRequest(format!("X-Unmasked-Types : {e}")))?;

    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let corps_masque = masquer_corps(&st, &tenant, &content_type, chemin, &corps, &en_clair).await?;

    let mut relayees = HeaderMap::new();
    for (nom, valeur) in headers.iter() {
        if !non_relaye(nom.as_str()) {
            relayees.insert(nom.clone(), valeur.clone());
        }
    }

    tracing::info!(%tenant, %method, %hote, "relais proxy");
    let reponse = CLIENT
        .request(method, url)
        .headers(relayees)
        .timeout(st.proxy_timeout)
        .body(corps_masque)
        .send()
        .await
        .map_err(|e| {
            // Ni la requête ni l'URL complète : certains fournisseurs y
            // portent la clé (`?key=…`), qui finirait dans les journaux.
            AppError::Upstream(format!(
                "{} ({}://{hote}/{chemin})",
                if e.is_timeout() {
                    "délai dépassé".to_string()
                } else {
                    e.without_url().to_string()
                },
                schema(hote),
            ))
        })?;

    let statut = reponse.status();
    let ct_reponse = reponse
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let mut sortie = Response::builder().status(statut);
    {
        let entetes = sortie
            .headers_mut()
            .expect("constructeur de réponse valide");
        for (nom, valeur) in reponse.headers().iter() {
            if !EN_TETES_REPONSE_IGNORES.contains(&nom.as_str().to_ascii_lowercase().as_str()) {
                entetes.insert(nom.clone(), valeur.clone());
            }
        }
        // Dire par quel tenant la réponse a été restituée aide au diagnostic,
        // sans rien révéler du contenu.
        if let Ok(v) = HeaderValue::from_str(&tenant) {
            entetes.insert(HeaderName::from_static("x-pseudo-tenant"), v);
        }
    }

    // Réponse en flux (SSE) : on restitue au fil de l'eau, sans tout charger.
    if ct_reponse.to_ascii_lowercase().contains("event-stream") {
        let flux = flux_restitue(st.clone(), tenant, reponse);
        return sortie
            .body(Body::from_stream(flux))
            .map_err(|e| AppError::Upstream(e.to_string()));
    }

    let mut brut = Vec::new();
    let mut flux = reponse.bytes_stream();
    while let Some(morceau) = flux.next().await {
        let morceau = morceau.map_err(|e| AppError::Upstream(e.to_string()))?;
        if brut.len() + morceau.len() > MAX_REPONSE {
            return Err(AppError::Upstream(format!(
                "réponse de l'API cible au-delà de {} Mio",
                MAX_REPONSE / (1024 * 1024)
            )));
        }
        brut.extend_from_slice(&morceau);
    }
    let clair = restituer_corps(&st, &tenant, &ct_reponse, &Bytes::from(brut)).await?;
    sortie
        .body(Body::from(clair))
        .map_err(|e| AppError::Upstream(e.to_string()))
}

/// Explique la marche à suivre sur `/proxy` sans cible : sinon un appel mal
/// formé tombe sur « endpoint inconnu », qui ne dit pas quoi corriger.
pub async fn mode_emploi(
    State(st): State<AppState>,
) -> (StatusCode, axum::Json<serde_json::Value>) {
    // La liste en vigueur, pas celle par défaut : c'est ici que l'exploitant
    // vérifie ce que `PROXY_ALLOWED_HOSTS` laisse réellement joindre.
    let hotes: &[String] = st.proxy_hosts.as_deref().map_or(&[], |h| h.as_slice());
    (
        StatusCode::BAD_REQUEST,
        axum::Json(serde_json::json!({
            "error": "bad_request",
            "message": "proxy de filtrage : appelez /proxy/<hôte>/<chemin de l'API cible>",
            "exemple": {
                "url_de_base": "https://cette-passerelle/proxy/api.openai.com/v1",
                "en_tetes": {
                    "X-Api-Key": "pgw_… (clé de cette passerelle)",
                    "Authorization": "Bearer sk-… (clé de votre fournisseur, relayée telle quelle)",
                    "X-Tenant-Id": "optionnel : cloisonne les jetons par dossier",
                    "X-Unmasked-Types": "optionnel : catégories laissées en clair parmi COUNTRY, BANK, HOSPITAL"
                }
            },
            "hotes_autorises": hotes,
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Chaque API range ses instructions système ailleurs : la consigne doit
    /// arriver là où l'API les attend, à la suite de celles de l'appelant.
    #[test]
    fn la_consigne_va_la_ou_l_api_attend_ses_instructions() {
        let apres = |mut corps: Value, chemin: &str| {
            assert!(ajouter_consigne(&mut corps, chemin), "{chemin}");
            corps
        };
        // Anthropic : `system` au premier niveau, absent, en texte ou en blocs.
        let question = json!([{"role": "user", "content": "Qui est [PERSON_1] ?"}]);
        assert_eq!(
            apres(json!({"messages": question}), "v1/messages"),
            json!({"messages": question, "system": CONSIGNE})
        );
        assert_eq!(
            apres(json!({"messages": question, "system": "Sois bref."}), "v1/messages")["system"],
            format!("Sois bref.\n\n{CONSIGNE}")
        );
        assert_eq!(
            apres(
                json!({"messages": question, "system": [
                    {"type": "text", "text": "Sois bref.", "cache_control": {"type": "ephemeral"}}
                ]}),
                "anthropic/v1/messages/"
            )["system"],
            json!([
                {"type": "text", "text": "Sois bref.", "cache_control": {"type": "ephemeral"}},
                {"type": "text", "text": CONSIGNE}
            ])
        );
        // Gemini : `systemInstruction.parts`, sous l'écriture déjà employée.
        let contenu = json!([{"role": "user", "parts": [{"text": "Qui est [PERSON_1] ?"}]}]);
        assert_eq!(
            apres(json!({"contents": contenu}), "v1beta/models/gemini-pro:generateContent"),
            json!({"contents": contenu, "systemInstruction": {"parts": [{"text": CONSIGNE}]}})
        );
        assert_eq!(
            apres(
                json!({"contents": contenu, "system_instruction": {"parts": [{"text": "Sois bref."}]}}),
                "v1beta/models/gemini-pro:generateContent"
            )["system_instruction"],
            json!({"parts": [{"text": "Sois bref."}, {"text": CONSIGNE}]})
        );
        // OpenAI Responses : `instructions`.
        assert_eq!(
            apres(json!({"input": "Qui est [PERSON_1] ?"}), "v1/responses")["instructions"],
            CONSIGNE
        );
        assert_eq!(
            apres(json!({"input": "x", "instructions": "Sois bref."}), "v1/responses")["instructions"],
            format!("Sois bref.\n\n{CONSIGNE}")
        );
        // Déjà présente (deux passerelles en chaîne) : pas répétée.
        let deja = json!({"messages": [{"role": "system", "content": CONSIGNE}]});
        assert_eq!(apres(deja.clone(), "v1/chat/completions"), deja);
    }

    /// Ce qui n'est pas une conversation part tel quel : y glisser un champ
    /// inconnu ferait refuser l'appel par l'API cible.
    #[test]
    fn la_consigne_ne_touche_pas_ce_qui_n_est_pas_une_conversation() {
        for (corps, chemin) in [
            (json!({"model": "m", "input": "[EMAIL_1]"}), "v1/embeddings"),
            (json!({"model": "m", "prompt": "[EMAIL_1]"}), "v1/completions"),
            (json!(["[EMAIL_1]"]), "v1/chat/completions"),
            (json!({"messages": "pas une liste"}), "v1/chat/completions"),
            // Des instructions dans une forme inconnue : on n'y touche pas.
            (json!({"messages": [], "system": 42}), "v1/messages"),
            (json!({"contents": [], "systemInstruction": "texte nu"}), "v1/x:generateContent"),
        ] {
            let mut apres = corps.clone();
            assert!(!ajouter_consigne(&mut apres, chemin), "{corps}");
            assert_eq!(apres, corps);
        }
        // La consigne ne contient aucun jeton : citée par le modèle, elle
        // traverse la restitution sans rien faire apparaître.
        assert!(!pseudonymize::contient_un_jeton(CONSIGNE));
    }

    #[test]
    fn liste_par_defaut_sans_configuration() {
        let liste = hotes_autorises(None).expect("proxy actif par défaut");
        assert!(liste.contains(&"api.openai.com".to_string()));
        assert!(hotes_autorises(Some("none")).is_none());
        assert!(hotes_autorises(Some("NONE")).is_none());
    }

    #[test]
    fn liste_explicite_remplace_la_liste_par_defaut() {
        let liste = hotes_autorises(Some("api.exemple.fr, .interne.lan")).unwrap();
        assert_eq!(liste, vec!["api.exemple.fr", ".interne.lan"]);
        assert!(hote_autorise("api.exemple.fr", &liste));
        assert!(hote_autorise("srv.interne.lan", &liste));
        assert!(hote_autorise("interne.lan", &liste));
        // Un hôte hors liste reste refusé, même proche.
        assert!(!hote_autorise("api.openai.com", &liste));
        assert!(!hote_autorise("exemple.fr", &liste));
        // Et le suffixe ne doit pas se laisser abuser par un domaine voisin.
        assert!(!hote_autorise("interne.lan.attaquant.fr", &liste));
    }

    /// Le piège classique d'un proxy : servir de relais vers le réseau interne
    /// de l'hébergeur, dont le service de métadonnées qui distribue des jetons.
    #[test]
    fn tout_ouvert_refuse_quand_meme_les_adresses_internes() {
        let liste = hotes_autorises(Some("*")).unwrap();
        assert!(hote_autorise("api.openai.com", &liste));
        for interne in [
            "169.254.169.254",
            "127.0.0.1",
            "localhost",
            "10.0.0.5",
            "192.168.1.1",
            "172.16.0.1",
            "0.0.0.0",
            "[::1]",
            "[::1]:8080",
            "::1",
            "[fc00::1]",
        ] {
            assert!(
                !hote_autorise(interne, &liste),
                "{interne} ne doit pas être joignable même en mode ouvert"
            );
        }
    }

    /// Les deux failles du 19/12/2026 : un « @ » déplaçait l'hôte réellement
    /// joint, et la liste d'hôtes ne voyait que ce qui le précédait.
    #[test]
    fn l_hote_ne_peut_pas_etre_deplace() {
        let defaut = hotes_autorises(None).unwrap();
        for piege in [
            "localhost:1@169.254.169.254",
            "api.openai.com:443@attaquant.fr",
            "api.openai.com@attaquant.fr",
            "attaquant.fr#api.openai.com",
            "api.openai.com\\@attaquant.fr",
            "api.openai.com%2f@attaquant.fr",
            "api.openai.com ",
            "api.openai.com.",
            "localhost:",
            "localhost:99999",
            "localhost:80:80",
            "[::1",
            "[::1]x",
            "",
        ] {
            assert!(!hote_bien_forme(piege), "« {piege} » doit être refusé");
            assert!(url_cible(piege, "v1", None, &defaut).is_err(), "« {piege} »");
        }
        for (hote, attendu) in [
            ("api.openai.com", "https://api.openai.com/v1/chat?a=1"),
            ("API.OpenAI.com:443", "https://api.openai.com/v1/chat?a=1"),
            ("localhost:11434", "http://localhost:11434/v1/chat?a=1"),
            ("127.0.0.1:8080", "http://127.0.0.1:8080/v1/chat?a=1"),
        ] {
            let url = url_cible(hote, "v1/chat", Some("a=1"), &defaut).unwrap();
            assert_eq!(url.as_str(), attendu);
        }
        // Rien dans le chemin ne déplace l'hôte.
        let url = url_cible("api.openai.com", "x@attaquant.fr/y", None, &defaut).unwrap();
        assert_eq!(url.host_str(), Some("api.openai.com"));
    }

    /// En mode ouvert, les écritures détournées d'une adresse interne sont
    /// refusées comme l'adresse elle-même.
    #[test]
    fn les_adresses_internes_deguisees_restent_refusees() {
        let ouvert = hotes_autorises(Some("*")).unwrap();
        for interne in [
            "[::ffff:169.254.169.254]",
            "[::ffff:127.0.0.1]:8080",
            "[fe80::1]",
            "100.64.0.1",
            "0.1.2.3",
            "255.255.255.255",
            // Formes que l'analyse d'URL ramène à 127.0.0.1.
            "2130706433",
            "0x7f.0.0.1",
            "127.1",
        ] {
            assert!(url_cible(interne, "", None, &ouvert).is_err(), "« {interne} »");
        }
        assert!(url_cible("exemple.fr", "", None, &ouvert).is_ok());
        assert!(url_cible("8.8.8.8", "", None, &ouvert).is_ok());
    }

    /// La boucle locale reste joignable si l'exploitant l'a demandée : un modèle
    /// servi sur la machine (Ollama) est une cible légitime.
    #[test]
    fn boucle_locale_joignable_si_explicitement_listee() {
        let liste = hotes_autorises(Some("127.0.0.1")).unwrap();
        assert!(hote_autorise("127.0.0.1:11434", &liste));
        assert_eq!(schema("127.0.0.1:11434"), "http");
        assert_eq!(schema("api.openai.com"), "https");
    }

    #[test]
    fn cles_techniques_epargnees() {
        for clef in [
            "model",
            "Model",
            "tool_call_id",
            "session_id",
            "callback_url",
        ] {
            assert!(cle_technique(clef), "{clef} doit être épargnée");
        }
        for clef in ["content", "text", "prompt", "feedback", "user"] {
            assert!(!cle_technique(clef), "{clef} doit être inspectée");
        }
    }

    #[test]
    fn la_cle_de_la_passerelle_n_est_jamais_relayee() {
        assert!(non_relaye("X-Api-Key"));
        assert!(non_relaye("x-api-key"));
        assert!(non_relaye("accept-encoding"));
        // La clé du fournisseur, elle, doit passer.
        assert!(!non_relaye("authorization"));
        assert!(!non_relaye("content-type"));
    }

    #[test]
    fn collecte_le_texte_libre_et_ignore_la_technique() {
        let doc: Value = serde_json::json!({
            "model": "gpt-4o",
            "temperature": 0.2,
            "messages": [
                {"role": "user", "content": "Contactez Marie à marie@exemple.fr"},
                {"role": "assistant", "content": "Entendu."}
            ],
            "image": "data:image/png;base64,AAAA"
        });
        let mut out = Vec::new();
        collecter(&doc, Vec::new(), &mut out, 0);
        let valeurs: Vec<&str> = out.iter().map(|(_, v)| v.as_str()).collect();
        assert_eq!(
            valeurs,
            vec!["Contactez Marie à marie@exemple.fr", "Entendu."]
        );
    }

    /// Les bornes des chaînes d'un texte JSON, pièges compris : guillemet
    /// échappé, barre oblique inverse en fin de chaîne, accents, chaîne vide.
    #[test]
    fn les_chaines_d_un_texte_json_sont_reperees_une_a_une() {
        let json = r#"{ "a\"b" : "x\\", "é": ["ç\n", 12, ""], "d":true }"#;
        assert!(est_un_document_json(json));
        let relevees: Vec<&str> = chaines_litterales(json)
            .iter()
            .map(|&(debut, fin)| &json[debut..fin])
            .collect();
        assert_eq!(
            relevees,
            vec![r#""a\"b""#, r#""x\\""#, r#""é""#, r#""ç\n""#, r#""""#, r#""d""#]
        );
    }

    /// Un texte ordinaire n'est pas pris pour du JSON parce qu'il commence par
    /// un jeton ou une accolade ; un fragment d'arguments, lui, l'est toujours.
    #[test]
    fn le_json_range_dans_une_chaine_est_reconnu() {
        let delta = serde_json::json!({"type": "response.function_call_arguments.delta", "delta": "x"});
        let texte = serde_json::json!({"type": "response.output_text.delta", "delta": "x"});
        let nom = |n: &str| vec![Clef::Nom(n.to_string())];
        let doc = Value::Null;

        assert!(porte_du_json(&doc, &nom("content"), r#"{"a": "[EMAIL_1]"}"#));
        assert!(porte_du_json(&doc, &nom("content"), r#" ["[EMAIL_1]"] "#));
        assert!(!porte_du_json(&doc, &nom("content"), "[EMAIL_1] vous écrira."));
        assert!(!porte_du_json(&doc, &nom("content"), "{à compléter}"));
        assert!(!porte_du_json(&doc, &nom("content"), "42"));

        assert!(porte_du_json(&doc, &nom("arguments"), r#"": "[EMAIL"#));
        assert!(porte_du_json(&doc, &nom("partial_json"), "_1]\"}"));
        assert!(porte_du_json(&delta, &nom("delta"), "_1]\"}"));
        assert!(!porte_du_json(&texte, &nom("delta"), "_1]\"}"));
    }

    #[test]
    fn remplacement_au_bon_endroit() {
        let mut doc: Value = serde_json::json!({"messages": [{"content": "a"}, {"content": "b"}]});
        let chemin = vec![
            Clef::Nom("messages".into()),
            Clef::Index(1),
            Clef::Nom("content".into()),
        ];
        remplacer(&mut doc, &chemin, "masqué".into());
        assert_eq!(doc["messages"][0]["content"], "a");
        assert_eq!(doc["messages"][1]["content"], "masqué");
    }

    #[test]
    fn un_jeton_coupe_en_deux_est_retenu() {
        // Rien à retenir : aucun crochet ouvert.
        assert_eq!(coupe_sur_jeton("bonjour"), 7);
        // Jeton complet : tout peut partir.
        let t = "voici [PERSON_1] ok";
        assert_eq!(coupe_sur_jeton(t), t.len());
        // Jeton en cours : on retient depuis le crochet.
        assert_eq!(coupe_sur_jeton("voici [PER"), 6);
        assert_eq!(coupe_sur_jeton("voici [PERSON_"), 6);
        assert_eq!(coupe_sur_jeton("voici [PERSON_1"), 6);
        // Un crochet qui ne peut pas devenir un jeton ne bloque pas le flux.
        assert_eq!(coupe_sur_jeton("un [tableau de bord"), 19);
        // Écritures approchantes, restituées elles aussi : même retenue.
        assert_eq!(coupe_sur_jeton("voici [person_"), 6);
        assert_eq!(coupe_sur_jeton("voici [PERSON 1"), 6);
        assert_eq!(coupe_sur_jeton("voici [PERSON 1 a"), 17);
        assert_eq!(coupe_sur_jeton("voir [1"), 7);
        let long = format!("x [{}", "A".repeat(40));
        assert_eq!(coupe_sur_jeton(&long), long.len());
    }

    #[test]
    fn une_ligne_de_flux_se_decoupe_sans_rien_perdre() {
        assert_eq!(sans_fin_de_ligne("data: x\r\n"), ("data: x", "\r\n"));
        assert_eq!(sans_fin_de_ligne("data: x\n"), ("data: x", "\n"));
        assert_eq!(sans_fin_de_ligne("data: x"), ("data: x", ""));
        // L'espace après « data: » est facultatif, et rendu tel que reçu.
        assert_eq!(champ_data("data: {}"), Some(("data: ", "{}")));
        assert_eq!(champ_data("data:{}"), Some(("data:", "{}")));
        assert_eq!(champ_data("data:  x"), Some(("data: ", " x")));
        assert_eq!(champ_data("event: data: x"), None);
        assert_eq!(champ_data(": commentaire"), None);
        assert_eq!(champ_data(""), None);
    }

    #[test]
    fn un_texte_libre_sur_plusieurs_lignes_reste_dans_son_evenement() {
        assert_eq!(donnees_en_lignes("data: ", "a\nb", "\n"), "data: a\ndata: b\n");
        assert_eq!(
            donnees_en_lignes("data:", "a\r\nb\rc", "\r\n"),
            "data:a\r\ndata:b\r\ndata:c\r\n"
        );
        // Dernière ligne d'un flux, sans fin de ligne : il en faut une entre les deux.
        assert_eq!(donnees_en_lignes("data: ", "a\nb", ""), "data: a\ndata: b");
    }

    /// Le début de jeton d'un texte ne se recolle qu'à la suite du même texte.
    #[test]
    fn la_voie_distingue_les_textes_d_un_meme_chemin() {
        let chemin_openai = vec![
            Clef::Nom("choices".into()),
            Clef::Index(0),
            Clef::Nom("delta".into()),
            Clef::Nom("content".into()),
        ];
        let choix = |index: u64, contenu: &str| {
            serde_json::json!({"id": "chatcmpl-1", "choices": [{"index": index, "delta": {"content": contenu}}]})
        };
        // Même choix, deltas différents : même voie.
        assert_eq!(
            voie(&choix(0, "[PERSON"), &chemin_openai),
            voie(&choix(0, "_1]"), &chemin_openai)
        );
        // Autre choix, même chemin : autre voie.
        assert_ne!(
            voie(&choix(0, "a"), &chemin_openai),
            voie(&choix(1, "a"), &chemin_openai)
        );

        // Anthropic : l'indice du bloc et les types sont à la racine et dans `delta`.
        let chemin_anthropic = vec![Clef::Nom("delta".into()), Clef::Nom("text".into())];
        let bloc = |index: u64, sorte: &str| {
            serde_json::json!({"type": "content_block_delta", "index": index,
                               "delta": {"type": sorte, "text": "a"}})
        };
        assert_eq!(
            voie(&bloc(0, "text_delta"), &chemin_anthropic),
            voie(&bloc(0, "text_delta"), &chemin_anthropic)
        );
        assert_ne!(
            voie(&bloc(0, "text_delta"), &chemin_anthropic),
            voie(&bloc(1, "text_delta"), &chemin_anthropic)
        );
        assert_ne!(
            voie(&bloc(0, "text_delta"), &chemin_anthropic),
            voie(&bloc(0, "autre_delta"), &chemin_anthropic)
        );

        // Un delta et son récapitulatif : même chemin, `type` et `output_index` différents.
        let chemin = vec![Clef::Nom("text".into())];
        let sortie = |sorte: &str, n: u64| serde_json::json!({"type": sorte, "output_index": n, "text": "a"});
        assert_ne!(voie(&sortie("delta", 0), &chemin), voie(&sortie("done", 0), &chemin));
        assert_ne!(voie(&sortie("done", 0), &chemin), voie(&sortie("done", 1), &chemin));
    }

    #[test]
    fn types_de_contenu_reconnus() {
        assert_eq!(inspectable("application/json"), Some(true));
        assert_eq!(inspectable("application/json; charset=utf-8"), Some(true));
        assert_eq!(inspectable("application/ld+json"), Some(true));
        assert_eq!(inspectable("text/plain"), Some(false));
        assert_eq!(inspectable("text/event-stream"), Some(false));
        assert_eq!(inspectable("multipart/form-data"), None);
        assert_eq!(inspectable("application/octet-stream"), None);
        assert_eq!(inspectable(""), None);
    }
}
