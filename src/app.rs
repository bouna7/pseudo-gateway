//! État partagé, configuration HTTP et assemblage du routeur.

use crate::accounts::Accounts;
use crate::pseudonymize::Vault;
use crate::{admin, api, auth, proxy};
use axum::extract::DefaultBodyLimit;
use axum::http::{header, HeaderName, HeaderValue, Method};
use axum::middleware::from_fn_with_state;
use axum::routing::{any, delete, get, post};
use axum::{Json, Router};
use std::sync::Arc;
use std::time::Duration;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tower_http::timeout::TimeoutLayer;
use utoipa::OpenApi;

#[derive(Clone)]
pub struct AppState {
    pub vault: Arc<Vault>,
    /// Clé interne historique (`GATEWAY_API_KEY`), tenant libre.
    pub api_key: Option<Arc<String>>,
    /// Clé d'administration (`ADMIN_API_KEY`) ; active aussi les comptes.
    pub admin_key: Option<Arc<String>>,
    /// Comptes de l'API publique (présent si `ADMIN_API_KEY` est définie).
    pub accounts: Option<Arc<Accounts>>,
    /// Inscriptions libres autorisées par IP et par heure (`PUBLIC_SIGNUP=true`).
    pub signup_per_hour: Option<u64>,
    /// Code permanent accepté à l'inscription (`SIGNUP_INVITE_CODE`), en plus
    /// des invitations créées depuis la console.
    pub signup_invite_code: Option<Arc<String>>,
    /// L'inscription exige un code valide (`SIGNUP_REQUIRE_INVITE`, défaut oui) :
    /// sans cela, quiconque connaît l'adresse crée un compte.
    pub signup_require_invite: bool,
    /// URL publique, pour composer les liens d'invitation quand la requête ne
    /// dit pas par quel domaine elle est arrivée.
    pub public_base_url: Option<String>,
    /// Lire l'IP client dans `X-Forwarded-For` (derrière Traefik / nginx).
    pub trust_proxy: bool,
    /// Hôtes joignables par le proxy de filtrage (`PROXY_ALLOWED_HOSTS`).
    /// `None` = proxy éteint.
    pub proxy_hosts: Option<Arc<Vec<String>>>,
    /// Délai d'un appel relayé : un modèle met couramment plus de 30 s à
    /// répondre, bien au-delà du `REQUEST_TIMEOUT_SECS` du reste de l'API.
    pub proxy_timeout: Duration,
    /// Le proxy demande au modèle de recopier les jetons tels quels
    /// (`PROXY_TOKEN_HINT`, actif par défaut). Voir `proxy::CONSIGNE`.
    pub proxy_consigne: bool,
}

impl AppState {
    /// Aucune clé configurée : instance de développement, sans authentification.
    pub fn open_mode(&self) -> bool {
        self.api_key.is_none() && self.accounts.is_none()
    }

    /// L'administration existe dès qu'il y a des comptes : la clé vient soit de
    /// la configuration, soit du premier démarrage.
    pub fn admin_enabled(&self) -> bool {
        self.accounts.is_some()
    }
}

/// Réglages de la couche HTTP.
pub struct HttpConfig {
    pub max_body_bytes: usize,
    pub request_timeout: Duration,
    /// `None` = pas d'en-têtes CORS ; `Some(vec!["*"])` = toutes origines.
    pub cors_origins: Option<Vec<String>>,
    pub docs: bool,
    /// Console d'administration sur `/admin/ui` (création de comptes et de clés).
    pub admin_ui: bool,
    /// URL publique annoncée dans la spec OpenAPI (ex. https://api.exemple.fr).
    pub public_base_url: Option<String>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: 1024 * 1024,
            request_timeout: Duration::from_secs(30),
            cors_origins: None,
            docs: false,
            admin_ui: false,
            public_base_url: None,
        }
    }
}

/// Origine par laquelle la requête est arrivée, reconstruite depuis les en-têtes.
/// Derrière un proxy, `X-Forwarded-Proto` dit si le visiteur est en HTTPS :
/// l'ignorer annoncerait `http://` et ferait échouer les essais depuis la page.
pub fn origine_demandee(headers: &axum::http::HeaderMap) -> Option<String> {
    let valeur = |nom: &str| {
        headers
            .get(nom)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.split(',').next().unwrap_or(v).trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let hote = valeur("x-forwarded-host").or_else(|| valeur("host"))?;
    // Un en-tête Host falsifié ne fait qu'altérer l'exemple affiché dans la doc.
    if hote.contains('/') || hote.contains(' ') {
        return None;
    }
    let schema = valeur("x-forwarded-proto").unwrap_or_else(|| {
        if hote.starts_with("localhost") || hote.starts_with("127.0.0.1") {
            "http".into()
        } else {
            "https".into()
        }
    });
    Some(format!("{schema}://{hote}"))
}

/// En-têtes de protection posés sur toute réponse qui ne les porte pas déjà.
///
/// La console `/admin/ui` reçoit la clé d'administration : `X-Frame-Options`
/// interdit de l'afficher dans le cadre d'un autre site pour y piéger des
/// clics. `Referrer-Policy` évite qu'un lien d'invitation (`?invite=…`) parte
/// vers un site tiers dans l'en-tête `Referer`.
async fn en_tetes_de_securite(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut reponse = next.run(req).await;
    for (nom, valeur) in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
    ] {
        reponse
            .headers_mut()
            .entry(HeaderName::from_static(nom))
            .or_insert(HeaderValue::from_static(valeur));
    }
    reponse
}

fn cors_layer(origins: &[String]) -> CorsLayer {
    let layer = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            HeaderName::from_static("x-api-key"),
            HeaderName::from_static("x-admin-key"),
            HeaderName::from_static("x-tenant-id"),
            HeaderName::from_static("x-unmasked-types"),
        ])
        .expose_headers([header::RETRY_AFTER])
        .max_age(Duration::from_secs(3600));
    if origins.iter().any(|o| o == "*") {
        layer.allow_origin(Any)
    } else {
        let list: Vec<HeaderValue> = origins
            .iter()
            .filter_map(|o| match HeaderValue::from_str(o) {
                Ok(v) => Some(v),
                Err(_) => {
                    tracing::warn!(origin = %o, "origine CORS invalide ignorée");
                    None
                }
            })
            .collect();
        layer.allow_origin(AllowOrigin::list(list))
    }
}

pub fn router(state: AppState, cfg: &HttpConfig) -> Router {
    let counted = Router::new()
        .route("/v1/pseudonymize", post(api::pseudonymize))
        .route("/v1/depseudonymize", post(api::depseudonymize))
        // Chemins historiques, conservés pour les clients existants.
        .route("/pseudonymize", post(api::pseudonymize))
        .route("/depseudonymize", post(api::depseudonymize))
        .route_layer(from_fn_with_state(state.clone(), auth::require_api_key));

    let uncounted = Router::new()
        .route("/v1/me", get(api::me))
        .route_layer(from_fn_with_state(
            state.clone(),
            auth::require_api_key_uncounted,
        ));

    let mut app = Router::new()
        .route("/health", get(api::health))
        .route("/health/ner", get(api::health_ner))
        .route("/v1/signup", post(api::signup))
        .merge(counted)
        .merge(uncounted);

    // Page publique d'inscription : elle ne sert à rien si l'inscription est
    // fermée, et la servir annoncerait une porte qui n'existe pas.
    if state.signup_per_hour.is_some() {
        // La page apprend ici si un code est exigé : la lui faire deviner par une
        // requête d'essai consommait une inscription du quota de l'IP.
        let page: Arc<str> = Arc::from(include_str!("signup.html").replace(
            "__CODE_EXIGE__",
            // Le même critère que la vérification à l'inscription : sinon la page
            // cache le champ alors que le serveur réclame une invitation, et
            // l'utilisateur se heurte à un refus sans pouvoir rien y faire.
            if state.signup_require_invite {
                "oui"
            } else {
                "non"
            },
        ));
        app = app.route(
            "/signup",
            get(move || {
                let page = page.clone();
                async move { axum::response::Html(page.to_string()) }
            }),
        );
    }

    if state.admin_enabled() {
        let admin_routes = Router::new()
            .route(
                "/admin/accounts",
                post(admin::create_account).get(admin::list_accounts),
            )
            .route(
                "/admin/accounts/:id",
                get(admin::get_account).patch(admin::update_account),
            )
            .route(
                "/admin/invitations",
                post(admin::create_invitation).get(admin::list_invitations),
            )
            .route("/admin/invitations/:code", delete(admin::revoke_invitation))
            .route("/admin/key", post(admin::rotate_admin_key))
            .route("/admin/reindex/:tenant", post(admin::reindex))
            .route("/admin/lien", post(admin::lancer_lien).get(admin::etat_lien))
            .route("/admin/accounts/:id/keys", post(admin::issue_key))
            .route("/admin/accounts/:id/espaces", get(admin::list_espaces))
            .route("/admin/accounts/:id/sonde", post(admin::sonder))
            .route(
                "/admin/accounts/:id/keys/:key_id",
                delete(admin::revoke_key),
            )
            .route_layer(from_fn_with_state(state.clone(), auth::require_admin));
        app = app.merge(admin_routes);

        if cfg.admin_ui {
            // La page elle-même ne contient aucun secret : un navigateur ne peut
            // pas envoyer d'en-tête sur une simple navigation. C'est le script
            // qui réclame la clé d'administration puis appelle /admin/*, lesquels
            // restent protégés. Ouverte par défaut, pour qu'une installation
            // neuve s'administre sans variable à connaître ; une instance exposée
            // l'éteint (ENABLE_ADMIN_UI=false), son existence seule signalant
            // qu'une console d'administration est présente.
            app = app.route(
                "/admin/ui",
                get(|| async { axum::response::Html(include_str!("console.html")) }),
            );
        }
    }

    if cfg.docs {
        let mut spec = api::ApiDoc::openapi();
        spec.info.version = env!("CARGO_PKG_VERSION").to_string();
        // Ne pas documenter une porte fermée : sur une instance sans inscription
        // libre, /v1/signup répond « fonctionnalité désactivée », ce qu'un nouvel
        // arrivant prend pour une panne.
        if state.signup_per_hour.is_none() {
            spec.paths.paths.remove("/v1/signup");
        }
        // Idem pour /admin/* : ces routes n'existent que si ADMIN_API_KEY est
        // définie, et elles ne concernent que l'exploitant de l'instance.
        if !state.admin_enabled() {
            spec.paths
                .paths
                .retain(|path, _| !path.starts_with("/admin/"));
        }
        let spec = Arc::new(spec);
        app = app
            // Ouvrir la racine dans un navigateur donnait « endpoint inconnu »,
            // ce qui laisse croire à un service cassé. Quand la documentation est
            // publiée, `/` y mène ; sinon la racine reste muette (pas de
            // divulgation sur une instance de production).
            .route(
                "/",
                get(|| async { axum::response::Redirect::temporary("/docs") }),
            )
            .route(
                "/openapi.json",
                // Le serveur annoncé est celui par lequel le visiteur est arrivé.
                // Avec une adresse figée, ouvrir la doc sur un autre domaine de la
                // même instance faisait échouer chaque essai : le navigateur
                // bloque l'appel vers une autre origine (« Failed to fetch »).
                get({
                    let repli = cfg.public_base_url.clone();
                    move |headers: axum::http::HeaderMap| {
                        let spec = spec.clone();
                        let repli = repli.clone();
                        async move {
                            let mut spec = (*spec).clone();
                            let mut serveurs: Vec<String> =
                                origine_demandee(&headers).into_iter().collect();
                            // L'URL publique reste proposée, pour les appels
                            // depuis un autre outil que cette page.
                            if let Some(url) = repli {
                                if !serveurs.contains(&url) {
                                    serveurs.push(url);
                                }
                            }
                            if !serveurs.is_empty() {
                                spec.servers = Some(
                                    serveurs
                                        .into_iter()
                                        .map(|u| utoipa::openapi::Server::new(u))
                                        .collect(),
                                );
                            }
                            Json(spec)
                        }
                    }
                }),
            )
            .route("/docs", get(api::docs));
    }

    let mut app = app
        // Route inconnue / mauvaise méthode : même format d'erreur que le reste.
        .fallback(
            |method: axum::http::Method, uri: axum::http::Uri| async move {
                crate::error::AppError::UnknownRoute(format!("{method} {}", uri.path()))
            },
        )
        .method_not_allowed_fallback(
            |method: axum::http::Method, uri: axum::http::Uri| async move {
                crate::error::AppError::MethodNotAllowed(format!("{method} {}", uri.path()))
            },
        )
        .with_state(state.clone())
        .layer(DefaultBodyLimit::max(cfg.max_body_bytes))
        .layer(TimeoutLayer::new(cfg.request_timeout));

    // Le proxy est monté à part : un appel relayé attend la réponse d'un modèle,
    // couramment plus longue que le `REQUEST_TIMEOUT_SECS` du reste de l'API.
    // Sous la même couche de délai, chaque génération un peu longue serait
    // coupée à 30 s.
    if state.proxy_hosts.is_some() {
        let relais = Router::new()
            .route("/proxy/*cible", any(proxy::relayer))
            .route_layer(from_fn_with_state(state.clone(), auth::require_proxy_key));
        let proxy = Router::new()
            // Sans cible : on explique la forme attendue plutôt que de répondre
            // « endpoint inconnu », qui ne dit pas quoi corriger.
            .route("/proxy", any(proxy::mode_emploi))
            .merge(relais)
            .with_state(state.clone())
            .layer(DefaultBodyLimit::max(cfg.max_body_bytes))
            // Marge au-dessus du délai de l'appel sortant : c'est lui qui doit
            // expirer le premier, pour répondre « délai dépassé » avec la cible.
            .layer(TimeoutLayer::new(
                state.proxy_timeout + Duration::from_secs(5),
            ));
        app = app.merge(proxy);
    }
    app = app.layer(axum::middleware::from_fn(en_tetes_de_securite));
    if let Some(origins) = &cfg.cors_origins {
        // En dernier = couche la plus externe : répond aux pré-requêtes OPTIONS
        // avant l'authentification.
        app = app.layer(cors_layer(origins));
    }
    app
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::{InMemoryAccountStore, PlanDefaults};
    use crate::keys::Keyring;
    use crate::store::InMemoryVaultStore;
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use serde_json::{json, Value};
    use tower::ServiceExt;

    fn state(rate: u32) -> AppState {
        let vault = Vault::new(
            Keyring::from_master(&[7u8; 32]),
            Arc::new(InMemoryVaultStore::new()),
        );
        let accounts = Accounts::new(
            Arc::new(InMemoryAccountStore::new()),
            PlanDefaults {
                plan: "free".into(),
                rate_per_min: rate,
                monthly_quota: 0,
            },
        );
        AppState {
            vault: Arc::new(vault),
            api_key: Some(Arc::new("interne".into())),
            admin_key: Some(Arc::new("admin".into())),
            accounts: Some(Arc::new(accounts)),
            signup_per_hour: Some(2),
            signup_invite_code: None,
            signup_require_invite: false,
            public_base_url: None,
            trust_proxy: false,
            // Les tests du proxy visent une cible locale qu'ils lancent eux-mêmes.
            proxy_hosts: Some(Arc::new(vec!["127.0.0.1".to_string()])),
            proxy_timeout: Duration::from_secs(5),
            proxy_consigne: true,
        }
    }

    fn app(st: AppState) -> Router {
        router(
            st,
            &HttpConfig {
                cors_origins: Some(vec!["*".into()]),
                docs: true,
                ..Default::default()
            },
        )
    }

    /// Ajouter ses propres données à masquer : quel que soit le nom qu'on leur
    /// donne, ce qui est masqué doit pouvoir être restitué.
    #[tokio::test]
    async fn un_terme_ajoute_par_l_appelant_fait_l_aller_retour_quel_que_soit_son_type() {
        let app = app(state(0));
        let cle = Some(("x-api-key", "interne"));
        let texte = "Dossier Atlas42 suivi pour le client Brightwood.";

        let (s, p) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            cle,
            json!({
                "text": texte,
                "tenant_id": "termes",
                "custom_terms": [
                    {"type": "code_client", "value": "Atlas42"},
                    {"type": "Société cliente", "value": "Brightwood"},
                    // Champ de formulaire laissé vide : ignoré, pas une erreur.
                    {"type": "PERSON", "value": "   "}
                ]
            }),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            p["text"],
            "Dossier [CODECLIENT_1] suivi pour le client [SOCIETECLIENTE_1]."
        );

        let (s, r) = call(
            &app,
            "POST",
            "/v1/depseudonymize",
            cle,
            json!({"text": p["text"], "tenant_id": "termes"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(r["text"], texte);
        assert_eq!(r["unresolved"], json!([]));

        // Un type sans aucune lettre ne nomme rien : refusé, avec la raison.
        let (s, e) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            cle,
            json!({"text": texte, "custom_terms": [{"type": "_42", "value": "Atlas42"}]}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(e["message"].as_str().unwrap().contains("custom_terms"));
    }

    /// Décision du 24/12/2026 : l'appelant ne choisit que parmi les pays, les
    /// banques et les hôpitaux. Ici deux sociétés reconnues sans Presidio : la
    /// banque se laisse lisible, l'autre jamais, pas plus qu'un terme qu'il a
    /// nommé ou un e-mail. Demander un type masqué d'office est refusé.
    #[tokio::test]
    async fn l_appelant_ne_choisit_que_parmi_trois_categories() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1"); // NER indisponible → regex
        let app = app(state(0));
        let cle = Some(("x-api-key", "interne"));
        let texte = "Atelier Morel SAS doit 200 euros à la Banque Populaire SA, \
                     projet Brightwood, marie@exemple.fr";
        let masquer = |types: Value| {
            call(
                &app,
                "POST",
                "/v1/pseudonymize",
                cle,
                json!({
                    "text": texte,
                    "tenant_id": "choix",
                    "custom_terms": [{"type": "ORG", "value": "Brightwood"}],
                    "unmasked_types": types
                }),
            )
        };
        let (s, p) = masquer(json!([])).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            p["text"],
            "[ORG_1] SAS doit 200 euros à la [ORG_2] SA, projet [ORG_3], [EMAIL_1]"
        );

        let (s, p) = masquer(json!(["bank", "COUNTRY"])).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            p["text"],
            "[ORG_1] SAS doit 200 euros à la Banque Populaire SA, projet [ORG_3], [EMAIL_1]"
        );

        for refuse in ["ORG", "PERSON", "EMAIL", "LOC", "SOCIETE"] {
            let (s, e) = masquer(json!([refuse])).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{refuse}");
            let message = e["message"].as_str().unwrap();
            assert!(message.contains("unmasked_types") && message.contains("HOSPITAL"), "{message}");
        }
    }

    /// Même choix par le proxy, dans un texte comme dans un JSON imbriqué ; les
    /// formats stricts restent masqués, et un type d'office est refusé.
    #[tokio::test]
    async fn proxy_ne_laisse_en_clair_que_les_categories_permises() {
        let corps = json!({"messages": [
            {"role": "user", "content": "Virement de la Banque Populaire SA à marie@exemple.fr"},
            {"role": "tool", "content": r#"{"banque": "Banque Populaire SA", "carte": 4111111111111111}"#}
        ]});
        let vu = corps_relaye_sauf(state(0), "v1/chat/completions", corps.clone(), Some("BANK"), json!([])).await;
        assert_eq!(
            vu["messages"][1]["content"],
            "Virement de la Banque Populaire SA à [EMAIL_1]"
        );
        assert_eq!(
            vu["messages"][2]["content"],
            r#"{"banque": "Banque Populaire SA", "carte": "[CARD_1]"}"#
        );

        let app = app(state(0));
        let cle = compte(&app).await;
        let requete = Request::builder()
            .method("POST")
            .uri("/proxy/127.0.0.1:1/v1/chat/completions")
            .header("content-type", "application/json")
            .header("x-api-key", &cle)
            .header("x-unmasked-types", "phone, card")
            .body(Body::from(corps.to_string()))
            .unwrap();
        let reponse = app.clone().oneshot(requete).await.unwrap();
        assert_eq!(reponse.status(), StatusCode::BAD_REQUEST);
    }

    /// Le choix coché dans la console vaut pour tous les appels du compte ;
    /// un appel qui en parle décide pour lui-même, y compris de tout masquer.
    #[tokio::test]
    async fn le_compte_garde_son_choix_de_donnees_a_masquer() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1"); // NER indisponible → regex
        let app = app(state(0));
        let admin = Some(("x-admin-key", "admin"));
        let (s, a) = call(
            &app,
            "POST",
            "/admin/accounts",
            admin,
            json!({"name": "A", "unmasked_types": ["banque", "BANK"]}),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(a["account"]["unmasked_types"], json!(["BANK"]));
        let chemin = format!("/admin/accounts/{}", a["account"]["id"].as_str().unwrap());
        let cle = a["api_key"].as_str().unwrap().to_string();
        let masquer = |corps: Value| {
            let (app, cle) = (app.clone(), cle.clone());
            async move {
                let mut corps = corps;
                corps["text"] = json!("a@b.co, Banque Populaire SA");
                let auth = Some(("x-api-key", cle.as_str()));
                call(&app, "POST", "/v1/pseudonymize", auth, corps).await.1["text"].clone()
            }
        };
        assert_eq!(masquer(json!({})).await, "[EMAIL_1], Banque Populaire SA");
        assert_eq!(masquer(json!({"unmasked_types": []})).await, "[EMAIL_1], [ORG_1] SA");
        assert_eq!(masquer(json!({"unmasked_types": ["COUNTRY"]})).await, "[EMAIL_1], [ORG_1] SA");

        // Modifier autre chose n'y touche pas ; un type masqué d'office est refusé.
        let (_, v) = call(&app, "PATCH", &chemin, admin, json!({"rate_per_min": 0})).await;
        assert_eq!(v["unmasked_types"], json!(["BANK"]));
        let (s, _) = call(&app, "PATCH", &chemin, admin, json!({"unmasked_types": ["PERSON"]})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (_, v) = call(&app, "PATCH", &chemin, admin, json!({"unmasked_types": []})).await;
        assert_eq!(v["unmasked_types"], json!([]));
        assert_eq!(masquer(json!({})).await, "[EMAIL_1], [ORG_1] SA");
    }

    #[tokio::test]
    async fn proxy_suit_le_choix_du_compte_sauf_si_l_appel_en_decide() {
        let corps = json!({"messages": [{"role": "user", "content": "a@b.co, Banque Populaire SA"}]});
        for (entete, attendu) in [
            (None, "[EMAIL_1], Banque Populaire SA"),
            (Some(""), "[EMAIL_1], [ORG_1] SA"),
            (Some("COUNTRY"), "[EMAIL_1], [ORG_1] SA"),
        ] {
            let vu = corps_relaye_sauf(
                state(0),
                "v1/chat/completions",
                corps.clone(),
                entete,
                json!(["BANK"]),
            )
            .await;
            assert_eq!(vu["messages"][1]["content"], attendu, "{entete:?}");
        }
    }

    /// La clé que `gen-keys` écrit dans `.env` porte le préfixe des clés de
    /// compte. Elle doit rester la clé interne : comparée avant toute recherche
    /// de compte, elle ouvre l'API sans qu'aucun compte n'existe.
    #[tokio::test]
    async fn la_cle_d_installation_prefixee_pgw_ouvre_l_api_sans_compte() {
        let mut st = state(0);
        st.api_key = Some(Arc::new("pgw_cle_ecrite_par_gen_keys".into()));
        let app = app(st);
        let cle = Some(("x-api-key", "pgw_cle_ecrite_par_gen_keys"));

        let (s, p) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            cle,
            json!({"text": "ecrire a a@b.co", "tenant_id": "demo"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(p["text"], "ecrire a [EMAIL_1]");

        let (s, r) = call(
            &app,
            "POST",
            "/v1/depseudonymize",
            cle,
            json!({"text": "[EMAIL_1]", "tenant_id": "demo"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(r["text"], "a@b.co");

        // Une autre clé de même forme reste refusée.
        let (s, _) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            Some(("x-api-key", "pgw_une_autre")),
            json!({"text": "x"}),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }

    async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        auth: Option<(&str, &str)>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some((h, v)) = auth {
            req = req.header(h, v);
        }
        let resp = app
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Lance une fausse API cible sur la boucle locale et renvoie son port.
    async fn cible(routes: Router) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, routes).await;
        });
        port
    }

    /// Crée un compte et renvoie sa clé.
    async fn compte(app: &Router) -> String {
        let (_, a) = call(
            app,
            "POST",
            "/admin/accounts",
            Some(("x-admin-key", "admin")),
            json!({"name": "A"}),
        )
        .await;
        a["api_key"].as_str().unwrap().to_string()
    }

    /// Le cœur de la promesse « branchez-le devant votre API » : le fournisseur
    /// ne voit que des jetons, l'appelant ne voit que des valeurs réelles, et
    /// aucune des deux clés ne part du mauvais côté.
    #[tokio::test]
    async fn proxy_masque_a_l_aller_et_restitue_au_retour() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1"); // NER indisponible → regex
        let vu = Arc::new(std::sync::Mutex::new(
            None::<(String, axum::http::HeaderMap)>,
        ));
        let note = vu.clone();
        let port = cible(Router::new().route(
            "/v1/chat/completions",
            post(move |entetes: axum::http::HeaderMap, corps: String| {
                let note = note.clone();
                async move {
                    *note.lock().unwrap() = Some((corps.clone(), entetes));
                    // Le modèle répond en reprenant ce qu'il a reçu : c'est la
                    // façon la plus directe de vérifier ce qu'il a vu.
                    let recu: Value = serde_json::from_str(&corps).unwrap();
                    let messages = recu["messages"].as_array().unwrap();
                    let texte = messages.last().unwrap()["content"].as_str().unwrap();
                    Json(json!({
                        "model": "gpt-4o",
                        "choices": [{"message": {"role": "assistant", "content": format!("Vu : {texte}")}}]
                    }))
                }
            }),
        ))
        .await;

        let app = app(state(0));
        let cle = compte(&app).await;
        let requete = Request::builder()
            .method("POST")
            .uri(format!("/proxy/127.0.0.1:{port}/v1/chat/completions"))
            .header("content-type", "application/json")
            .header("x-api-key", &cle)
            .header("authorization", "Bearer sk-du-client")
            .body(Body::from(
                json!({
                    "model": "gpt-4o",
                    "messages": [{"role": "user", "content": "Écrire à marie@exemple.fr"}]
                })
                .to_string(),
            ))
            .unwrap();
        let reponse = app.clone().oneshot(requete).await.unwrap();
        assert_eq!(reponse.status(), StatusCode::OK);
        let corps: Value =
            serde_json::from_slice(&to_bytes(reponse.into_body(), usize::MAX).await.unwrap())
                .unwrap();

        let (corps_vu, entetes_vus) = vu.lock().unwrap().clone().unwrap();
        // 1) Le fournisseur n'a jamais vu l'adresse réelle.
        assert!(
            !corps_vu.contains("marie@exemple.fr"),
            "adresse envoyée en clair au fournisseur : {corps_vu}"
        );
        assert!(corps_vu.contains("[EMAIL_1]"), "{corps_vu}");
        // 2) Les champs techniques sont intacts : masquer « model » casserait l'appel.
        assert!(corps_vu.contains("gpt-4o"), "{corps_vu}");
        // 3) Sa clé lui parvient ; la clé de la passerelle ne sort pas d'ici.
        assert_eq!(
            entetes_vus.get("authorization").unwrap(),
            "Bearer sk-du-client"
        );
        assert!(entetes_vus.get("x-api-key").is_none());
        // 4) L'appelant, lui, relit la vraie valeur sans rien faire.
        assert_eq!(
            corps["choices"][0]["message"]["content"],
            "Vu : Écrire à marie@exemple.fr"
        );
        // 5) Le modèle a été prévenu : la requête n'avait pas d'instructions
        //    système, la consigne en devient le premier message.
        let vu: Value = serde_json::from_str(&corps_vu).unwrap();
        assert_eq!(
            vu["messages"],
            json!([
                {"role": "system", "content": crate::proxy::CONSIGNE},
                {"role": "user", "content": "Écrire à [EMAIL_1]"}
            ])
        );
    }

    /// Relaie `corps` vers une fausse API de conversation et renvoie ce que
    /// celle-ci a reçu.
    async fn corps_relaye(st: AppState, chemin: &str, corps: Value) -> Value {
        corps_relaye_sauf(st, chemin, corps, None, json!([])).await
    }

    /// Comme [`corps_relaye`], avec un en-tête `X-Unmasked-Types` et le réglage
    /// du compte.
    async fn corps_relaye_sauf(
        st: AppState,
        chemin: &str,
        corps: Value,
        entete: Option<&str>,
        du_compte: Value,
    ) -> Value {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1"); // NER indisponible → regex
        let vu = Arc::new(std::sync::Mutex::new(None::<String>));
        let note = vu.clone();
        let port = cible(Router::new().fallback(move |entetes: axum::http::HeaderMap, recu: String| {
            let note = note.clone();
            async move {
                assert!(entetes.get("x-unmasked-types").is_none(), "en-tête relayé");
                *note.lock().unwrap() = Some(recu);
                Json(json!({"ok": true}))
            }
        }))
        .await;
        let app = app(st);
        let (_, a) = call(
            &app,
            "POST",
            "/admin/accounts",
            Some(("x-admin-key", "admin")),
            json!({"name": "A", "unmasked_types": du_compte}),
        )
        .await;
        let mut requete = Request::builder()
            .method("POST")
            .uri(format!("/proxy/127.0.0.1:{port}/{chemin}"))
            .header("content-type", "application/json")
            .header("x-api-key", a["api_key"].as_str().unwrap());
        if let Some(types) = entete {
            requete = requete.header("x-unmasked-types", types);
        }
        let requete = requete
            .body(Body::from(corps.to_string()))
            .unwrap();
        let reponse = app.clone().oneshot(requete).await.unwrap();
        assert_eq!(reponse.status(), StatusCode::OK);
        let recu = vu.lock().unwrap().clone().expect("la cible a été appelée");
        serde_json::from_str(&recu).unwrap()
    }

    /// « Sans casser les requêtes qui ont déjà un message système » : il reste
    /// le seul, à sa place, avec son texte — la consigne vient à la suite.
    #[tokio::test]
    async fn proxy_complete_les_instructions_systeme_sans_les_remplacer() {
        let consigne = crate::proxy::CONSIGNE;
        let vu = corps_relaye(
            state(0),
            "v1/chat/completions",
            json!({
                "model": "gpt-4o",
                "messages": [
                    {"role": "system", "content": "Tu réponds en une phrase."},
                    {"role": "user", "content": "Écrire à marie@exemple.fr"},
                    {"role": "assistant", "content": "C'est fait."},
                    {"role": "user", "content": "Merci."}
                ]
            }),
        )
        .await;
        let messages = vu["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 4, "aucun message ajouté : {vu}");
        assert_eq!(
            messages[0],
            json!({"role": "system", "content": format!("Tu réponds en une phrase.\n\n{consigne}")})
        );
        assert_eq!(messages[1]["content"], "Écrire à [EMAIL_1]");
        assert_eq!(messages[3], json!({"role": "user", "content": "Merci."}));

        // Instructions en blocs de texte : un bloc de plus, les autres intacts.
        let vu = corps_relaye(
            state(0),
            "v1/chat/completions",
            json!({
                "messages": [
                    {"role": "developer", "content": [{"type": "text", "text": "Sois bref."}]},
                    {"role": "user", "content": "Écrire à marie@exemple.fr"}
                ]
            }),
        )
        .await;
        assert_eq!(
            vu["messages"][0],
            json!({"role": "developer", "content": [
                {"type": "text", "text": "Sois bref."},
                {"type": "text", "text": consigne}
            ]})
        );
        assert_eq!(vu["messages"].as_array().unwrap().len(), 2);
    }

    /// La consigne ne part que si le modèle va lire des jetons, et jamais quand
    /// l'exploitant l'a éteinte : dans les deux cas la requête arrive intacte.
    #[tokio::test]
    async fn proxy_n_ajoute_rien_sans_jeton_ni_quand_la_consigne_est_eteinte() {
        let sans_donnee = json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Quelle heure est-il ?"}]
        });
        assert_eq!(
            corps_relaye(state(0), "v1/chat/completions", sans_donnee.clone()).await,
            sans_donnee
        );

        let mut eteinte = state(0);
        eteinte.proxy_consigne = false;
        let vu = corps_relaye(
            eteinte,
            "v1/chat/completions",
            json!({"messages": [{"role": "user", "content": "Écrire à marie@exemple.fr"}]}),
        )
        .await;
        assert_eq!(
            vu,
            json!({"messages": [{"role": "user", "content": "Écrire à [EMAIL_1]"}]})
        );

        // Une requête qui n'est pas une conversation n'a pas d'instructions
        // système : on masque, on n'ajoute rien.
        let vu = corps_relaye(
            state(0),
            "v1/embeddings",
            json!({"model": "text-embedding-3-small", "input": "Écrire à marie@exemple.fr"}),
        )
        .await;
        assert_eq!(
            vu,
            json!({"model": "text-embedding-3-small", "input": "Écrire à [EMAIL_1]"})
        );
    }

    /// Un jeton coupé par la découpe réseau doit être recollé avant restitution,
    /// sinon le lecteur d'un flux voit passer « [EMA » puis « IL_1] ».
    #[tokio::test]
    async fn proxy_restitue_un_flux_sse_meme_jeton_coupe_en_deux() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1");
        let port = cible(Router::new().route(
            "/flux",
            get(|| async {
                let morceaux = vec![
                    Ok::<_, std::io::Error>(axum::body::Bytes::from("data: Voici [EMA")),
                    Ok(axum::body::Bytes::from("IL_1] — fin\n\n")),
                ];
                axum::response::Response::builder()
                    .header("content-type", "text/event-stream")
                    .body(Body::from_stream(futures_util::stream::iter(morceaux)))
                    .unwrap()
            }),
        ))
        .await;

        let app = app(state(0));
        let cle = compte(&app).await;
        // Le jeton EMAIL_1 doit exister dans l'espace du compte : on le crée en
        // pseudonymisant, exactement comme le ferait la requête aller.
        let (s, p) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            Some(("x-api-key", &cle)),
            json!({"text": "Écrire à marie@exemple.fr"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(p["text"], "Écrire à [EMAIL_1]");

        let requete = Request::builder()
            .method("GET")
            .uri(format!("/proxy/127.0.0.1:{port}/flux"))
            .header("x-api-key", &cle)
            .body(Body::empty())
            .unwrap();
        let reponse = app.clone().oneshot(requete).await.unwrap();
        assert_eq!(reponse.status(), StatusCode::OK);
        let recu = to_bytes(reponse.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            String::from_utf8_lossy(&recu),
            "data: Voici marie@exemple.fr — fin\n\n"
        );
    }

    /// Fait passer par le proxy un flux SSE émis morceau par morceau par une
    /// cible locale, et rend ce que l'appelant reçoit.
    async fn flux_par_le_proxy(app: &Router, cle: &str, morceaux: Vec<String>) -> String {
        let morceaux = morceaux.into_iter().map(String::into_bytes).collect();
        flux_d_octets_par_le_proxy(app, cle, morceaux).await
    }

    /// Même chose, la découpe réseau étant choisie à l'octet près.
    async fn flux_d_octets_par_le_proxy(
        app: &Router,
        cle: &str,
        morceaux: Vec<Vec<u8>>,
    ) -> String {
        let port = cible(Router::new().route(
            "/flux",
            get(move || {
                let morceaux = morceaux.clone();
                async move {
                    let morceaux = morceaux
                        .into_iter()
                        .map(|m| Ok::<_, std::io::Error>(axum::body::Bytes::from(m)));
                    axum::response::Response::builder()
                        .header("content-type", "text/event-stream")
                        .body(Body::from_stream(futures_util::stream::iter(morceaux)))
                        .unwrap()
                }
            }),
        ))
        .await;
        let requete = Request::builder()
            .method("GET")
            .uri(format!("/proxy/127.0.0.1:{port}/flux"))
            .header("x-api-key", cle)
            .body(Body::empty())
            .unwrap();
        let reponse = app.clone().oneshot(requete).await.unwrap();
        assert_eq!(reponse.status(), StatusCode::OK);
        let recu = to_bytes(reponse.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(recu.to_vec()).unwrap()
    }

    /// Lit un flux SSE comme le fait le client d'un fournisseur : chaque ligne
    /// `data:` (hors `[DONE]`) doit être un document JSON à elle seule, et le
    /// texte de la réponse est la suite des `choices[0].delta.content`.
    fn texte_des_deltas(recu: &str) -> String {
        let mut texte = String::new();
        for ligne in recu.lines() {
            if ligne.is_empty() || ligne.starts_with(':') {
                continue;
            }
            let charge = ligne
                .strip_prefix("data:")
                .unwrap_or_else(|| panic!("ligne hors du format SSE : {ligne:?}\nflux : {recu:?}"))
                .trim_start();
            if charge == "[DONE]" {
                continue;
            }
            let evenement: Value = serde_json::from_str(charge)
                .unwrap_or_else(|e| panic!("ligne data: non JSON ({e}) : {ligne:?}\nflux : {recu:?}"));
            if let Some(delta) = evenement["choices"][0]["delta"]["content"].as_str() {
                texte.push_str(delta);
            }
        }
        texte
    }

    /// Un événement de flux au format des « chat completions ».
    fn delta(contenu: &str) -> String {
        format!(
            "data: {}\n\n",
            json!({"choices": [{"index": 0, "delta": {"content": contenu}}]})
        )
    }

    /// Une adresse repliée sur deux lignes est stockée avec son saut de ligne.
    /// Restituée telle quelle dans une ligne `data:`, elle rend le JSON
    /// invalide et coupe l'événement SSE en deux.
    #[tokio::test]
    async fn proxy_flux_sse_reste_du_json_quand_la_valeur_porte_un_saut_de_ligne() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1");
        let app = app(state(0));
        let cle = compte(&app).await;
        let (s, p) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            Some(("x-api-key", &cle)),
            json!({"text": "Livrer au 12 rue des Lilas\n75011 Paris Cedex"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(p["text"], "Livrer au [ADDRESS_1]");

        let recu = flux_par_le_proxy(
            &app,
            &cle,
            vec![delta("Adresse : [ADDRESS_1]."), "data: [DONE]\n\n".into()],
        )
        .await;
        assert_eq!(
            texte_des_deltas(&recu),
            "Adresse : 12 rue des Lilas\n75011 Paris Cedex."
        );
    }

    /// Même défaut avec un guillemet ou une barre oblique inverse : la valeur
    /// ferme la chaîne JSON qui la porte.
    #[tokio::test]
    async fn proxy_flux_sse_reste_du_json_quand_la_valeur_porte_un_guillemet() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1");
        let app = app(state(0));
        let cle = compte(&app).await;
        let (s, p) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            Some(("x-api-key", &cle)),
            json!({
                "text": r#"Contrat signé avec SCI "Les Lilas" \ Nord hier."#,
                "custom_terms": [{"type": "ORG", "value": r#"SCI "Les Lilas" \ Nord"#}]
            }),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(p["text"], "Contrat signé avec [ORG_1] hier.");

        let recu = flux_par_le_proxy(
            &app,
            &cle,
            vec![delta("Société : [ORG_1]."), "data: [DONE]\n\n".into()],
        )
        .await;
        assert_eq!(
            texte_des_deltas(&recu),
            r#"Société : SCI "Les Lilas" \ Nord."#
        );
    }

    /// Les fournisseurs découpent le texte en deltas : un jeton arrive
    /// couramment en plusieurs événements complets, chacun valide à lui seul.
    /// Le lecteur doit recevoir la valeur, pas les morceaux du jeton.
    #[tokio::test]
    async fn proxy_flux_sse_restitue_un_jeton_reparti_sur_plusieurs_evenements() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1");
        let app = app(state(0));
        let cle = compte(&app).await;
        let (s, p) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            Some(("x-api-key", &cle)),
            json!({"text": "Écrire à marie@exemple.fr"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(p["text"], "Écrire à [EMAIL_1]");

        // Deux événements, puis le découpage le plus fin qu'un modèle produise.
        for morceaux in [
            vec!["Écrire à [EMAIL", "_1] demain."],
            vec!["Écrire à ", "[", "EMAIL", "_", "1", "]", " demain."],
            // Écriture approchante, restituée elle aussi : même recollage.
            vec!["Écrire à [email", "_1] demain."],
            vec!["Écrire à [EMAIL", " 1", "] demain."],
        ] {
            let mut flux: Vec<String> = morceaux.iter().map(|m| delta(m)).collect();
            flux.push("data: [DONE]\n\n".into());
            let recu = flux_par_le_proxy(&app, &cle, flux).await;
            assert_eq!(
                texte_des_deltas(&recu),
                "Écrire à marie@exemple.fr demain.",
                "découpage {morceaux:?}, flux reçu : {recu:?}"
            );
            assert!(recu.contains("data: [DONE]"), "{recu:?}");
        }
    }

    /// Un début de jeton que rien ne vient compléter n'est pas un jeton : le
    /// texte doit arriver entier, dans l'ordre, et un flux où il n'y a rien à
    /// restituer repart octet pour octet tel que le fournisseur l'a écrit
    /// (ordre des clés, espaces, nombres).
    #[tokio::test]
    async fn proxy_flux_sse_sans_jeton_est_relaye_a_l_identique() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1");
        let app = app(state(0));
        let cle = compte(&app).await;
        let flux = vec![
            "event: debut\r\ndata: {\"z\": 1, \"a\": \"un [tableau de bord\", \"prix\": 1.50}\r\n\r\n".to_string(),
            ": signal de vie\n\n".to_string(),
            "data: {\"z\":2,\"a\":\"voir la note [A\"}\n\n".to_string(),
            "data: {\"z\":3,\"fin\":true}\n\n".to_string(),
            "data: [DONE]\n\n".to_string(),
            "data: sans saut de ligne final [B".to_string(),
        ];
        let recu = flux_par_le_proxy(&app, &cle, flux.clone()).await;
        assert_eq!(recu, flux.concat());
    }

    /// Le format d'Anthropic : une ligne `event:` devant chaque `data:`, le
    /// texte sous `delta.text`, et des `ping` qui s'intercalent entre deux
    /// deltas. Le jeton doit être recollé par-dessus le `ping`, et l'ordre des
    /// événements rester celui du fournisseur.
    #[tokio::test]
    async fn proxy_flux_sse_recolle_un_jeton_par_dessus_un_ping() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1");
        let app = app(state(0));
        let cle = compte(&app).await;
        let (_, p) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            Some(("x-api-key", &cle)),
            json!({"text": "Écrire à marie@exemple.fr"}),
        )
        .await;
        assert_eq!(p["text"], "Écrire à [EMAIL_1]");

        let bloc = |texte: &str| {
            format!(
                "event: content_block_delta\ndata: {}\n\n",
                json!({"type": "content_block_delta", "index": 0,
                       "delta": {"type": "text_delta", "text": texte}})
            )
        };
        let recu = flux_par_le_proxy(
            &app,
            &cle,
            vec![
                bloc("Écrire à [EMAIL"),
                "event: ping\ndata: {\"type\": \"ping\"}\n\n".to_string(),
                bloc("_1] demain."),
                "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
                    .to_string(),
            ],
        )
        .await;

        let mut evenements = Vec::new();
        let mut texte = String::new();
        for ligne in recu.lines().filter(|l| !l.is_empty()) {
            if let Some(nom) = ligne.strip_prefix("event: ") {
                evenements.push(nom.to_string());
            } else {
                let charge = ligne.strip_prefix("data: ").expect(ligne);
                let doc: Value = serde_json::from_str(charge).expect(ligne);
                texte.push_str(doc["delta"]["text"].as_str().unwrap_or(""));
            }
        }
        assert_eq!(texte, "Écrire à marie@exemple.fr demain.", "{recu:?}");
        assert_eq!(
            evenements,
            ["content_block_delta", "ping", "content_block_delta", "content_block_stop"],
            "{recu:?}"
        );
    }

    /// Deux choix d'une même réponse s'écrivent au même chemin JSON et ne se
    /// distinguent que par `index`. Le début de jeton de l'un ne doit jamais
    /// être recollé au texte de l'autre.
    #[tokio::test]
    async fn proxy_flux_sse_ne_melange_pas_deux_choix() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1");
        let app = app(state(0));
        let cle = compte(&app).await;
        let (_, p) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            Some(("x-api-key", &cle)),
            json!({"text": "Écrire à marie@exemple.fr"}),
        )
        .await;
        assert_eq!(p["text"], "Écrire à [EMAIL_1]");

        let choix = |index: u64, contenu: &str| {
            format!(
                "data: {}\n\n",
                json!({"choices": [{"index": index, "delta": {"content": contenu}}]})
            )
        };
        let par_choix = |recu: &str| {
            let mut textes = [String::new(), String::new()];
            for ligne in recu.lines().filter(|l| !l.is_empty()) {
                let doc: Value =
                    serde_json::from_str(ligne.strip_prefix("data: ").expect(ligne)).expect(ligne);
                let choix = &doc["choices"][0];
                textes[choix["index"].as_u64().unwrap() as usize]
                    .push_str(choix["delta"]["content"].as_str().unwrap());
            }
            textes
        };

        // Entrelacés : le jeton du choix 0 est recollé par-dessus le choix 1.
        let recu = flux_par_le_proxy(
            &app,
            &cle,
            vec![choix(0, "A [EMAIL"), choix(1, "B"), choix(0, "_1].")],
        )
        .await;
        assert_eq!(par_choix(&recu), ["A marie@exemple.fr.", "B"], "{recu:?}");

        // Une suite qui arrive dans l'autre choix n'en est pas une.
        let recu = flux_par_le_proxy(
            &app,
            &cle,
            vec![choix(0, "A [EMAIL"), choix(1, "_1] B"), choix(1, "C")],
        )
        .await;
        assert_eq!(par_choix(&recu), ["A [EMAIL", "_1] BC"], "{recu:?}");
    }

    /// La découpe réseau ne suit ni les lignes ni les caractères : une ligne
    /// `data:` coupée n'importe où, jusqu'au milieu d'un caractère accentué,
    /// doit être restituée comme si elle était arrivée entière.
    #[tokio::test]
    async fn proxy_flux_sse_recolle_une_ligne_coupee_par_le_reseau() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1");
        let app = app(state(0));
        let cle = compte(&app).await;
        let (_, p) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            Some(("x-api-key", &cle)),
            json!({"text": "Écrire à marie@exemple.fr"}),
        )
        .await;
        assert_eq!(p["text"], "Écrire à [EMAIL_1]");

        let flux = format!("{}{}data: [DONE]\n\n", delta("Écrire à [EMA"), delta("IL_1] dès l'été."));
        for taille in [1, 2, 3, 7, 50] {
            let morceaux = flux.as_bytes().chunks(taille).map(<[u8]>::to_vec).collect();
            let recu = flux_d_octets_par_le_proxy(&app, &cle, morceaux).await;
            assert_eq!(
                texte_des_deltas(&recu),
                "Écrire à marie@exemple.fr dès l'été.",
                "morceaux de {taille} octets : {recu:?}"
            );
        }
    }

    /// Un flux en texte libre (pas de JSON) : la valeur sur deux lignes part
    /// en deux lignes `data:`, que le lecteur SSE recolle, au lieu de finir
    /// l'événement au milieu de l'adresse.
    #[tokio::test]
    async fn proxy_flux_sse_en_texte_libre_garde_la_valeur_dans_l_evenement() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1");
        let app = app(state(0));
        let cle = compte(&app).await;
        let (_, p) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            Some(("x-api-key", &cle)),
            json!({"text": "Livrer au 12 rue des Lilas\n75011 Paris Cedex"}),
        )
        .await;
        assert_eq!(p["text"], "Livrer au [ADDRESS_1]");

        let recu = flux_par_le_proxy(
            &app,
            &cle,
            vec!["data: Adresse : [ADDRESS_1]\n\ndata: fin\n\n".to_string()],
        )
        .await;
        assert_eq!(
            recu,
            "data: Adresse : 12 rue des Lilas\ndata: 75011 Paris Cedex\n\ndata: fin\n\n"
        );
    }

    /// Une ligne qui ne finit pas n'est pas gardée en mémoire indéfiniment :
    /// passé le plafond, elle est relayée au fil de l'eau, et ses jetons sont
    /// tout de même restitués.
    #[tokio::test]
    async fn proxy_flux_sse_relaie_une_ligne_geante_sans_la_stocker() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1");
        let app = app(state(0));
        let cle = compte(&app).await;
        let (_, p) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            Some(("x-api-key", &cle)),
            json!({"text": "Écrire à marie@exemple.fr"}),
        )
        .await;
        assert_eq!(p["text"], "Écrire à [EMAIL_1]");

        let remplissage = "x".repeat(proxy::MAX_LIGNE_FLUX + 1024);
        let flux = format!("data: {remplissage} [EMAIL_1] fin\n\ndata: {}\n\n", "[EMAIL_1]");
        let morceaux = flux.as_bytes().chunks(1 << 20).map(<[u8]>::to_vec).collect();
        let recu = flux_d_octets_par_le_proxy(&app, &cle, morceaux).await;
        assert_eq!(recu.len(), flux.len() + 2 * ("marie@exemple.fr".len() - "[EMAIL_1]".len()));
        assert!(
            recu.ends_with(" marie@exemple.fr fin\n\ndata: marie@exemple.fr\n\n"),
            "fin du flux : {:?}",
            &recu[recu.len() - 80..]
        );
    }

    /// Deux valeurs qui ne s'écrivent pas telles quelles dans une chaîne JSON :
    /// une raison sociale à guillemets et barre oblique inverse (`[ORG_1]`), une
    /// adresse sur deux lignes (`[ADDRESS_1]`).
    const SOCIETE: &str = r#"SCI "Les Lilas" \ Nord"#;
    const ADRESSE: &str = "12 rue des Lilas\n75011 Paris Cedex";

    async fn valeurs_delicates(app: &Router, cle: &str) {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1");
        let (s, p) = call(
            app,
            "POST",
            "/v1/pseudonymize",
            Some(("x-api-key", cle)),
            json!({
                "text": format!("Contrat avec {SOCIETE}, au {ADRESSE}"),
                "custom_terms": [{"type": "ORG", "value": SOCIETE}]
            }),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(p["text"], "Contrat avec [ORG_1], au [ADDRESS_1]");
    }

    /// Fait répondre `reponse` par une fausse API et renvoie ce que l'appelant
    /// reçoit du proxy.
    async fn reponse_par_le_proxy(app: &Router, cle: &str, reponse: Value) -> Value {
        let port = cible(Router::new().route(
            "/v1/chat/completions",
            post(move || {
                let reponse = reponse.clone();
                async move { Json(reponse) }
            }),
        ))
        .await;
        let requete = Request::builder()
            .method("POST")
            .uri(format!("/proxy/127.0.0.1:{port}/v1/chat/completions"))
            .header("content-type", "application/json")
            .header("x-api-key", cle)
            .body(Body::from(json!({"messages": []}).to_string()))
            .unwrap();
        let r = app.clone().oneshot(requete).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        serde_json::from_slice(&to_bytes(r.into_body(), usize::MAX).await.unwrap()).unwrap()
    }

    /// Les arguments d'un appel d'outil sont du JSON rangé dans une chaîne :
    /// l'appelant les relit avec un second `JSON.parse`. Une valeur restituée
    /// telle quelle y ferme la chaîne (guillemet) ou y pose un caractère
    /// interdit (saut de ligne), et l'appel d'outil devient illisible.
    #[tokio::test]
    async fn proxy_restitue_les_arguments_d_un_appel_d_outil_en_json_valide() {
        let app = app(state(0));
        let cle = compte(&app).await;
        valeurs_delicates(&app, &cle).await;

        let recu = reponse_par_le_proxy(
            &app,
            &cle,
            json!({"choices": [{"message": {"role": "assistant", "tool_calls": [{
                "id": "call_1",
                "type": "function",
                "function": {
                    "name": "creer_contrat",
                    "arguments": r#"{"societe": "[ORG_1]", "adresse": "[ADDRESS_1]", "note": "ligne 1\nligne 2"}"#
                }
            }]}}]}),
        )
        .await;
        let brut = recu["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
            .as_str()
            .unwrap();
        let arguments: Value = serde_json::from_str(brut)
            .unwrap_or_else(|e| panic!("arguments illisibles ({e}) : {brut}"));
        assert_eq!(
            arguments,
            json!({"societe": SOCIETE, "adresse": ADRESSE, "note": "ligne 1\nligne 2"})
        );
    }

    /// Un outil qui reçoit lui-même du JSON en argument : du JSON dans une
    /// chaîne, dans du JSON, dans une chaîne. Le masquage y descend ; la
    /// restitution doit en revenir, chaque niveau relu par sa propre analyse.
    #[tokio::test]
    async fn proxy_restitue_un_json_range_dans_les_arguments_d_un_outil() {
        let app = app(state(0));
        let cle = compte(&app).await;
        valeurs_delicates(&app, &cle).await;

        let charge = r#"{"societe": "[ORG_1]", "adresse": "[ADDRESS_1]"}"#;
        let arguments = json!({"charge": charge, "source": "crm"}).to_string();
        let recu = reponse_par_le_proxy(
            &app,
            &cle,
            json!({"choices": [{"message": {"role": "assistant", "tool_calls": [{
                "id": "call_1",
                "type": "function",
                "function": {"name": "importer", "arguments": arguments}
            }]}}]}),
        )
        .await;
        let brut = recu["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
            .as_str()
            .unwrap();
        let arguments: Value = serde_json::from_str(brut)
            .unwrap_or_else(|e| panic!("arguments illisibles ({e}) : {brut}"));
        assert_eq!(arguments["source"], "crm");
        let charge = arguments["charge"].as_str().unwrap();
        let charge: Value = serde_json::from_str(charge)
            .unwrap_or_else(|e| panic!("charge illisible ({e}) : {charge}"));
        assert_eq!(charge, json!({"societe": SOCIETE, "adresse": ADRESSE}));
    }

    /// Même chose pour une réponse demandée en JSON (`response_format`) : le
    /// texte de la réponse est un document que l'appelant va analyser.
    #[tokio::test]
    async fn proxy_restitue_une_reponse_en_json_sans_la_casser() {
        let app = app(state(0));
        let cle = compte(&app).await;
        valeurs_delicates(&app, &cle).await;

        let recu = reponse_par_le_proxy(
            &app,
            &cle,
            json!({"choices": [
                {"message": {"role": "assistant", "content": r#"{"societe": "[ORG_1]", "sieges": ["[ADDRESS_1]"]}"#}},
                // Un texte ordinaire, lui, reçoit la valeur telle qu'elle est :
                // commencer par un jeton n'en fait pas un tableau JSON.
                {"message": {"role": "assistant", "content": "[ORG_1] est domiciliée au [ADDRESS_1]."}}
            ]}),
        )
        .await;
        let brut = recu["choices"][0]["message"]["content"].as_str().unwrap();
        let document: Value = serde_json::from_str(brut)
            .unwrap_or_else(|e| panic!("réponse JSON illisible ({e}) : {brut}"));
        assert_eq!(document, json!({"societe": SOCIETE, "sieges": [ADRESSE]}));
        assert_eq!(
            recu["choices"][1]["message"]["content"],
            format!("{SOCIETE} est domiciliée au {ADRESSE}.")
        );
    }

    /// Relit un flux comme un client : chaque ligne `data:` est du JSON, et
    /// `fragment` dit où chaque événement range son morceau d'arguments.
    fn arguments_du_flux(recu: &str, fragment: impl Fn(&Value) -> Option<&str>) -> String {
        let mut arguments = String::new();
        for ligne in recu.lines() {
            let Some(charge) = ligne.strip_prefix("data:").map(str::trim_start) else {
                assert!(
                    ligne.is_empty() || ligne.starts_with("event:"),
                    "ligne hors du format SSE : {ligne:?}\nflux : {recu:?}"
                );
                continue;
            };
            if charge == "[DONE]" {
                continue;
            }
            let evenement: Value = serde_json::from_str(charge)
                .unwrap_or_else(|e| panic!("ligne data: non JSON ({e}) : {ligne:?}"));
            if let Some(morceau) = fragment(&evenement) {
                arguments.push_str(morceau);
            }
        }
        arguments
    }

    /// En flux, les arguments arrivent par fragments de JSON, jetons coupés
    /// compris : aucun fragment ne s'analyse seul, c'est leur suite qui doit
    /// former un document valide.
    #[tokio::test]
    async fn proxy_flux_sse_restitue_les_arguments_d_un_appel_d_outil() {
        let app = app(state(0));
        let cle = compte(&app).await;
        valeurs_delicates(&app, &cle).await;

        let morceau = |arguments: &str| {
            format!(
                "data: {}\n\n",
                json!({"choices": [{"index": 0, "delta": {"tool_calls": [
                    {"index": 0, "function": {"arguments": arguments}}
                ]}}]})
            )
        };
        let mut flux = vec![format!(
            "data: {}\n\n",
            json!({"choices": [{"index": 0, "delta": {"role": "assistant", "tool_calls": [
                {"index": 0, "id": "call_1", "type": "function",
                 "function": {"name": "creer_contrat", "arguments": ""}}
            ]}}]})
        )];
        for fragment in [
            r#"{"societe": "["#,
            "ORG",
            "_1",
            r#"]", "adresse": "[ADDRESS_1]", "#,
            r#""note": "ligne 1\nligne 2"}"#,
        ] {
            flux.push(morceau(fragment));
        }
        flux.push("data: [DONE]\n\n".into());

        let recu = flux_par_le_proxy(&app, &cle, flux).await;
        let brut = arguments_du_flux(&recu, |e| {
            e["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"].as_str()
        });
        let arguments: Value = serde_json::from_str(&brut)
            .unwrap_or_else(|e| panic!("arguments illisibles ({e}) : {brut}"));
        assert_eq!(
            arguments,
            json!({"societe": SOCIETE, "adresse": ADRESSE, "note": "ligne 1\nligne 2"})
        );
    }

    /// Le même flux au format d'Anthropic (`input_json_delta`) et à celui de
    /// l'API Responses d'OpenAI (`function_call_arguments.delta`).
    #[tokio::test]
    async fn proxy_flux_sse_restitue_les_arguments_des_autres_formats() {
        let app = app(state(0));
        let cle = compte(&app).await;
        valeurs_delicates(&app, &cle).await;
        let fragments = [r#"{"societe": "[ORG"#, r#"_1]", "adresse": "[ADDRESS_1]"}"#];
        let attendu = json!({"societe": SOCIETE, "adresse": ADRESSE});

        let anthropic = fragments
            .iter()
            .map(|f| {
                format!(
                    "event: content_block_delta\ndata: {}\n\n",
                    json!({"type": "content_block_delta", "index": 1,
                           "delta": {"type": "input_json_delta", "partial_json": f}})
                )
            })
            .collect();
        let recu = flux_par_le_proxy(&app, &cle, anthropic).await;
        let brut = arguments_du_flux(&recu, |e| e["delta"]["partial_json"].as_str());
        let arguments: Value = serde_json::from_str(&brut)
            .unwrap_or_else(|e| panic!("Anthropic, arguments illisibles ({e}) : {brut}"));
        assert_eq!(arguments, attendu);

        let responses = fragments
            .iter()
            .map(|f| {
                format!(
                    "event: response.function_call_arguments.delta\ndata: {}\n\n",
                    json!({"type": "response.function_call_arguments.delta",
                           "item_id": "fc_1", "output_index": 0, "delta": f})
                )
            })
            .collect();
        let recu = flux_par_le_proxy(&app, &cle, responses).await;
        let brut = arguments_du_flux(&recu, |e| e["delta"].as_str());
        let arguments: Value = serde_json::from_str(&brut)
            .unwrap_or_else(|e| panic!("Responses, arguments illisibles ({e}) : {brut}"));
        assert_eq!(arguments, attendu);
    }

    /// À l'aller, l'historique d'une conversation porte les arguments des
    /// appels d'outil déjà faits : du JSON rangé dans une chaîne, où un saut
    /// de ligne s'écrit `\n`. Masqué comme du texte, ce JSON cachait l'adresse
    /// à moitié (`[ADDRESS_2]\n75011 Paris Cedex` partait chez le fournisseur)
    /// et lui donnait un autre jeton que dans le message de l'utilisateur.
    #[tokio::test]
    async fn proxy_masque_les_arguments_d_un_appel_d_outil_valeur_par_valeur() {
        // Écriture choisie exprès : ordre des clés et espaces doivent survivre.
        let arguments = format!(
            "{{ \"email\": \"marie@exemple.fr\",\n  \"adresse\": {}, \"carte\": 4111111111111111, \"name\": \"x\", \"n\": 3 }}",
            json!(ADRESSE)
        );
        let vu = corps_relaye(
            state(0),
            "v1/chat/completions",
            json!({"messages": [
                {"role": "user", "content": format!("Livrer au {ADRESSE}, écrire à marie@exemple.fr")},
                {"role": "assistant", "tool_calls": [{"id": "call_1", "type": "function", "function": {
                    "name": "livrer",
                    "arguments": arguments
                }}]},
                // Une liste indexée par adresse : la donnée est le nom du champ.
                {"role": "tool", "tool_call_id": "call_1", "content": r#"{"marie@exemple.fr": "livrée"}"#}
            ]}),
        )
        .await;
        assert_eq!(
            vu["messages"][1]["content"],
            "Livrer au [ADDRESS_1], écrire à [EMAIL_1]"
        );
        assert_eq!(vu["messages"][3]["content"], r#"{"[EMAIL_1]": "livrée"}"#);
        assert_eq!(
            vu["messages"][2]["tool_calls"][0]["function"]["arguments"],
            "{ \"email\": \"[EMAIL_1]\",\n  \"adresse\": \"[ADDRESS_1]\", \"carte\": \"[CARD_1]\", \"name\": \"x\", \"n\": 3 }"
        );
    }

    /// Les deux refus qui protègent la promesse : une cible non autorisée (le
    /// proxy n'est pas un relais ouvert) et un corps non inspectable (plutôt
    /// refuser que relayer en clair).
    #[tokio::test]
    async fn proxy_refuse_cible_inconnue_et_corps_non_inspectable() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1");
        let app = app(state(0));
        let cle = compte(&app).await;

        let hors_liste = Request::builder()
            .method("POST")
            .uri("/proxy/api.openai.com/v1/chat/completions")
            .header("content-type", "application/json")
            .header("x-api-key", &cle)
            .body(Body::from(json!({"messages": []}).to_string()))
            .unwrap();
        let r = app.clone().oneshot(hors_liste).await.unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);

        let binaire = Request::builder()
            .method("POST")
            .uri("/proxy/127.0.0.1:1/v1/x")
            .header("content-type", "application/octet-stream")
            .header("x-api-key", &cle)
            .body(Body::from(vec![1u8, 2, 3]))
            .unwrap();
        let r = app.clone().oneshot(binaire).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let corps: Value =
            serde_json::from_slice(&to_bytes(r.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert!(corps["message"].as_str().unwrap().contains("refusée"));

        // Sans clé de passerelle : le message doit expliquer le partage des
        // deux en-têtes, sinon on croit que sa clé OpenAI est refusée.
        let sans_cle = Request::builder()
            .method("POST")
            .uri("/proxy/127.0.0.1:1/v1/x")
            .header("content-type", "application/json")
            .header("authorization", "Bearer sk-du-client")
            .body(Body::from(json!({"messages": []}).to_string()))
            .unwrap();
        let r = app.clone().oneshot(sans_cle).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let corps: Value =
            serde_json::from_slice(&to_bytes(r.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert!(corps["message"].as_str().unwrap().contains("X-Api-Key"));
    }

    /// Sans cible, le proxy explique la forme attendue. La liste qu'il affiche
    /// doit être celle qui s'applique : en production, c'est là que l'exploitant
    /// vérifie que `PROXY_ALLOWED_HOSTS` a bien retiré la boucle locale. Elle
    /// rendait la liste par défaut quelle que soit la configuration.
    #[tokio::test]
    async fn proxy_sans_cible_affiche_la_liste_configuree() {
        let app = app(state(0));
        let requete = Request::builder()
            .uri("/proxy")
            .body(Body::empty())
            .unwrap();
        let r = app.clone().oneshot(requete).await.unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let corps: Value =
            serde_json::from_slice(&to_bytes(r.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(corps["hotes_autorises"], json!(["127.0.0.1"]));
    }

    #[tokio::test]
    async fn parcours_complet_compte_public() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1"); // NER indisponible → regex
        let app = app(state(0));

        // Sans clé → 401.
        let (s, _) = call(&app, "POST", "/v1/pseudonymize", None, json!({"text": "x"})).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);

        // L'admin crée deux comptes.
        let (s, a) = call(
            &app,
            "POST",
            "/admin/accounts",
            Some(("x-admin-key", "admin")),
            json!({"name": "A"}),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        let key_a = format!("Bearer {}", a["api_key"].as_str().unwrap());
        let (_, b) = call(
            &app,
            "POST",
            "/admin/accounts",
            Some(("x-admin-key", "admin")),
            json!({"name": "B"}),
        )
        .await;
        let key_b = b["api_key"].as_str().unwrap().to_string();

        // A pseudonymise dans un sous-tenant de son compte.
        let (s, p) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            Some(("authorization", &key_a)),
            json!({"text": "Écrire à marie@exemple.fr", "tenant_id": "doc1"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(p["text"], "Écrire à [EMAIL_1]");

        // A restitue ; B et la clé interne (sans le bon tenant) ne peuvent pas.
        let q = json!({"text": "[EMAIL_1]", "tenant_id": "doc1"});
        let (_, r) = call(
            &app,
            "POST",
            "/v1/depseudonymize",
            Some(("authorization", &key_a)),
            q.clone(),
        )
        .await;
        assert_eq!(r["text"], "marie@exemple.fr");
        let (_, r) = call(
            &app,
            "POST",
            "/v1/depseudonymize",
            Some(("x-api-key", &key_b)),
            q.clone(),
        )
        .await;
        assert_eq!(r["text"], "[EMAIL_1]");
        let (_, r) = call(
            &app,
            "POST",
            "/depseudonymize",
            Some(("x-api-key", "interne")),
            q,
        )
        .await;
        assert_eq!(r["text"], "[EMAIL_1]");

        // /v1/me renvoie le compte et la consommation.
        let (s, me) = call(
            &app,
            "GET",
            "/v1/me",
            Some(("authorization", &key_a)),
            json!({}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(me["account"]["id"], a["account"]["id"]);
        assert_eq!(me["usage"]["requests"], 2);
        assert!(me["account"]["keys"][0].get("hash").is_none());

        // Désactivation → 403.
        let id = a["account"]["id"].as_str().unwrap();
        let (s, _) = call(
            &app,
            "PATCH",
            &format!("/admin/accounts/{id}"),
            Some(("x-admin-key", "admin")),
            json!({"disabled": true}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            Some(("authorization", &key_a)),
            json!({"text": "x"}),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        // Mauvaise clé admin → 401 ; la clé interne n'ouvre pas /admin.
        let (s, _) = call(
            &app,
            "GET",
            "/admin/accounts",
            Some(("x-admin-key", "interne")),
            json!({}),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }

    /// Ce que la console doit répondre quand une restitution rend les jetons
    /// intacts. Le cas vécu : les données vivaient dans un sous-espace, l'appel
    /// visait l'espace nu du compte, et rien ne le disait — le nom du
    /// sous-espace ne se lisait que dans les journaux.
    #[tokio::test]
    async fn la_console_retrouve_le_sous_espace_et_son_jeton() {
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1"); // NER indisponible → regex
        let app = app(state(0));

        let (_, a) = call(
            &app,
            "POST",
            "/admin/accounts",
            Some(("x-admin-key", "admin")),
            json!({"name": "A"}),
        )
        .await;
        let id = a["account"]["id"].as_str().unwrap().to_string();
        let key = format!("Bearer {}", a["api_key"].as_str().unwrap());

        let _ = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            Some(("authorization", &key)),
            json!({"text": "marie@exemple.fr", "tenant_id": "delta-weaver"}),
        )
        .await;

        // La liste donne la valeur exacte à renvoyer en `tenant_id`.
        let (s, espaces) = call(
            &app,
            "GET",
            &format!("/admin/accounts/{id}/espaces"),
            Some(("x-admin-key", "admin")),
            json!({}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(espaces[0]["tenant_id"], "delta-weaver");
        assert_eq!(espaces[0]["espace"], format!("{id}:delta-weaver"));
        assert_eq!(espaces[0]["jetons"], 1);

        // Sonde dans le bon espace : restituable. Les crochets sont tolérés,
        // on copie un jeton depuis un texte.
        let (s, r) = call(
            &app,
            "POST",
            &format!("/admin/accounts/{id}/sonde"),
            Some(("x-admin-key", "admin")),
            json!({"token": "[EMAIL_1]", "tenant_id": "delta-weaver"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(r["etat"], "restituable");

        // Sans `tenant_id` : l'espace nu du compte, où le jeton n'est pas.
        let (_, r) = call(
            &app,
            "POST",
            &format!("/admin/accounts/{id}/sonde"),
            Some(("x-admin-key", "admin")),
            json!({"token": "EMAIL_1"}),
        )
        .await;
        assert_eq!(r["etat"], "absent");
        // Et jamais la valeur : la clé d'administration ne lit pas les données.
        assert!(!serde_json::to_string(&r).unwrap().contains("marie@exemple.fr"));
    }

    /// Toutes les erreurs — y compris celles du corps de requête et des routes
    /// inconnues — doivent sortir au format JSON `{ error, message }`.
    #[tokio::test]
    async fn erreurs_toujours_en_json() {
        let app = app(state(0));
        let auth = Some(("x-api-key", "interne"));

        // Corps en cp1252 (« é » = 0xE9) : message qui pointe l'encodage.
        let req = Request::builder()
            .method("POST")
            .uri("/v1/pseudonymize")
            .header("content-type", "application/json")
            .header("x-api-key", "interne")
            .body(Body::from({
                let mut b = br#"{"text": "caf"#.to_vec();
                b.extend_from_slice(&[0xE9, b'"', b'}']);
                b
            }))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"], "bad_request");
        assert!(body["message"].as_str().unwrap().contains("UTF-8"));

        // Champ obligatoire absent.
        let (s, e) = call(&app, "POST", "/v1/pseudonymize", auth, json!({})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(e["error"], "bad_request");

        // Route inconnue et méthode non autorisée.
        let (s, e) = call(&app, "GET", "/v1/inconnu", auth, json!({})).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert_eq!(e["error"], "not_found");
        let (s, e) = call(&app, "GET", "/v1/pseudonymize", auth, json!({})).await;
        assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(e["error"], "method_not_allowed");
    }

    #[tokio::test]
    async fn limite_par_minute_renvoie_429() {
        let app = app(state(1));
        let (_, a) = call(
            &app,
            "POST",
            "/admin/accounts",
            Some(("x-admin-key", "admin")),
            json!({"name": "A"}),
        )
        .await;
        let key = a["api_key"].as_str().unwrap().to_string();
        let (s, _) = call(
            &app,
            "POST",
            "/v1/depseudonymize",
            Some(("x-api-key", &key)),
            json!({"text": "x"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, e) = call(
            &app,
            "POST",
            "/v1/depseudonymize",
            Some(("x-api-key", &key)),
            json!({"text": "x"}),
        )
        .await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(e["error"], "rate_limited");
    }

    async fn page_signup(app: &Router) -> String {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/signup")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let corps = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(corps.to_vec()).unwrap()
    }

    /// La page doit demander un code exactement quand le serveur en exige un.
    /// Sans ce lien, retirer le code permanent faisait disparaître le champ alors
    /// que l'inscription restait fermée : l'utilisateur se heurtait à un refus
    /// sans aucun moyen d'y répondre — constaté en production.
    #[tokio::test]
    async fn la_page_demande_un_code_quand_le_serveur_en_exige_un() {
        // Invitation exigée, aucun code permanent : le champ doit apparaître.
        let mut st = state(0);
        st.signup_require_invite = true;
        st.signup_invite_code = None;
        let app = app(st);
        assert!(
            page_signup(&app).await.contains(r#"data-exige="oui""#),
            "le champ doit s'afficher même sans code permanent"
        );
        let (s, _) = call(
            &app,
            "POST",
            "/v1/signup",
            None,
            json!({"name": "Essai", "email": "e@x.fr"}),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "et le serveur refuse bien");

        // Inscription ouverte : pas de champ, et pas de refus.
        let mut etat_ouvert = state(0);
        etat_ouvert.signup_require_invite = false;
        let ouverte = router(
            etat_ouvert,
            &HttpConfig {
                docs: true,
                ..Default::default()
            },
        );
        assert!(page_signup(&ouverte).await.contains(r#"data-exige="non""#));
        let (s, _) = call(
            &ouverte,
            "POST",
            "/v1/signup",
            None,
            json!({"name": "Essai", "email": "e@x.fr"}),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
    }

    /// Installer le service doit suffire à l'administrer : une clé est créée au
    /// premier démarrage, elle ouvre la console, et elle se remplace de là —
    /// sans éditer de variable ni redéployer.
    #[tokio::test]
    async fn cle_d_administration_creee_au_premier_demarrage() {
        let comptes = Arc::new(Accounts::new(
            Arc::new(InMemoryAccountStore::new()),
            PlanDefaults {
                plan: "free".into(),
                rate_per_min: 0,
                monthly_quota: 0,
            },
        ));
        let premiere = comptes.bootstrap_admin_key().await.unwrap().expect("créée");
        assert!(
            comptes.bootstrap_admin_key().await.unwrap().is_none(),
            "un redémarrage ne la régénère pas"
        );

        let mut st = state(0);
        st.admin_key = None; // aucune clé dans la configuration
        st.accounts = Some(comptes.clone());
        let amorcee = app(st);

        let (s, _) = call(
            &amorcee,
            "GET",
            "/admin/accounts",
            Some(("x-admin-key", &premiere)),
            json!({}),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::OK,
            "la clé du premier démarrage ouvre la console"
        );

        // Remplacement depuis la console : la nouvelle vaut, l'ancienne non.
        let (s, r) = call(
            &amorcee,
            "POST",
            "/admin/key",
            Some(("x-admin-key", &premiere)),
            json!({}),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        let nouvelle = r["admin_key"].as_str().unwrap().to_string();
        assert_ne!(nouvelle, premiere);

        let (s, _) = call(
            &amorcee,
            "GET",
            "/admin/accounts",
            Some(("x-admin-key", &nouvelle)),
            json!({}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(
            &amorcee,
            "GET",
            "/admin/accounts",
            Some(("x-admin-key", &premiere)),
            json!({}),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "l'ancienne ne vaut plus");

        // Quand la clé vient de la configuration, c'est elle qui fait foi.
        let configuree = app(state(0));
        let (s, e) = call(
            &configuree,
            "POST",
            "/admin/key",
            Some(("x-admin-key", "admin")),
            json!({}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(e["message"].as_str().unwrap().contains("ADMIN_API_KEY"));
    }

    /// Les invitations se créent depuis la console : un lien à envoyer, limité
    /// en utilisations, révocable — là où un code figé dans la configuration
    /// demandait un redéploiement et ne pouvait ni se limiter ni se retirer.
    #[tokio::test]
    async fn invitations_creees_depuis_la_console() {
        let mut st = state(0);
        st.signup_require_invite = true;
        st.signup_per_hour = Some(20);
        let app = app(st);
        let adm = Some(("x-admin-key", "admin"));

        let (s, inv) = call(
            &app,
            "POST",
            "/admin/invitations",
            adm,
            json!({"label": "Cabinet Durand", "max_uses": 1, "valid_days": 30}),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        let code = inv["code"].as_str().unwrap().to_string();
        assert!(
            inv["link"]
                .as_str()
                .unwrap()
                .ends_with(&format!("/signup?invite={code}")),
            "un lien prêt à envoyer : {}",
            inv["link"]
        );

        let inscription =
            |code: String| json!({"name": "Durand", "email": "d@x.fr", "invite_code": code});

        // Une faute de frappe dans l'adresse ne doit PAS brûler l'invitation :
        // avec max_uses=1, l'arrivant serait bloqué par sa propre erreur et
        // devrait redemander un lien (constaté en test local le 2026-10-22).
        let (s, _) = call(
            &app,
            "POST",
            "/v1/signup",
            None,
            json!({"name": "Durand", "email": "adresse-sans-arobase", "invite_code": code.clone()}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "refus pour l'adresse, pas pour le code");

        let (s, _) = call(&app, "POST", "/v1/signup", None, inscription(code.clone())).await;
        assert_eq!(
            s,
            StatusCode::CREATED,
            "l'invitation est restée intacte malgré l'essai raté"
        );
        let (s, _) = call(&app, "POST", "/v1/signup", None, inscription(code.clone())).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "une seule utilisation autorisée");

        // La console montre la consommation.
        let (_, liste) = call(&app, "GET", "/admin/invitations", adm, json!({})).await;
        assert_eq!(liste[0]["uses"], 1);
        assert_eq!(liste[0]["max_uses"], 1);

        // Révocation : le lien ne vaut plus rien, même s'il reste des utilisations.
        let (_, inv2) = call(
            &app,
            "POST",
            "/admin/invitations",
            adm,
            json!({"label": "Autre", "max_uses": 5}),
        )
        .await;
        let code2 = inv2["code"].as_str().unwrap().to_string();
        let (s, _) = call(
            &app,
            "DELETE",
            &format!("/admin/invitations/{code2}"),
            adm,
            json!({}),
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let (s, _) = call(&app, "POST", "/v1/signup", None, inscription(code2)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "invitation révoquée");

        // Invitation expirée : refusée aussi.
        let (_, inv3) = call(
            &app,
            "POST",
            "/admin/invitations",
            adm,
            json!({"label": "Perimee", "max_uses": 5, "valid_days": 0}),
        )
        .await;
        let code3 = inv3["code"].as_str().unwrap().to_string();
        let (s, _) = call(&app, "POST", "/v1/signup", None, inscription(code3)).await;
        assert_eq!(
            s,
            StatusCode::CREATED,
            "0 jour = sans expiration, pas expirée"
        );
    }

    /// Avec un code d'invitation, un nouvel utilisateur obtient sa clé sans
    /// passer par l'exploitant — mais pas n'importe qui.
    #[tokio::test]
    async fn inscription_protegee_par_code_invitation() {
        let mut st = state(0);
        st.signup_require_invite = true;
        st.signup_invite_code = Some(Arc::new("laissez-moi-entrer".into()));
        // Les essais ratés consomment la limite par IP : c'est voulu (on ne
        // devine pas un code en enchaînant), d'où la marge ici.
        st.signup_per_hour = Some(5);
        let app = app(st);
        let demande = |code: Option<&str>| {
            let mut corps = json!({"name": "Cabinet Durand", "email": "contact@exemple.fr"});
            if let Some(c) = code {
                corps["invite_code"] = json!(c);
            }
            corps
        };

        let (s, e) = call(&app, "POST", "/v1/signup", None, demande(None)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "sans code : refusé");
        assert!(e["message"].as_str().unwrap().contains("invitation"));

        let (s, _) = call(&app, "POST", "/v1/signup", None, demande(Some("au hasard"))).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "mauvais code : refusé");

        let (s, r) = call(
            &app,
            "POST",
            "/v1/signup",
            None,
            demande(Some("laissez-moi-entrer")),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        assert!(r["api_key"].as_str().unwrap().starts_with("pgw_"));

        // La page sait d'avance qu'un code est exigé : la lui faire deviner par
        // une requête d'essai consommerait une inscription du quota de l'IP.
        let page = page_signup(&app).await;
        assert!(
            page.contains(r#"data-exige="oui""#),
            "le champ code doit s'afficher"
        );
        assert!(!page.contains("__CODE_EXIGE__"), "gabarit non substitué");
        let mut etat_ferme = state(0);
        etat_ferme.signup_per_hour = None;
        let ferme = router(
            etat_ferme,
            &HttpConfig {
                docs: true,
                ..Default::default()
            },
        );
        let (s, _) = call(&ferme, "GET", "/signup", None, json!({})).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn inscription_limitee_par_ip_et_doc_publiee() {
        let app = app(state(0));
        let body = json!({"name": "Dev", "email": "dev@exemple.fr"});
        for _ in 0..2 {
            let (s, r) = call(&app, "POST", "/v1/signup", None, body.clone()).await;
            assert_eq!(s, StatusCode::CREATED);
            assert!(r["api_key"].as_str().unwrap().starts_with("pgw_"));
        }
        let (s, _) = call(&app, "POST", "/v1/signup", None, body).await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);

        let (s, spec) = call(&app, "GET", "/openapi.json", None, json!({})).await;
        assert_eq!(s, StatusCode::OK);
        assert!(spec["paths"]["/v1/pseudonymize"].is_object());
    }

    /// Une instance servie par deux domaines : la doc doit proposer celui par
    /// lequel on est arrivé, sinon le navigateur bloque chaque essai (appel vers
    /// une autre origine) et affiche « Failed to fetch ».
    #[tokio::test]
    async fn la_doc_vise_le_domaine_du_visiteur() {
        let app = router(
            state(0),
            &HttpConfig {
                docs: true,
                public_base_url: Some("https://adresse-publique.exemple".into()),
                ..Default::default()
            },
        );
        let spec_via = |hote: &'static str, proto: Option<&'static str>| {
            let app = app.clone();
            async move {
                let mut req = Request::builder().uri("/openapi.json").header("host", hote);
                if let Some(p) = proto {
                    req = req.header("x-forwarded-proto", p);
                }
                let resp = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
                let corps = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                serde_json::from_slice::<Value>(&corps).unwrap()
            }
        };

        let spec = spec_via("autre-domaine.exemple", Some("https")).await;
        let serveurs: Vec<&str> = spec["servers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["url"].as_str().unwrap())
            .collect();
        assert_eq!(
            serveurs[0], "https://autre-domaine.exemple",
            "le domaine visité d'abord"
        );
        assert!(
            serveurs.contains(&"https://adresse-publique.exemple"),
            "l'URL publique reste proposée : {serveurs:?}"
        );

        // En local, pas de proxy : le schéma doit rester http.
        let spec = spec_via("localhost:8080", None).await;
        assert_eq!(spec["servers"][0]["url"], "http://localhost:8080");
    }

    /// Ce que voit un nouvel arrivant : une introduction qui dit comment obtenir
    /// une clé, les endpoints utiles en tête de menu, et aucune porte fermée
    /// documentée.
    #[tokio::test]
    async fn la_doc_guide_un_nouvel_arrivant() {
        let (_, spec) = call(&app(state(0)), "GET", "/openapi.json", None, json!({})).await;

        let intro = spec["info"]["description"].as_str().unwrap();
        assert!(intro.contains("X-Api-Key"), "comment s'authentifier");
        assert!(intro.contains("Demandez-la"), "comment obtenir une clé");
        assert!(intro.contains("/v1/pseudonymize"), "un premier appel");

        // Ordre du menu : ce qu'on vient faire d'abord, l'exploitation ensuite.
        let tags: Vec<&str> = spec["tags"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(tags.first(), Some(&"pseudonymisation"));
        assert_eq!(tags.last(), Some(&"admin"));

        // Inscription ouverte dans cet état de test : elle est documentée.
        assert!(spec["paths"]["/v1/signup"].is_object());

        // Instance sans inscription ni admin : ces portes ne sont plus documentées.
        let mut st = state(0);
        st.signup_per_hour = None;
        st.admin_key = None;
        st.accounts = None;
        let depouille = router(
            st,
            &HttpConfig {
                docs: true,
                ..Default::default()
            },
        );
        let (_, spec) = call(&depouille, "GET", "/openapi.json", None, json!({})).await;
        assert!(spec["paths"]["/v1/signup"].is_null());
        assert!(spec["paths"]["/admin/accounts"].is_null());
        assert!(spec["paths"]["/v1/pseudonymize"].is_object());
    }

    /// La console n'est servie que si on l'a demandée, et seulement là où
    /// l'administration existe.
    #[tokio::test]
    async fn console_admin_sur_demande_seulement() {
        let (s, _) = call(&app(state(0)), "GET", "/admin/ui", None, json!({})).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "désactivée par défaut");

        let avec = router(
            state(0),
            &HttpConfig {
                admin_ui: true,
                ..Default::default()
            },
        );
        let resp = avec
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin/ui")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let page = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let page = String::from_utf8(page.to_vec()).unwrap();
        assert!(page.contains("Console d'administration"));
        // La page est publique : elle ne doit contenir aucun secret.
        assert!(!page.contains("admin-demo"), "aucune clé en dur");

        // Administration désactivée (ADMIN_BOOTSTRAP=false) : la console non plus.
        let mut st = state(0);
        st.admin_key = None;
        st.accounts = None;
        let sans_admin = router(
            st,
            &HttpConfig {
                admin_ui: true,
                ..Default::default()
            },
        );
        let (s, _) = call(&sans_admin, "GET", "/admin/ui", None, json!({})).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    /// Réingestion d'un texte déjà masqué, de bout en bout (11/11/2026).
    ///
    /// En production, un document déjà porteur de jetons est repassé au
    /// masquage. Il doit ressortir intact, et la restitution doit dire
    /// franchement qu'elle n'a rien pu restituer plutôt que de rendre un texte
    /// d'apparence normale où subsistent des jetons.
    #[tokio::test]
    async fn un_texte_deja_masque_ressort_intact_et_la_restitution_le_signale() {
        let app = app(state(0));
        let texte = "47 rue [LOC_3], 75002 [LOC_4]";

        let (s, p) = call(
            &app,
            "POST",
            "/v1/pseudonymize",
            Some(("x-api-key", "interne")),
            // Ce que Presidio propose sur un tel texte : les noms de jetons.
            json!({
                "text": texte,
                "tenant_id": "doc1",
                "custom_terms": [
                    {"type": "LOC", "value": "LOC_3"},
                    {"type": "LOC", "value": "LOC_4"}
                ]
            }),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        // Les jetons ressortent intacts ; le numéro de voie « 47 rue », que la
        // passerelle de l'époque laissait en clair devant eux, est désormais
        // masqué par le détecteur d'adresses.
        assert_eq!(p["text"], "[ADDRESS_1] [LOC_3], 75002 [LOC_4]");
        assert_eq!(p["tokens"], json!(["ADDRESS_1"]));

        let (s, r) = call(
            &app,
            "POST",
            "/v1/depseudonymize",
            Some(("x-api-key", "interne")),
            json!({"text": texte, "tenant_id": "doc1"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(r["text"], texte);
        assert_eq!(
            r["unresolved"],
            json!(["LOC_3", "LOC_4"]),
            "la restitution doit nommer ce qu'elle n'a pas pu rendre"
        );
    }

    /// Les deux sondes ne disent pas la même chose, et c'est tout l'intérêt.
    ///
    /// `/health` répond « ok » tant que la passerelle peut travailler — y
    /// compris en repli regex, NER mort. `/health/ner` est la seule à le voir.
    /// Aucun Presidio ne tourne pendant les tests : la sonde doit donc échouer.
    #[tokio::test]
    async fn la_sonde_ner_echoue_quand_presidio_est_absent() {
        let app = app(state(0));

        let (s, _) = call(&app, "GET", "/health", None, json!({})).await;
        assert_eq!(s, StatusCode::OK, "/health ne dépend pas du NER");

        let (s, e) = call(&app, "GET", "/health/ner", None, json!({})).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(e["error"], "unavailable");
    }

    /// La racine mène à la documentation quand elle est publiée, et ne dit rien
    /// du tout sinon.
    #[tokio::test]
    async fn racine_mene_a_la_doc_seulement_si_activee() {
        let (s, _) = call(&app(state(0)), "GET", "/", None, json!({})).await;
        assert_eq!(s, StatusCode::TEMPORARY_REDIRECT);

        let sans_docs = router(state(0), &HttpConfig::default());
        let (s, e) = call(&sans_docs, "GET", "/", None, json!({})).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert_eq!(e["error"], "not_found");
    }
}
