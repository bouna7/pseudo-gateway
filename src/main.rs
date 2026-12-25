//! Passerelle de pseudonymisation chiffrée.
//!
//! Endpoints HTTP (voir `/docs` si `ENABLE_DOCS=true`) :
//!   POST /v1/pseudonymize   { text, custom_terms?, tenant_id? } -> { text, tokens }
//!   POST /v1/depseudonymize { text, tenant_id? }                -> { text, unresolved }
//!   GET  /v1/me                                                 -> compte + consommation
//!   POST /v1/signup         { name, email }                     -> compte + clé (si PUBLIC_SIGNUP)
//!   /admin/*                gestion des comptes et clés        (si ADMIN_API_KEY)
//!   GET  /health                                                -> "ok" (store joignable)
//!   GET  /health/ner                                            -> 503 si le NER est muet
//!
//! `/pseudonymize` et `/depseudonymize` (sans `/v1`) restent servis pour les
//! clients historiques.
//!
//! Le coffre (jeton <-> valeur réelle chiffrée AES-256-GCM) est derrière le trait
//! `VaultStore` : `InMemoryVaultStore` (dev) ou `RedisVaultStore` (persistant).

mod accounts;
mod admin;
mod adresse;
mod api;
mod app;
mod auth;
mod categories;
mod crypto;
mod error;
mod exclusions;
mod extract;
mod keys;
mod ner;
#[cfg(feature = "ner-integre")]
mod ner_integre;
mod normalize;
mod proxy;
mod pseudonymize;
mod store;

use accounts::{
    AccountStore, Accounts, CompteParDefaut, InMemoryAccountStore, PlanDefaults, RedisAccountStore,
};
use app::{AppState, HttpConfig};
use keys::{EnvKeyProvider, KeyProvider};
use pseudonymize::Vault;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use store::{InMemoryVaultStore, RedisVaultStore, VaultStore};

/// Variable d'environnement non vide (un `${VAR:-}` de compose injecte "").
fn env_opt(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_parse<T: std::str::FromStr>(name: &str, default: T) -> T {
    match env_opt(name) {
        None => default,
        Some(v) => v.parse().unwrap_or_else(|_| {
            tracing::warn!(%name, value = %v, "valeur invalide — valeur par défaut utilisée");
            default
        }),
    }
}

fn env_flag(name: &str) -> bool {
    env_opt(name)
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

/// Drapeau **actif par défaut** : seule une valeur explicite l'éteint.
fn env_flag_actif(name: &str) -> bool {
    !env_opt(name)
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
}

/// Refuse de démarrer sans aucune clé : `/depseudonymize` restitue des données
/// réelles, une instance ouverte est donc une fuite, pas un mode dégradé. Un
/// avertissement dans les logs ne suffit pas — il passe inaperçu à un déploiement
/// où l'on a simplement oublié les variables d'environnement.
///
/// Renvoie `Ok(true)` quand l'instance démarre délibérément sans protection.
fn auth_guard(
    has_gateway_key: bool,
    admin_disponible: bool,
    allow_insecure: bool,
) -> Result<bool, &'static str> {
    // `admin_disponible` couvre les deux cas : clé de configuration, ou clé créée
    // au premier démarrage. Ne regarder que l'environnement refusait le démarrage
    // d'une instance pourtant protégée par sa clé d'amorçage.
    if has_gateway_key || admin_disponible {
        return Ok(false);
    }
    if allow_insecure {
        return Ok(true);
    }
    Err(
        "aucune clé d'authentification. Définissez GATEWAY_API_KEY (vos propres \
         services) et/ou ADMIN_API_KEY (API publique : comptes, clés, quotas). \
         Pour un usage LOCAL sans protection, ALLOW_INSECURE=true. \
         Générer des secrets : pseudo-gateway gen-keys",
    )
}

/// Une clé éphémère sur un coffre persistant, c'est une perte de données à
/// retardement : tout ce qui est masqué aujourd'hui devient illisible au
/// prochain redémarrage, sans qu'aucune erreur ne l'annonce.
fn coffre_guard(redis: bool, cle_ephemere: bool, allow_insecure: bool) -> Result<(), &'static str> {
    if redis && cle_ephemere && !allow_insecure {
        return Err(
            "coffre Redis sans clé de chiffrement : chaque redémarrage tirerait une \
             nouvelle clé et rendrait illisibles les données déjà masquées. \
             Définissez PSEUDO_KEY_1 (pseudo-gateway gen-keys en génère une).",
        );
    }
    Ok(())
}

/// Adresse d'un service sans son mot de passe, pour les journaux.
fn sans_mot_de_passe(url: &str) -> String {
    match url.split_once("://") {
        Some((schema, reste)) => match reste.rsplit_once('@') {
            Some((_, hote)) => format!("{schema}://***@{hote}"),
            None => url.to_string(),
        },
        None => url.to_string(),
    }
}

fn fail(msg: &str, err: impl std::fmt::Display) -> ! {
    tracing::error!(error = %err, "{msg} — arrêt");
    std::process::exit(1);
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("arrêt demandé — fin des requêtes en cours");
}

const HELP: &str = "\
pseudo-gateway — passerelle de pseudonymisation chiffrée

USAGE :
  pseudo-gateway            démarre le serveur (configuration : variables d'env ou .env)
  pseudo-gateway gen-keys   affiche des secrets neufs, prêts à coller dans .env
                            (dont PGW_KEY=pgw_…, votre clé d'API)
  pseudo-gateway --version  affiche la version
  pseudo-gateway telecharger-modele
                            pose et vérifie le modèle du détecteur de noms intégré
                            (installation sans Docker : NER_MOTEUR=integre)

Détection des noms (NER_MOTEUR) : presidio par défaut, integre pour un
programme compilé avec le détecteur intégré, aucun pour s'en passer. Tant que
le moteur choisi ne répond pas, les textes sont refusés (503) plutôt que
transmis avec leurs noms.

Variables principales : PSEUDO_KEY_1, PSEUDO_INDEX_KEY, VAULT_STORE, REDIS_URL,
PGW_KEY, GATEWAY_API_KEY, ADMIN_API_KEY, PUBLIC_SIGNUP, CORS_ALLOWED_ORIGINS,
ENABLE_DOCS, ENABLE_ADMIN_UI,
PORT, BIND_ADDR, PRESIDIO_URL (voir .env.example).";

/// Ce qu'affiche `gen-keys` : un `.env` complet, utilisable tel quel.
///
/// `PGW_KEY` est **la** clé d'API de l'installation : au démarrage, le service
/// crée un compte avec elle (voir `Accounts::assurer_compte_par_defaut`). Qui
/// vient d'installer la passerelle la trouve dans son `.env`, sans console à
/// ouvrir ni appel d'administration. La clé d'administration porte `pga_`,
/// comme celle que le service crée seul au premier démarrage. La clé interne
/// `GATEWAY_API_KEY` reste une suite hexadécimale : elle n'est pas une clé de
/// compte et ne doit pas en avoir l'air.
///
/// Sortie ASCII : redirigeable telle quelle vers `.env`, y compris sous
/// PowerShell 5.1.
fn secrets_neufs() -> String {
    format!(
        "# pseudo-gateway gen-keys - secrets a garder hors de git\n\
         PSEUDO_KEY_1={}\n\
         PSEUDO_CURRENT_KEY_ID=1\n\
         PSEUDO_INDEX_KEY={}\n\
         # VOTRE CLE D'API : en-tete X-Api-Key de vos appels. Au demarrage, le\n\
         # service cree un compte \"Compte par defaut\" avec elle. Rien d'autre a faire.\n\
         PGW_KEY={}{}\n\
         # Cle d'administration : console /admin/ui et routes /admin/* (X-Admin-Key).\n\
         ADMIN_API_KEY=pga_{}\n\
         # Cle interne de vos propres services : sans quota, libre de son tenant_id.\n\
         GATEWAY_API_KEY={}\n\
         # Detection des noms de personnes, villes et societes. Avec Docker, Presidio\n\
         # est fourni : ne rien changer. Sans Presidio, chaque texte est refuse (503)\n\
         # tant qu'une de ces deux lignes n'est pas decommentee :\n\
         #   integre = detecteur integre, pour un programme compile avec cette\n\
         #             option (voir README, \"Detecter les noms sans Docker\")\n\
         #   aucun   = s'en passer : les noms partent alors EN CLAIR\n\
         # NER_MOTEUR=integre\n\
         # NER_MOTEUR=aucun\n\
         # Documentation (/docs) et console (/admin/ui) : ouvertes par defaut.\n\
         # Sur une instance exposee a Internet, decommentez ces deux lignes.\n\
         # ENABLE_DOCS=false\n\
         # ENABLE_ADMIN_UI=false\n",
        accounts::random_hex(32),
        accounts::random_hex(32),
        accounts::KEY_PREFIX,
        accounts::random_hex(24),
        accounts::random_hex(24),
        accounts::random_hex(24),
    )
}

/// Sous-commandes hors serveur. Renvoie `true` si le processus doit s'arrêter.
fn run_command() -> bool {
    match std::env::args().nth(1).as_deref() {
        None => false,
        Some("gen-keys") => {
            print!("{}", secrets_neufs());
            true
        }
        Some("--version" | "-V" | "version") => {
            println!("pseudo-gateway {}", env!("CARGO_PKG_VERSION"));
            true
        }
        Some("--help" | "-h" | "help") => {
            println!("{HELP}");
            true
        }
        Some(other) => {
            eprintln!("commande inconnue : {other}\n\n{HELP}");
            std::process::exit(2);
        }
    }
}

/// Options de configuration du service. Une variable absente des fichiers
/// compose n'atteint jamais le conteneur, même définie côté hébergeur : le test
/// `composes_transmettent_les_options` vérifie qu'aucune n'est oubliée.
const OPTIONS: &[&str] = &[
    "PSEUDO_KEY_1",
    "PSEUDO_CURRENT_KEY_ID",
    "PSEUDO_INDEX_KEY",
    "MASTER_KEY",
    "GATEWAY_API_KEY",
    "PGW_KEY",
    "ADMIN_API_KEY",
    "PUBLIC_SIGNUP",
    "SIGNUP_PER_IP_PER_HOUR",
    "SIGNUP_INVITE_CODE",
    "SIGNUP_REQUIRE_INVITE",
    "ADMIN_BOOTSTRAP",
    "DEFAULT_PLAN",
    "DEFAULT_RATE_PER_MIN",
    "DEFAULT_MONTHLY_QUOTA",
    "TRUST_PROXY",
    "CORS_ALLOWED_ORIGINS",
    "ENABLE_DOCS",
    "ENABLE_ADMIN_UI",
    "PUBLIC_BASE_URL",
    "MAX_BODY_BYTES",
    "REQUEST_TIMEOUT_SECS",
    "PROXY_ALLOWED_HOSTS",
    "PROXY_TIMEOUT_SECS",
    "PROXY_TOKEN_HINT",
    "VAULT_STORE",
    "REDIS_URL",
    "PRESIDIO_URL",
    "PRESIDIO_LANG",
    "PRESIDIO_TIMEOUT_MS",
    "NER_MOTEUR",
];

/// Volontairement hors des composes : `ALLOW_INSECURE` lève la garde qui refuse
/// de démarrer sans clé, `BIND_ADDR` et `PORT` sont imposés par la pile.
const HORS_COMPOSE: &[&str] = &["ALLOW_INSECURE", "BIND_ADDR", "PORT"];

#[cfg(test)]
mod tests {
    use super::{
        auth_guard, coffre_guard, sans_mot_de_passe, secrets_neufs, HORS_COMPOSE, OPTIONS,
    };

    /// Qui vient d'installer la passerelle cherche « sa clé pgw_ » dans le
    /// `.env` : elle doit y être, sans compte à créer ni console à ouvrir.
    #[test]
    fn gen_keys_fournit_une_cle_d_api_reconnaissable() {
        let sortie = secrets_neufs();
        // Redirigée vers .env sous PowerShell 5.1 : rien que de l'ASCII.
        assert!(sortie.is_ascii());
        let valeur = |nom: &str| {
            sortie
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{nom}=")))
                .unwrap_or_else(|| panic!("{nom} absente de la sortie"))
                .to_string()
        };
        let api = valeur("PGW_KEY");
        assert!(api.starts_with("pgw_") && api.len() == 4 + 48, "{api}");
        assert!(valeur("ADMIN_API_KEY").starts_with("pga_"));
        // La clé interne n'est pas une clé de compte et n'en a pas la forme.
        assert!(!valeur("GATEWAY_API_KEY").starts_with("pgw_"));
        // Les deux réglages n'apparaissent qu'en commentaire : ouverts par défaut.
        assert!(sortie.lines().all(|l| !l.starts_with("ENABLE_")));
        assert_eq!(valeur("PSEUDO_KEY_1").len(), 64);
        // Deux tirages ne se ressemblent pas : la clé n'est pas une constante.
        assert_ne!(sortie, secrets_neufs());
        // Chaque ligne est un commentaire ou une affectation : collable tel quel.
        assert!(sortie.lines().all(|l| l.starts_with('#') || l.contains('=')));
    }

    /// Une option ajoutée au code mais oubliée dans un compose est ignorée en
    /// silence : c'est ce qui est arrivé à ENABLE_ADMIN_UI, défini côté Dokploy
    /// et jamais transmis au conteneur.
    #[test]
    fn composes_transmettent_les_options() {
        let fichiers = [
            ("docker-compose.yml", include_str!("../docker-compose.yml")),
            (
                "docker-compose.images.yml",
                include_str!("../docker-compose.images.yml"),
            ),
        ];
        for (nom, contenu) in fichiers {
            // Les commentaires expliquent justement les exclusions : seules les
            // lignes actives disent ce qui est réellement transmis.
            let actives: String = contenu
                .lines()
                .filter(|l| !l.trim_start().starts_with('#'))
                .collect::<Vec<_>>()
                .join("\n");
            for option in OPTIONS {
                assert!(
                    actives.contains(option),
                    "{option} absente de {nom} : définie côté hébergeur, elle \
                     n'atteindrait jamais le conteneur"
                );
            }
            for option in HORS_COMPOSE {
                assert!(
                    !actives.contains(option),
                    "{option} ne doit pas être transmise par {nom}"
                );
            }
        }
    }

    /// Chaque option doit aussi être documentée pour l'exploitant.
    #[test]
    fn options_documentees_dans_env_example() {
        let exemple = include_str!("../.env.example");
        for option in OPTIONS.iter().chain(HORS_COMPOSE) {
            assert!(exemple.contains(option), "{option} absente de .env.example");
        }
    }

    #[test]
    fn refuse_un_coffre_persistant_sans_cle_de_chiffrement() {
        assert!(coffre_guard(true, true, false).is_err());
        assert!(coffre_guard(true, false, false).is_ok());
        assert!(coffre_guard(false, true, false).is_ok());
        assert!(coffre_guard(true, true, true).is_ok());
    }

    #[test]
    fn le_mot_de_passe_de_redis_n_atteint_pas_les_journaux() {
        assert_eq!(sans_mot_de_passe("redis://:secret@redis:6379/0"), "redis://***@redis:6379/0");
        assert_eq!(sans_mot_de_passe("rediss://u:p@ss@h:1"), "rediss://***@h:1");
        assert_eq!(sans_mot_de_passe("redis://redis:6379"), "redis://redis:6379");
    }

    #[test]
    fn refuse_de_demarrer_sans_cle() {
        // Une clé suffit : interne, ou admin (API publique).
        assert_eq!(auth_guard(true, false, false), Ok(false));
        assert_eq!(auth_guard(false, true, false), Ok(false));
        // Aucune clé : refus, sauf accord explicite (et l'avertissement suit).
        assert!(auth_guard(false, false, false).is_err());
        assert_eq!(auth_guard(false, false, true), Ok(true));
    }
}

/// `pseudo-gateway telecharger-modele`. Lit le `.env` d'abord : `NER_MODELE_DIR`
/// y dit où la passerelle cherchera le modèle.
async fn telecharger_modele() -> ! {
    dotenvy::dotenv().ok();
    #[cfg(feature = "ner-integre")]
    let resultat = ner_integre::telecharger().await;
    #[cfg(not(feature = "ner-integre"))]
    let resultat: Result<(), String> = Err("ce programme ne contient pas le détecteur de \
        noms intégré : prendre le binaire qui le porte, ou compiler avec --features ner-integre"
        .to_string());
    match resultat {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            eprintln!("Échec : {e}");
            std::process::exit(1);
        }
    }
}

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("telecharger-modele") {
        telecharger_modele().await;
    }
    if run_command() {
        return;
    }

    // Installation hors Docker : un fichier .env à côté du binaire suffit.
    let dotenv = dotenvy::dotenv().ok();

    // Logs structurés ; niveau pilotable par RUST_LOG (défaut info).
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    if let Some(path) = dotenv {
        tracing::info!(path = %path.display(), "configuration chargée depuis .env");
    }

    // Chargement des clés via le fournisseur (env versionné aujourd'hui, Vault/KMS demain).
    let keyring = EnvKeyProvider
        .load()
        .await
        .unwrap_or_else(|e| fail("chargement des clés impossible", e));
    if let Err(msg) = coffre_guard(
        env_opt("VAULT_STORE").as_deref() == Some("redis"),
        keyring.est_ephemere(),
        env_flag("ALLOW_INSECURE"),
    ) {
        fail("démarrage refusé", msg);
    }
    // Moteur de détection des noms : un réglage inconnu, ou un modèle intégré
    // absent, abîmé ou muet, arrête tout ici. Démarrer quand même, ce serait
    // masquer les e-mails et laisser partir les noms sans que rien ne le dise.
    if let Err(msg) = ner::verifier_au_demarrage().await {
        fail("démarrage refusé", msg);
    }
    if ner::moteur_integre() {
        tracing::info!(
            "détection automatique opérationnelle (noms, lieux, organisations) : modèle intégré"
        );
    }
    if ner::moteur() == Ok(ner::Moteur::Aucun) {
        tracing::warn!(
            "DÉTECTION DES NOMS DÉSACTIVÉE (NER_MOTEUR=aucun) : restent masqués e-mails, \
             téléphones, IBAN, cartes, numéros de sécurité sociale, adresses postales, \
             sociétés à forme juridique écrite et vos propres termes. Les noms de \
             personnes, les villes et les autres organisations partent EN CLAIR au modèle"
        );
    }

    // Choix du backend : VAULT_STORE=redis pour la persistance, sinon mémoire.
    // Les comptes de l'API publique suivent le même backend.
    let (store, account_store): (Arc<dyn VaultStore>, Arc<dyn AccountStore>) =
        match env_opt("VAULT_STORE").as_deref() {
            Some("redis") => {
                let url = env_opt("REDIS_URL").unwrap_or_else(|| "redis://127.0.0.1:6379".into());
                // Fail-fast : en mode redis, on ne démarre pas sur un coffre absent.
                let vault = RedisVaultStore::connect(&url)
                    .await
                    .unwrap_or_else(|e| fail("connexion Redis impossible", e));
                let accts = RedisAccountStore::connect(&url)
                    .await
                    .unwrap_or_else(|e| fail("connexion Redis impossible", e));
                tracing::info!(url = %sans_mot_de_passe(&url), "coffre Redis connecté (persistant)");
                (Arc::new(vault), Arc::new(accts))
            }
            _ => {
                tracing::warn!(
                    "coffre EN MÉMOIRE (non persistant) — VAULT_STORE=redis pour la prod"
                );
                (
                    Arc::new(InMemoryVaultStore::new()),
                    Arc::new(InMemoryAccountStore::new()),
                )
            }
        };

    // Clé interne historique (files_service…).
    let api_key = env_opt("GATEWAY_API_KEY").map(Arc::new);
    // Clé d'administration : active l'API publique (comptes + clés par utilisateur).
    let admin_key = env_opt("ADMIN_API_KEY").map(Arc::new);
    // Administration disponible dès que l'une des deux conditions tient : une clé
    // configurée, ou l'amorçage automatique (défaut). Sans cela, installer le
    // service imposait d'éditer une variable puis de redéployer avant même de
    // pouvoir ouvrir la console.
    let amorcage = !matches!(
        env_opt("ADMIN_BOOTSTRAP").as_deref(),
        Some("false" | "0" | "no" | "off")
    );
    let accounts = if admin_key.is_some() || amorcage {
        let defaults = PlanDefaults::from_env();
        tracing::info!(
            plan = %defaults.plan,
            rate_per_min = defaults.rate_per_min,
            monthly_quota = defaults.monthly_quota,
            "API publique activée (comptes + /admin)"
        );
        Some(Arc::new(Accounts::new(account_store, defaults)))
    } else {
        None
    };

    if admin_key.is_none() {
        if let Some(accounts) = &accounts {
            match accounts.bootstrap_admin_key().await {
                // Affichée une seule fois : ensuite seule son empreinte est
                // conservée, et la console permet de la remplacer.
                Ok(Some(cle)) => tracing::warn!(
                    "\n\
                     ┌──────────────────────────────────────────────────────────────┐\n\
                     │  CLÉ D'ADMINISTRATION (premier démarrage)                    │\n\
                     │                                                              │\n\
                     │  {cle}  │\n\
                     │                                                              │\n\
                     │  Elle ouvre la console /admin/ui. Notez-la : elle ne sera    │\n\
                     │  plus affichée. Vous pourrez la remplacer depuis la console. │\n\
                     └──────────────────────────────────────────────────────────────┘"
                ),
                Ok(None) => tracing::info!(
                    "clé d'administration existante (créée à un précédent démarrage)"
                ),
                Err(e) => fail("création de la clé d'administration impossible", e),
            }
        }
    }

    // Compte par défaut : la clé `PGW_KEY` du fichier de configuration ouvre un
    // compte dès le démarrage. La clé elle-même n'est jamais journalisée.
    if let Some(cle) = env_opt("PGW_KEY") {
        match &accounts {
            Some(accounts) => match accounts.assurer_compte_par_defaut(&cle).await {
                Ok(CompteParDefaut::Cree(id)) => tracing::info!(
                    compte = %id,
                    "compte par défaut créé : sa clé d'API est la valeur de PGW_KEY"
                ),
                Ok(CompteParDefaut::DejaPret(id)) => {
                    tracing::info!(compte = %id, "compte par défaut prêt (clé PGW_KEY)")
                }
                Ok(CompteParDefaut::CleAjoutee(id)) => tracing::warn!(
                    compte = %id,
                    "PGW_KEY a changé : la nouvelle clé est ajoutée au compte par défaut. \
                     L'ancienne reste valable — révoquez-la depuis la console si besoin."
                ),
                Err(e) => fail("PGW_KEY inutilisable", e),
            },
            None => tracing::warn!(
                "PGW_KEY ignorée : les comptes sont désactivés (ADMIN_BOOTSTRAP=false sans ADMIN_API_KEY)"
            ),
        }
    }

    let signup_per_hour = match (env_flag("PUBLIC_SIGNUP"), accounts.is_some()) {
        (true, true) => {
            let n = env_parse("SIGNUP_PER_IP_PER_HOUR", 5u64);
            tracing::info!(
                per_ip_per_hour = n,
                "inscription publique ouverte (/v1/signup)"
            );
            Some(n)
        }
        (true, false) => {
            tracing::warn!("PUBLIC_SIGNUP ignoré : ADMIN_API_KEY requise pour gérer les comptes");
            None
        }
        _ => None,
    };

    if api_key.is_some() {
        tracing::info!("clé d'API interne activée (X-Api-Key / Bearer)");
    }
    match auth_guard(
        api_key.is_some(),
        accounts.is_some(),
        env_flag("ALLOW_INSECURE"),
    ) {
        Ok(true) => tracing::warn!(
            "ALLOW_INSECURE=true — endpoints NON protégés : /depseudonymize rend \
             des données réelles à quiconque atteint ce port"
        ),
        Ok(false) => {}
        Err(msg) => fail("démarrage refusé", msg),
    }

    let trust_proxy = env_flag("TRUST_PROXY");
    let proxy_hosts = proxy::hotes_autorises(env_opt("PROXY_ALLOWED_HOSTS").as_deref());
    match &proxy_hosts {
        Some(hotes) => tracing::info!(
            cibles = hotes.len(),
            "proxy de filtrage actif sur /proxy/<hôte>/<chemin>"
        ),
        None => tracing::info!("proxy de filtrage désactivé (PROXY_ALLOWED_HOSTS=none)"),
    }
    let proxy_consigne = env_flag_actif("PROXY_TOKEN_HINT");
    if proxy_hosts.is_some() && !proxy_consigne {
        tracing::info!(
            "proxy : aucune consigne ajoutée aux requêtes (PROXY_TOKEN_HINT=false) — \
             au modèle de recopier les jetons sans qu'on le lui demande"
        );
    }
    let state = AppState {
        vault: Arc::new(Vault::new(keyring, store)),
        api_key,
        admin_key,
        accounts,
        signup_per_hour,
        signup_invite_code: env_opt("SIGNUP_INVITE_CODE").map(Arc::new),
        // Par defaut une invitation est exigee : ouvrir l'inscription a tout
        // venant doit etre un choix explicite.
        signup_require_invite: !matches!(
            env_opt("SIGNUP_REQUIRE_INVITE").as_deref(),
            Some("false" | "0" | "no" | "off")
        ),
        public_base_url: env_opt("PUBLIC_BASE_URL"),
        trust_proxy,
        proxy_hosts: proxy_hosts.clone().map(Arc::new),
        proxy_timeout: Duration::from_secs(env_parse("PROXY_TIMEOUT_SECS", 120)),
        proxy_consigne,
    };

    let http = HttpConfig {
        max_body_bytes: env_parse("MAX_BODY_BYTES", 1024 * 1024),
        request_timeout: Duration::from_secs(env_parse("REQUEST_TIMEOUT_SECS", 30)),
        cors_origins: env_opt("CORS_ALLOWED_ORIGINS").map(|v| {
            v.split(',')
                .map(|o| o.trim().to_string())
                .filter(|o| !o.is_empty())
                .collect()
        }),
        // Actives par défaut : une installation neuve doit montrer quelque chose
        // sur `/` et offrir sa console, sans variable à connaître. Une instance
        // exposée les éteint explicitement (ENABLE_DOCS=false, ENABLE_ADMIN_UI=false),
        // ce que font déjà les fichiers compose de production.
        docs: env_flag_actif("ENABLE_DOCS"),
        admin_ui: env_flag_actif("ENABLE_ADMIN_UI"),
        public_base_url: env_opt("PUBLIC_BASE_URL"),
    };
    if let Some(origins) = &http.cors_origins {
        tracing::info!(?origins, "CORS activé");
    }
    if http.docs {
        tracing::info!("documentation publiée sur /docs et /openapi.json");
    }
    if http.admin_ui {
        tracing::info!("console d'administration publiée sur /admin/ui");
    }

    let app = app::router(state, &http);

    let host = env_opt("BIND_ADDR").unwrap_or_else(|| "0.0.0.0".into());
    let port: u16 = env_parse("PORT", 8080);
    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .unwrap_or_else(|e| fail(&format!("impossible d'écouter sur {addr}"), e));
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        "Passerelle de pseudonymisation prête sur http://{addr}"
    );
    // Le modèle intégré a déjà été vérifié, avant l'ouverture du port ; sans
    // moteur, il n'y a rien à sonder.
    if ner::moteur() == Ok(ner::Moteur::Presidio) {
        tokio::spawn(sonde_ner_au_demarrage());
    }
    if let Err(e) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    {
        fail("le serveur s'est arrêté", e);
    }
}

/// Dit au démarrage si la détection automatique sert, ou non.
///
/// Un Presidio muet fait refuser chaque texte (cf. `ner::enrichir`) : cette
/// ligne dit pourquoi, avant le premier appel. Jusqu'à la 0.5.31 la passerelle
/// continuait sans lui, et deux pannes ont laissé partir les noms pendant des
/// heures (2026-07-18 et 2026-11-11).
///
/// Plusieurs tentatives espacées : Presidio met 20 à 60 s à charger son modèle,
/// et il démarre en même temps que nous.
async fn sonde_ner_au_demarrage() {
    const ATTENTES: [u64; 4] = [15, 30, 60, 60];
    let mut derniere = String::new();
    for (essai, attente) in ATTENTES.iter().enumerate() {
        tokio::time::sleep(std::time::Duration::from_secs(*attente)).await;
        match ner::sonde().await {
            Ok(n) => {
                tracing::info!(
                    entites = n,
                    "détection automatique opérationnelle (noms, lieux, organisations)"
                );
                return;
            }
            Err(e) => {
                tracing::debug!(essai = essai + 1, raison = %e, "sonde NER : pas encore prête");
                derniere = e;
            }
        }
    }
    tracing::error!(
        raison = %derniere,
        "DÉTECTION DES NOMS HORS SERVICE : Presidio ne répond pas, chaque texte est \
         REFUSÉ (503) plutôt que transmis avec ses noms. Diagnostic : GET /health/ner. \
         Sans Presidio : NER_MOTEUR=integre si ce programme porte le détecteur \
         intégré (voir README), ou NER_MOTEUR=aucun pour s'en passer en \
         connaissance de cause"
    );
}
