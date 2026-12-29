//! `pseudon.exe` : le lanceur de Pseudon pour Windows.
//!
//! La passerelle (`pseudo-gateway.exe`) est un programme de terminal : lancée
//! par un double-clic, elle ouvre une fenêtre noire qu'il faut laisser ouverte,
//! et il faut d'abord lui écrire un fichier `.env`. Ce lanceur fait ce travail
//! à la place de la personne qui installe :
//!
//! ```text
//! pseudon preparer   écrit les réglages s'ils manquent, vérifie le modèle des noms
//! pseudon demarrer   démarre la passerelle sans fenêtre, attend qu'elle réponde
//! pseudon ouvrir     la démarre au besoin, puis ouvre la page de bienvenue
//! pseudon arreter    arrête la passerelle installée ici (et elle seule)
//! pseudon etat       code 0 si elle répond, 1 sinon
//! ```
//!
//! Sans commande (double-clic), c'est `ouvrir`. `--silencieux` remplace la
//! boîte de message par le seul fichier `dernier-message.txt` : l'installateur
//! s'en sert pour afficher lui-même l'erreur.
//!
//! Deux dossiers : celui du programme (ce fichier, la passerelle, `modele-ner`)
//! et celui des données (`%LOCALAPPDATA%\Pseudon`, ou `PSEUDON_DONNEES`) avec
//! `.env`, les journaux et la page de bienvenue. Une mise à jour remplace le
//! premier sans toucher au second : les clés restent les mêmes.
//!
//! Aucune dépendance : bibliothèque standard seulement.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

use std::env;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const TITRE: &str = "Pseudon";

#[cfg(windows)]
const PASSERELLE: &str = "pseudo-gateway.exe";
#[cfg(not(windows))]
const PASSERELLE: &str = "pseudo-gateway";

/// Port posé à l'installation s'il est libre, sinon le premier libre à sa
/// suite. Pas 8080, le port par défaut de la passerelle : sur un poste de
/// travail il est souvent pris par un autre logiciel, et Pseudon ne
/// démarrerait pas le jour où cet autre logiciel tourne.
const PORT_PREFERE: u16 = 18080;
const PORTS_ESSAYES: u16 = 50;

/// Le modèle des noms se charge en quelques secondes ; un poste lent ou un
/// antivirus qui lit les 270 Mo au passage peuvent en demander bien plus.
const ATTENTE_DEMARRAGE: Duration = Duration::from_secs(120);

/// Réglages de la passerelle qu'un poste de développeur peut porter dans son
/// environnement. La passerelle donne priorité à l'environnement sur `.env` :
/// sans ce ménage, un `PORT` ou un `PRESIDIO_URL` oublié là changerait en
/// silence le comportement de l'installation.
const RESERVEES: &[&str] = &[
    "PORT",
    "BIND_ADDR",
    "VAULT_STORE",
    "MASTER_KEY",
    "ALLOW_INSECURE",
    "PUBLIC_SIGNUP",
    "PUBLIC_BASE_URL",
    "TRUST_PROXY",
    "MAX_BODY_BYTES",
    "REQUEST_TIMEOUT_SECS",
    "RUST_LOG",
];
const PREFIXES_RESERVES: &[&str] = &[
    "PSEUDO_",
    "PGW_",
    "NER_",
    "PRESIDIO_",
    "PROXY_",
    "SIGNUP_",
    "REDIS_",
    "ENABLE_",
    "DEFAULT_",
    "CORS_",
    "ADMIN_",
    "GATEWAY_",
];

fn reservee(nom: &str) -> bool {
    let nom = nom.to_ascii_uppercase();
    RESERVEES.contains(&nom.as_str()) || PREFIXES_RESERVES.iter().any(|p| nom.starts_with(p))
}

// ───────────────────────────── Dossiers ─────────────────────────────

struct Lieux {
    programme: PathBuf,
    donnees: PathBuf,
}

impl Lieux {
    fn trouver() -> Result<Self, String> {
        let exe = env::current_exe()
            .map_err(|e| format!("Impossible de savoir où Pseudon est installé : {e}"))?;
        let programme = exe
            .parent()
            .ok_or("Impossible de savoir où Pseudon est installé.")?
            .to_path_buf();
        let non_vide = |nom: &str| env::var_os(nom).filter(|v| !v.is_empty());
        let donnees = match non_vide("PSEUDON_DONNEES") {
            Some(d) => PathBuf::from(d),
            None => match non_vide("LOCALAPPDATA") {
                Some(d) => PathBuf::from(d).join("Pseudon"),
                None => programme.join("donnees"),
            },
        };
        Ok(Lieux { programme, donnees })
    }
    fn passerelle(&self) -> PathBuf {
        self.programme.join(PASSERELLE)
    }
    fn env(&self) -> PathBuf {
        self.donnees.join(".env")
    }
    fn journal(&self) -> PathBuf {
        self.donnees.join("journal.txt")
    }
    fn journal_installation(&self) -> PathBuf {
        self.donnees.join("installation.txt")
    }
    fn page(&self) -> PathBuf {
        self.donnees.join("Bienvenue.html")
    }
    fn dernier_message(&self) -> PathBuf {
        self.donnees.join("dernier-message.txt")
    }

    /// Les réglages du `.env`, ou l'erreur à montrer si l'installation n'a pas
    /// été préparée.
    fn reglages(&self) -> Result<Vec<(String, String)>, String> {
        let texte = fs::read_to_string(self.env()).map_err(|_| {
            format!(
                "Pseudon n'est pas encore préparé : le fichier {} manque.\n\n\
                 Relancez l'installateur de Pseudon.",
                self.env().display()
            )
        })?;
        Ok(lire_env(&texte))
    }
}

// ───────────────────────────── Fichier .env ─────────────────────────────

/// Lit un `.env` comme la passerelle : commentaires ignorés, guillemets
/// retirés, et **la première** définition d'un nom l'emporte.
fn lire_env(texte: &str) -> Vec<(String, String)> {
    let mut vus: Vec<(String, String)> = Vec::new();
    for ligne in texte.lines() {
        let ligne = ligne.trim();
        if ligne.is_empty() || ligne.starts_with('#') {
            continue;
        }
        let ligne = ligne.strip_prefix("export ").unwrap_or(ligne);
        let Some((nom, valeur)) = ligne.split_once('=') else {
            continue;
        };
        let (nom, valeur) = (nom.trim(), valeur.trim());
        let valeur = ['"', '\'']
            .iter()
            .find_map(|g| valeur.strip_prefix(*g).and_then(|v| v.strip_suffix(*g)))
            .unwrap_or(valeur);
        if !nom.is_empty() && !vus.iter().any(|(n, _)| n == nom) {
            vus.push((nom.to_string(), valeur.to_string()));
        }
    }
    vus
}

fn valeur<'a>(reglages: &'a [(String, String)], nom: &str) -> Option<&'a str> {
    reglages
        .iter()
        .find(|(n, _)| n == nom)
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

/// Le port du `.env`, sinon celui que prend la passerelle sans réglage.
fn port_de(reglages: &[(String, String)]) -> u16 {
    valeur(reglages, "PORT").and_then(|p| p.parse().ok()).unwrap_or(8080)
}

/// Ce que l'installateur ajoute à la sortie de `gen-keys`. ASCII seulement,
/// comme le reste du fichier.
fn bloc_installateur(port: u16) -> String {
    format!(
        "\n# --- Reglages poses par l'installateur Windows ---\n\
         # Detecteur de noms integre au programme : ni Docker ni Presidio.\n\
         NER_MOTEUR=integre\n\
         # Pseudon n'ecoute que cet ordinateur. Pour le rendre joignable depuis\n\
         # d'autres postes, mettre 0.0.0.0 et autoriser le port dans le pare-feu.\n\
         BIND_ADDR=127.0.0.1\n\
         # Port d'ecoute. Si vous le changez, relancez Pseudon depuis le menu Demarrer.\n\
         PORT={port}\n"
    )
}

/// Premier port libre à partir de `prefere`, sur la boucle locale.
fn port_libre(prefere: u16) -> Option<u16> {
    (prefere..prefere.saturating_add(PORTS_ESSAYES))
        .find(|p| TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], *p))).is_ok())
}

// ───────────────────────────── Appels locaux ─────────────────────────────

/// Code et corps d'une réponse HTTP brute.
fn lire_reponse(brut: &str) -> Option<(u16, String)> {
    let (tete, corps) = brut.split_once("\r\n\r\n").unwrap_or((brut, ""));
    let code = tete.lines().next()?.split_whitespace().nth(1)?.parse().ok()?;
    Some((code, corps.trim().to_string()))
}

fn http_get(port: u16, chemin: &str, delai: Duration) -> Option<(u16, String)> {
    let adresse = SocketAddr::from(([127, 0, 0, 1], port));
    let mut flux = TcpStream::connect_timeout(&adresse, Duration::from_secs(2)).ok()?;
    flux.set_read_timeout(Some(delai)).ok()?;
    flux.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(flux, "GET {chemin} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
        .ok()?;
    let mut brut = Vec::new();
    // Une coupure en cours de lecture laisse ce qui est déjà arrivé.
    let _ = flux.read_to_end(&mut brut);
    lire_reponse(&String::from_utf8_lossy(&brut))
}

/// La passerelle répond-elle sur ce port ? `/health` renvoie `ok` : un autre
/// logiciel installé sur le même port ne passe pas pour elle.
fn repond(port: u16) -> bool {
    matches!(http_get(port, "/health", Duration::from_secs(5)), Some((200, c)) if c == "ok")
}

/// Un autre logiciel tient-il ce port ? On essaie de le prendre : s'y connecter
/// ne suffit pas, un logiciel débordé laisse la connexion sans réponse.
fn port_occupe(port: u16) -> bool {
    TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).is_err()
}

// ───────────────────────────── Processus ─────────────────────────────

/// Sans fenêtre de console : c'est toute la raison d'être de ce lanceur.
#[cfg(windows)]
fn sans_fenetre(commande: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    commande.creation_flags(CREATE_NO_WINDOW);
}
#[cfg(not(windows))]
fn sans_fenetre(_: &mut Command) {}

fn outil_systeme(relatif: &str, nu: &str) -> PathBuf {
    match env::var_os("SystemRoot").filter(|v| !v.is_empty()) {
        Some(racine) => PathBuf::from(racine).join(relatif),
        None => PathBuf::from(nu),
    }
}

/// La passerelle, lancée dans le dossier des données avec les seuls réglages du
/// `.env` (voir [`RESERVEES`]).
fn passerelle(lieux: &Lieux, reglages: &[(String, String)]) -> Command {
    let mut commande = Command::new(lieux.passerelle());
    commande.current_dir(&lieux.donnees).stdin(Stdio::null());
    for (nom, _) in env::vars_os() {
        if nom.to_str().is_some_and(reservee) {
            commande.env_remove(&nom);
        }
    }
    for (nom, valeur) in reglages {
        commande.env(nom, valeur);
    }
    // Les journaux vont dans un fichier : pas de codes de couleur dedans.
    commande.env("NO_COLOR", "1");
    sans_fenetre(&mut commande);
    commande
}

fn fin_du_fichier(chemin: &Path, lignes: usize) -> String {
    let texte = fs::read(chemin).map(|o| String::from_utf8_lossy(&o).into_owned()).unwrap_or_default();
    let toutes: Vec<&str> = texte.lines().filter(|l| !l.trim().is_empty()).collect();
    toutes[toutes.len().saturating_sub(lignes)..].join("\n")
}

fn version(lieux: &Lieux) -> String {
    let mut commande = Command::new(lieux.passerelle());
    commande.arg("--version").stdin(Stdio::null());
    sans_fenetre(&mut commande);
    commande
        .output()
        .ok()
        .map(|s| String::from_utf8_lossy(&s.stdout).trim().to_string())
        .and_then(|s| s.rsplit(' ').next().map(str::to_string))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "?".to_string())
}

// ───────────────────────────── Commandes ─────────────────────────────

/// Écrit les réglages s'ils manquent, puis vérifie le modèle des noms.
/// Relançable sans risque : un `.env` présent n'est jamais réécrit, sans quoi
/// une mise à jour changerait les clés de l'installation.
fn preparer(lieux: &Lieux) -> Result<String, String> {
    let exe = lieux.passerelle();
    if !exe.is_file() {
        return Err(format!("Le programme {} manque. Relancez l'installateur.", exe.display()));
    }
    fs::create_dir_all(&lieux.donnees)
        .map_err(|e| format!("Impossible de créer {} : {e}", lieux.donnees.display()))?;

    if !lieux.env().is_file() {
        let mut commande = Command::new(&exe);
        commande.arg("gen-keys").stdin(Stdio::null());
        sans_fenetre(&mut commande);
        let sortie = commande
            .output()
            .map_err(|e| format!("Impossible de lancer {} : {e}", exe.display()))?;
        let cles = String::from_utf8_lossy(&sortie.stdout).into_owned();
        if !sortie.status.success() || !cles.contains("PGW_KEY=") {
            return Err("La création des clés a échoué. Relancez l'installateur.".to_string());
        }
        let port = port_libre(PORT_PREFERE).ok_or_else(|| {
            format!(
                "Aucun port libre entre {PORT_PREFERE} et {} sur cet ordinateur.",
                PORT_PREFERE + PORTS_ESSAYES - 1
            )
        })?;
        // Écrit à côté puis renommé : une coupure ne laisse pas un `.env` à
        // moitié écrit, que le démarrage suivant prendrait pour bon.
        let provisoire = lieux.donnees.join(".env.partiel");
        fs::write(&provisoire, cles + &bloc_installateur(port))
            .and_then(|()| fs::rename(&provisoire, lieux.env()))
            .map_err(|e| format!("Impossible d'écrire {} : {e}", lieux.env().display()))?;
    }

    // Sans téléchargement quand le modèle est déjà là : la commande relit son
    // empreinte, le charge et lui fait lire un texte témoin.
    let reglages = lieux.reglages()?;
    let journal = File::create(lieux.journal_installation())
        .map_err(|e| format!("Impossible d'écrire dans {} : {e}", lieux.donnees.display()))?;
    let erreurs = journal.try_clone().map_err(|e| e.to_string())?;
    let etat = passerelle(lieux, &reglages)
        .arg("telecharger-modele")
        .stdout(journal)
        .stderr(erreurs)
        .status()
        .map_err(|e| format!("Impossible de lancer {} : {e}", exe.display()))?;
    if !etat.success() {
        return Err(format!(
            "Le modèle qui reconnaît les noms n'a pas pu être vérifié.\n\n{}\n\nDétail : {}",
            fin_du_fichier(&lieux.journal_installation(), 6),
            lieux.journal_installation().display()
        ));
    }
    Ok("Pseudon est préparé.".to_string())
}

/// Démarre la passerelle si elle ne tourne pas, attend qu'elle réponde et
/// qu'elle reconnaisse les noms, puis écrit la page de bienvenue.
fn demarrer(lieux: &Lieux) -> Result<u16, String> {
    let reglages = lieux.reglages()?;
    let port = port_de(&reglages);
    if !repond(port) {
        if port_occupe(port) {
            return Err(format!(
                "Le port {port} est déjà utilisé par un autre logiciel : Pseudon ne peut pas \
                 démarrer.\n\nFermez cet autre logiciel, ou changez la ligne PORT dans {}, \
                 puis relancez Pseudon.",
                lieux.env().display()
            ));
        }
        let journal = File::create(lieux.journal())
            .map_err(|e| format!("Impossible d'écrire dans {} : {e}", lieux.donnees.display()))?;
        let erreurs = journal.try_clone().map_err(|e| e.to_string())?;
        let mut enfant = passerelle(lieux, &reglages)
            .stdout(journal)
            .stderr(erreurs)
            .spawn()
            .map_err(|e| format!("Impossible de lancer {} : {e}", lieux.passerelle().display()))?;

        let limite = Instant::now() + ATTENTE_DEMARRAGE;
        while !repond(port) {
            if let Ok(Some(etat)) = enfant.try_wait() {
                return Err(format!(
                    "Pseudon s'est arrêté pendant son démarrage ({etat}).\n\n{}\n\nJournal : {}",
                    fin_du_fichier(&lieux.journal(), 6),
                    lieux.journal().display()
                ));
            }
            if Instant::now() > limite {
                return Err(format!(
                    "Pseudon ne répond pas après {} secondes.\n\nJournal : {}",
                    ATTENTE_DEMARRAGE.as_secs(),
                    lieux.journal().display()
                ));
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    // La page de bienvenue dit « reconnaît les noms » : on le vérifie avant.
    match http_get(port, "/health/ner", Duration::from_secs(90)) {
        Some((200, _)) => {}
        autre => {
            let detail = autre.map(|(code, corps)| format!("{code} {corps}")).unwrap_or_default();
            return Err(format!(
                "Pseudon tourne, mais ne reconnaît pas les noms : il refusera les textes.\n\n\
                 {detail}\n\nJournal : {}",
                lieux.journal().display()
            ));
        }
    }

    let page = page_de_bienvenue(lieux, &reglages, port);
    fs::write(lieux.page(), page)
        .map_err(|e| format!("Impossible d'écrire {} : {e}", lieux.page().display()))?;
    Ok(port)
}

fn ouvrir(lieux: &Lieux) -> Result<String, String> {
    demarrer(lieux)?;
    let mut commande = Command::new(outil_systeme("System32\\rundll32.exe", "rundll32.exe"));
    commande.arg("url.dll,FileProtocolHandler").arg(lieux.page()).stdin(Stdio::null());
    sans_fenetre(&mut commande);
    commande
        .spawn()
        .map_err(|e| format!("Impossible d'ouvrir {} : {e}", lieux.page().display()))?;
    Ok("Pseudon est ouvert.".to_string())
}

/// Arrête la passerelle **de cette installation** : le processus est reconnu
/// au chemin de son programme, pas à son nom. Une autre passerelle lancée sur
/// le même poste (un développeur, un essai) n'est pas touchée.
fn arreter(lieux: &Lieux) -> Result<String, String> {
    let script = "Get-Process pseudo-gateway -ErrorAction SilentlyContinue | \
                  Where-Object { $_.Path -ieq $env:PSEUDON_EXE } | Stop-Process -Force";
    let mut commande = Command::new(outil_systeme(
        "System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "powershell.exe",
    ));
    commande
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("PSEUDON_EXE", lieux.passerelle())
        .stdin(Stdio::null());
    sans_fenetre(&mut commande);
    let etat = commande.status().map_err(|e| format!("Impossible d'arrêter Pseudon : {e}"))?;
    if !etat.success() {
        return Err("Impossible d'arrêter Pseudon.".to_string());
    }
    // Windows libère le fichier du programme un instant après la fin du
    // processus : l'installateur qui suit doit pouvoir le remplacer.
    if let Ok(reglages) = lieux.reglages() {
        let port = port_de(&reglages);
        let limite = Instant::now() + Duration::from_secs(10);
        while repond(port) && Instant::now() < limite {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    Ok("Pseudon est arrêté.".to_string())
}

fn etat(lieux: &Lieux) -> Result<String, String> {
    let port = port_de(&lieux.reglages()?);
    if repond(port) {
        Ok(format!("Pseudon répond sur http://127.0.0.1:{port}"))
    } else {
        Err(format!("Pseudon ne répond pas sur le port {port}."))
    }
}

// ───────────────────────────── Page de bienvenue ─────────────────────────────

fn echapper(texte: &str) -> String {
    texte
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

const PAGE: &str = include_str!("bienvenue.html");

/// La page ouverte après l'installation et par le raccourci « Pseudon ».
/// Elle porte l'adresse et les clés de cette installation : un fichier local,
/// dans le même dossier que le `.env` qui les contient déjà.
fn page_de_bienvenue(lieux: &Lieux, reglages: &[(String, String)], port: u16) -> String {
    remplir_page(
        port,
        valeur(reglages, "PGW_KEY").unwrap_or(""),
        valeur(reglages, "ADMIN_API_KEY").unwrap_or(""),
        &version(lieux),
        &lieux.donnees.display().to_string(),
    )
}

fn remplir_page(port: u16, cle: &str, cle_admin: &str, version: &str, dossier: &str) -> String {
    PAGE.replace("{{PORT}}", &port.to_string())
        .replace("{{CLE}}", &echapper(cle))
        .replace("{{CLE_ADMIN}}", &echapper(cle_admin))
        .replace("{{VERSION}}", &echapper(version))
        .replace("{{DOSSIER}}", &echapper(dossier))
}

// ───────────────────────────── Messages ─────────────────────────────

#[cfg(windows)]
fn boite(texte: &str, erreur: bool) {
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            fenetre: *mut core::ffi::c_void,
            texte: *const u16,
            titre: *const u16,
            genre: u32,
        ) -> i32;
    }
    const MB_ICONERROR: u32 = 0x10;
    const MB_ICONINFORMATION: u32 = 0x40;
    const MB_SETFOREGROUND: u32 = 0x1_0000;
    let large = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (texte, titre) = (large(texte), large(TITRE));
    let genre = if erreur { MB_ICONERROR } else { MB_ICONINFORMATION } | MB_SETFOREGROUND;
    // SAFETY: deux chaînes UTF-16 terminées par zéro, vivantes pendant l'appel.
    unsafe {
        MessageBoxW(std::ptr::null_mut(), texte.as_ptr(), titre.as_ptr(), genre);
    }
}
#[cfg(not(windows))]
fn boite(texte: &str, _erreur: bool) {
    eprintln!("{texte}");
}

fn main() {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let silencieux = arguments.iter().any(|a| a == "--silencieux");
    let commande =
        arguments.iter().find(|a| !a.starts_with("--")).map_or("ouvrir", String::as_str);

    let resultat = Lieux::trouver().and_then(|lieux| {
        let resultat = match commande {
            "preparer" => preparer(&lieux),
            "demarrer" => demarrer(&lieux).map(|p| format!("Pseudon répond sur le port {p}.")),
            "ouvrir" => ouvrir(&lieux),
            "arreter" => arreter(&lieux),
            "etat" => etat(&lieux),
            autre => Err(format!(
                "Commande inconnue : {autre}\n\nCommandes : preparer, demarrer, ouvrir, arreter, etat."
            )),
        };
        // Ce que l'installateur relit pour l'afficher lui-même.
        if lieux.donnees.is_dir() {
            let texte = match &resultat {
                Ok(m) | Err(m) => m.as_str(),
            };
            let _ = fs::write(lieux.dernier_message(), texte);
        }
        resultat
    });

    match resultat {
        Ok(message) => {
            if commande == "arreter" && !silencieux {
                boite(&message, false);
            }
        }
        Err(message) => {
            // `etat` répond par son code : il ne dérange personne.
            if !silencieux && commande != "etat" {
                boite(&message, true);
            }
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_env_se_lit_comme_la_passerelle_le_lit() {
        let texte = "# commentaire\n\nPGW_KEY=pgw_abc\n  PORT = 18081 \nexport VIDE=\n\
                     ENTRE=\"a b\"\nSIMPLE='c'\n# PORT=1\nPORT=9999\nsans_egal\n";
        let r = lire_env(texte);
        assert_eq!(valeur(&r, "PGW_KEY"), Some("pgw_abc"));
        // Première définition, espaces retirés ; une ligne commentée ne compte pas.
        assert_eq!(valeur(&r, "PORT"), Some("18081"));
        assert_eq!(port_de(&r), 18081);
        assert_eq!(valeur(&r, "ENTRE"), Some("a b"));
        assert_eq!(valeur(&r, "SIMPLE"), Some("c"));
        // Une valeur vide vaut absence, comme pour la passerelle.
        assert_eq!(valeur(&r, "VIDE"), None);
        assert_eq!(valeur(&r, "ABSENT"), None);
    }

    #[test]
    fn sans_port_ecrit_c_est_celui_de_la_passerelle() {
        assert_eq!(port_de(&lire_env("PGW_KEY=x\n")), 8080);
        assert_eq!(port_de(&lire_env("PORT=pas-un-nombre\n")), 8080);
    }

    /// La sortie de `gen-keys` ne porte `NER_MOTEUR` qu'en commentaire : le
    /// bloc de l'installateur est ce qui choisit le détecteur intégré.
    #[test]
    fn le_bloc_de_l_installateur_choisit_le_detecteur_integre_et_la_boucle_locale() {
        let cles = "PGW_KEY=pgw_x\n# NER_MOTEUR=integre\n# NER_MOTEUR=aucun\n";
        let bloc = bloc_installateur(18083);
        assert!(bloc.is_ascii(), "le .env reste en ASCII");
        let r = lire_env(&(cles.to_string() + &bloc));
        assert_eq!(valeur(&r, "NER_MOTEUR"), Some("integre"));
        assert_eq!(valeur(&r, "BIND_ADDR"), Some("127.0.0.1"));
        assert_eq!(port_de(&r), 18083);
        assert_eq!(valeur(&r, "PGW_KEY"), Some("pgw_x"));
    }

    #[test]
    fn le_port_choisi_est_vraiment_libre() {
        // On occupe un port : le choix doit passer au suivant.
        let pris = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let occupe = pris.local_addr().unwrap().port();
        if let Some(choisi) = port_libre(occupe) {
            assert_ne!(choisi, occupe);
            assert!(choisi > occupe && choisi < occupe.saturating_add(PORTS_ESSAYES));
        }
        assert!(port_occupe(occupe));
    }

    #[test]
    fn une_reponse_http_donne_son_code_et_son_corps() {
        let brut = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\n\r\nok";
        assert_eq!(lire_reponse(brut), Some((200, "ok".to_string())));
        let refus = "HTTP/1.1 503 Service Unavailable\r\n\r\n{\"error\":\"x\"}\n";
        assert_eq!(lire_reponse(refus), Some((503, "{\"error\":\"x\"}".to_string())));
        assert_eq!(lire_reponse(""), None);
        assert_eq!(lire_reponse("n'importe quoi"), None);
    }

    /// Un autre logiciel qui répond 200 sur le même port n'est pas Pseudon.
    #[test]
    fn un_autre_logiciel_sur_le_port_ne_passe_pas_pour_pseudon() {
        let serveur = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = serveur.local_addr().unwrap().port();
        let fil = std::thread::spawn(move || {
            let (mut flux, _) = serveur.accept().unwrap();
            let mut tampon = [0u8; 512];
            let _ = flux.read(&mut tampon);
            let _ = flux.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\nbonjour");
        });
        assert!(!repond(port));
        fil.join().unwrap();
    }

    #[test]
    fn les_reglages_herites_sont_ecartes() {
        for nom in ["PORT", "port", "PSEUDO_KEY_1", "PGW_KEY", "NER_MOTEUR", "PRESIDIO_URL",
                    "REDIS_URL", "ADMIN_API_KEY", "GATEWAY_API_KEY", "VAULT_STORE", "RUST_LOG"] {
            assert!(reservee(nom), "{nom} doit être écartée");
        }
        // Le dossier des données du lanceur et le reste du système passent.
        for nom in ["PSEUDON_DONNEES", "PATH", "SystemRoot", "LOCALAPPDATA", "TEMP"] {
            assert!(!reservee(nom), "{nom} doit passer");
        }
    }

    #[test]
    fn la_page_porte_l_adresse_et_les_cles_sans_code_injecte() {
        let page = remplir_page(18080, "pgw_<b>\"x\"", "pga_'y'&", "0.6.2", "C:\\Users\\A&B\\Pseudon");
        assert!(page.contains("http://127.0.0.1:18080"));
        assert!(page.contains("pgw_&lt;b&gt;&quot;x&quot;"));
        assert!(page.contains("pga_&#39;y&#39;&amp;"));
        assert!(page.contains("C:\\Users\\A&amp;B\\Pseudon"));
        assert!(!page.contains("<b>"));
        // Plus aucun champ à remplir.
        assert!(!page.contains("{{"), "champ oublié dans la page");
        // Les trois fournisseurs que le proxy accepte sans réglage.
        for hote in ["api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com"] {
            assert!(page.contains(&format!("http://127.0.0.1:18080/proxy/{hote}")), "{hote}");
        }
    }

    #[test]
    fn la_fin_d_un_fichier_absent_est_vide() {
        assert_eq!(fin_du_fichier(Path::new("ce-fichier-n-existe-pas.txt"), 6), "");
    }
}
