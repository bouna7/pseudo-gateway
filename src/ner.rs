//! Client pour le service NER Microsoft Presidio.
//!
//! Détecte les entités que la regex ne sait pas reconnaître (noms de personnes,
//! organisations, lieux…). Configurable par variables d'environnement :
//!   PRESIDIO_URL   (défaut http://127.0.0.1:5002)
//!   PRESIDIO_LANG  (défaut en)

use crate::exclusions;
use once_cell::sync::Lazy;
use serde::Deserialize;
use std::collections::HashSet;
use std::time::Duration;

#[derive(Deserialize, Debug)]
pub struct PresidioEntity {
    pub entity_type: String,
    /// ATTENTION : Presidio renvoie des index en CARACTÈRES (offsets Python),
    /// pas en octets. On les convertit côté Rust (voir `char_slice`).
    pub start: usize,
    pub end: usize,
    #[allow(dead_code)] // présent dans la réponse ; filtrage déjà fait via score_threshold
    pub score: f32,
}

/// Timeout (ms) d'un appel Presidio — un par morceau de texte, cf. [`MORCEAU`].
/// Passé ce délai, le texte est refusé (cf. [`enrichir`]) : on n'attend pas
/// indéfiniment, et on ne répond pas non plus sans avoir cherché les noms.
fn timeout_ms() -> u64 {
    std::env::var("PRESIDIO_TIMEOUT_MS")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(4000)
}

/// Client HTTP réutilisé (pool de connexions) avec timeout — évite de recréer un
/// client par requête et de bloquer `/pseudonymize` si Presidio ne répond pas.
static CLIENT: Lazy<reqwest::Client> = Lazy::new(|| {
    reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms()))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
});

fn presidio_url() -> String {
    std::env::var("PRESIDIO_URL").unwrap_or_else(|_| "http://127.0.0.1:5002".to_string())
}

fn presidio_lang() -> String {
    std::env::var("PRESIDIO_LANG").unwrap_or_else(|_| "en".to_string())
}

/// Appelle Presidio /analyze. Renvoie les entités détectées.
pub async fn analyze(text: &str) -> Result<Vec<PresidioEntity>, reqwest::Error> {
    CLIENT
        .post(format!("{}/analyze", presidio_url()))
        .json(&serde_json::json!({
            "text": text,
            "language": presidio_lang(),
            "score_threshold": 0.6  // écarte les faux positifs faibles (ex. URL à 0.5)
        }))
        .send()
        .await?
        .json::<Vec<PresidioEntity>>()
        .await
}

/// Ce qui cherche les noms de personnes, de lieux et d'organisations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Moteur {
    /// Le service Presidio, à côté de la passerelle. Réglage par défaut.
    Presidio,
    /// Le modèle exécuté dans le processus (voir `ner_integre.rs`), pour une
    /// installation sans Docker.
    Integre,
    /// Personne : seuls les formats stricts, les sociétés à forme juridique
    /// écrite, les lieux étiquetés et les termes de l'appelant sont masqués.
    /// Un choix que l'exploitant écrit lui-même, jamais un repli.
    Aucun,
}

/// Le moteur demandé par `NER_MOTEUR` : `presidio` (ou rien), `integre`, ou
/// `aucun`.
///
/// Une valeur inconnue est une erreur, jamais un repli sur Presidio : chez un
/// client sans Presidio, « NER_MOTEUR=intgre » aurait laissé partir tous les
/// noms en clair, sans un mot.
pub fn moteur() -> Result<Moteur, String> {
    lire_moteur(std::env::var("NER_MOTEUR").ok().as_deref())
}

fn lire_moteur(valeur: Option<&str>) -> Result<Moteur, String> {
    let demande = valeur.unwrap_or("").trim().to_lowercase().replace('é', "e");
    match demande.as_str() {
        "" | "presidio" => Ok(Moteur::Presidio),
        "integre" => Ok(Moteur::Integre),
        "aucun" => Ok(Moteur::Aucun),
        _ => Err(format!(
            "NER_MOTEUR={} n'est pas un moteur connu : écrire « presidio », « integre » ou « aucun »",
            valeur.unwrap_or("").trim()
        )),
    }
}

pub fn moteur_integre() -> bool {
    moteur() == Ok(Moteur::Integre)
}

/// Ce que dit la sonde quand l'exploitant a coupé la détection des noms.
pub const SANS_MOTEUR: &str = "détection des noms désactivée (NER_MOTEUR=aucun) : les noms de \
     personnes, les villes et les organisations partent en clair, sauf ceux que l'appelant \
     fournit";

/// Pourquoi la détection n'a rendu aucune entité.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Echec {
    /// Le moteur ne répond pas, ou n'est pas en état de servir.
    Indisponible(String),
    /// Le modèle intégré n'a pas fini de lire le texte dans le temps imparti.
    #[cfg_attr(not(feature = "ner-integre"), allow(dead_code))]
    TropLong(String),
}

impl std::fmt::Display for Echec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Echec::Indisponible(m) | Echec::TropLong(m) => f.write_str(m),
        }
    }
}

/// Les entités de `text`, par `moteur`. Presidio et le modèle intégré rendent
/// le même format : la suite du traitement ne sait pas lequel a répondu.
async fn analyser(text: &str, moteur: Moteur) -> Result<Vec<PresidioEntity>, Echec> {
    match moteur {
        Moteur::Aucun => Ok(Vec::new()),
        #[cfg(feature = "ner-integre")]
        Moteur::Integre => crate::ner_integre::analyser(text).await,
        #[cfg(not(feature = "ner-integre"))]
        Moteur::Integre => Err(Echec::Indisponible(
            "NER_MOTEUR=integre, mais ce programme ne contient pas le détecteur intégré : \
             prendre le binaire qui le porte, ou compiler avec --features ner-integre"
                .to_string(),
        )),
        Moteur::Presidio => analyze(text).await.map_err(|e| {
            Echec::Indisponible(format!("Presidio injoignable ({}) : {e}", presidio_url()))
        }),
    }
}

/// À appeler avant d'ouvrir le port : avec le modèle intégré, la passerelle ne
/// démarre que si le modèle est là et détecte vraiment.
///
/// Presidio n'est pas vérifié ici. C'est un service voisin, qui démarre en même
/// temps que la passerelle et peut revenir après une panne : tant qu'il ne
/// répond pas, chaque texte est refusé (cf. [`enrichir`]), et
/// `sonde_ner_au_demarrage` dit ce qu'il en est.
/// Le modèle intégré, lui, est un fichier : absent ou abîmé au démarrage, il le
/// restera, et aucune requête ne passerait jamais.
pub async fn verifier_au_demarrage() -> Result<(), String> {
    match moteur()? {
        Moteur::Presidio | Moteur::Aucun => Ok(()),
        Moteur::Integre => sonde().await.map(|_| ()),
    }
}

/// Texte témoin de la sonde. Un modèle sain en tire une personne et un lieu ;
/// la détection intégrée de la passerelle ne reconnaîtrait ni l'une ni l'autre.
pub(crate) const TEMOIN: &str = "Jean Martin habite a Lyon";

/// Vérifie que la détection automatique fonctionne vraiment.
///
/// Distingue trois états que rien ne séparait jusqu'ici, la passerelle
/// répondant « ok » dans les trois cas :
///   - Presidio injoignable ou muet (worker mort : le port écoute, personne
///     ne répond — vu en prod le 2026-07-18 **et** le 2026-11-11) ;
///   - Presidio répond mais ne détecte rien (conf de langue ou de modèle
///     cassée, mapping NER perdu) ;
///   - Presidio en état de servir.
///
/// Les deux premiers cas laissent partir les noms et les villes en clair au
/// modèle, sans aucun signal. D'où une sonde qui exige une **détection**, pas
/// seulement une réponse HTTP.
pub async fn sonde() -> Result<usize, String> {
    let moteur = moteur()?;
    if moteur == Moteur::Aucun {
        // Jamais « ok » : cette sonde répond à « les noms sont-ils masqués ? ».
        return Err(SANS_MOTEUR.to_string());
    }
    let entities = analyser(TEMOIN, moteur).await.map_err(|e| e.to_string())?;
    let utiles = entities
        .iter()
        .filter(|e| map_type(&e.entity_type).is_some())
        .count();
    if moteur_integre() {
        // Plus strict que pour Presidio : un fichier abîmé peut se charger et
        // répondre n'importe quoi. Le témoin doit rendre SA personne et SON lieu.
        let temoin: Vec<char> = TEMOIN.chars().collect();
        let trouve = |typ: &str, valeur: &str| {
            entities.iter().any(|e| {
                map_type(&e.entity_type) == Some(typ)
                    && char_slice(&temoin, e.start, e.end).as_deref() == Some(valeur)
            })
        };
        if !trouve("PERSON", "Jean Martin") || !trouve("LOC", "Lyon") {
            return Err("le modèle intégré ne reconnaît pas le texte témoin : fichier \
                        abîmé ou autre modèle que celui attendu. Relancer \
                        « pseudo-gateway telecharger-modele »"
                .to_string());
        }
        return Ok(utiles);
    }
    if utiles == 0 {
        return Err(format!(
            "Presidio repond mais ne detecte rien sur le texte temoin \
             (langue demandee : {}) — les noms et les lieux partiraient en clair",
            presidio_lang()
        ));
    }
    Ok(utiles)
}

/// Mappe un type Presidio vers un type de jeton interne. `None` = type ignoré
/// (URL, DATE_TIME… souvent faux positifs ou non sensibles).
pub fn map_type(presidio_type: &str) -> Option<&'static str> {
    match presidio_type {
        "PERSON" => Some("PERSON"),
        "EMAIL_ADDRESS" => Some("EMAIL"),
        "PHONE_NUMBER" => Some("PHONE"),
        "LOCATION" | "GPE" => Some("LOC"),
        "NRP" | "ORGANIZATION" | "ORG" => Some("ORG"),
        "IBAN_CODE" => Some("IBAN"),
        "CREDIT_CARD" => Some("CARD"),
        _ => None,
    }
}

/// Lit `[start_char, end_char[` dans un texte déjà mis en CARACTÈRES : les
/// offsets de Presidio ne sont pas des octets, et le français est accentué.
///
/// Le texte est mis en caractères par l'appelant, une fois pour toutes ses
/// entités. Le refaire ici, pour chacune, coûtait leur produit dans la seconde
/// passe. Mesuré le 24/12/2026 sur un texte varié, à titres en capitales :
/// 5 s pour 250 000 caractères, 22 s pour 500 000.
fn char_slice(chars: &[char], start_char: usize, end_char: usize) -> Option<String> {
    if start_char >= end_char || end_char > chars.len() {
        return None;
    }
    Some(chars[start_char..end_char].iter().collect())
}

/// Remet une capitale initiale sur chaque mot écrit ENTIÈREMENT en majuscules.
/// Renvoie `None` quand il n'y a rien à adoucir.
///
/// # Pourquoi
///
/// Le modèle français de Presidio ne reconnaît pas un nom tout en capitales :
/// mesuré le 31/10/2026, « MAMADOU SOUMARE » ne produit aucune entité, alors
/// que « Mamadou Soumare » sort en `PERSON` à 0.85. Or c'est précisément ainsi
/// qu'un CV écrit le nom du candidat, en tête de page — le nom partait donc en
/// clair au modèle, le cas qui a motivé ce correctif.
///
/// # L'invariant qui fait marcher la reprojection
///
/// Le nombre de CARACTÈRES est préservé. Les offsets que Presidio renvoie sur
/// le texte adouci désignent donc exactement les mêmes caractères dans le texte
/// d'origine, dont on extrait la valeur telle qu'elle y est réellement écrite —
/// c'est elle qu'il faut jetonner, pas sa version adoucie.
fn adoucir_majuscules(text: &str) -> Option<String> {
    let mut chars: Vec<char> = text.chars().collect();
    let mut modifie = false;
    let mut i = 0;
    while i < chars.len() {
        if !chars[i].is_alphabetic() {
            i += 1;
            continue;
        }
        let debut = i;
        while i < chars.len() && chars[i].is_alphabetic() {
            i += 1;
        }
        // Une lettre isolée n'est pas un mot en capitales (« J. Dupont »).
        if i - debut < 2 || !chars[debut..i].iter().all(|c| c.is_uppercase()) {
            continue;
        }
        for c in &mut chars[debut + 1..i] {
            let mut bas = c.to_lowercase();
            // Une minuscule qui s'écrit sur plusieurs caractères (« İ ») est
            // laissée telle quelle : décaler les offsets coûterait plus cher
            // que ce cas ne vaut.
            if let (Some(unique), None) = (bas.next(), bas.next()) {
                *c = unique;
                modifie = true;
            }
        }
    }
    modifie.then(|| chars.into_iter().collect())
}

/// Entités de la seconde passe retenues : uniquement des personnes, et
/// uniquement sur au moins deux mots.
///
/// Les deux restrictions sont mesurées, pas prudentielles. Adoucir le texte
/// fait aussi apparaître des faux positifs d'un seul mot (« CDI » lu comme
/// `Cdi`), et seul `PERSON` gagne quelque chose à l'opération : ni les
/// organisations ni les lieux en capitales ne sont mieux reconnus une fois
/// adoucis. Un nom de personne en tête de CV, lui, fait toujours deux mots.
fn noms_en_capitales(original: &str, entities: &[PresidioEntity]) -> Vec<(String, String)> {
    let chars: Vec<char> = original.chars().collect();
    entities
        .iter()
        .filter(|e| e.entity_type == "PERSON")
        .filter_map(|e| char_slice(&chars, e.start, e.end))
        // Avant de compter les mots : « MADAME DUPONT » n'en fait qu'un de nom.
        .map(|v| exclusions::sans_civilite(&v).to_string())
        // « SAS de Lyon » adouci en « Sas de Lyon » passait pour une personne.
        .map(|v| exclusions::sans_forme_en_tete(&v).map(str::to_string).unwrap_or(v))
        .filter(|v| v.split_whitespace().count() >= 2)
        // « TOTAL TTC » adouci en « Total Ttc » a tout d'un prénom suivi d'un
        // nom : même filtre que la première passe.
        .filter(|v| !exclusions::est_faux_positif("PERSON", v))
        .map(|v| ("PERSON".to_string(), v))
        .collect()
}

/// Le texte tel que le modèle doit le lire : chaque donnée à format strict
/// (NIR, e-mail, IBAN, carte, téléphone) remplacée par autant d'espaces.
/// Renvoie aussi, caractère par caractère, ce qui a été effacé. `None` quand
/// il n'y a rien à effacer.
///
/// # Pourquoi
///
/// Une suite de chiffres collée à un nom trompe le modèle. Mesuré le
/// 18/12/2026 : « Julie Robert 2 79 11 69 384 027 » ne rend que « Julie » en
/// LOCATION, alors que « Julie Robert » suivi d'espaces sort en `PERSON` à
/// 0.85. Dans un dossier qui écrit le NIR juste après le nom, le numéro était
/// masqué et la personne partait en clair.
///
/// Ces données sont masquées par les regex quoi que dise le NER — le format
/// strict prime dans la résolution des chevauchements —, le modèle n'a donc
/// rien à y lire. Les espaces préservent le nombre de CARACTÈRES : les offsets
/// rendus désignent les mêmes caractères dans le texte d'origine (même
/// invariant que [`adoucir_majuscules`]).
///
/// Les adresses ne sont pas effacées : la ville qui suit la voie est une
/// entité que seul le NER trouve.
fn effacer_formats_stricts(text: &str) -> Option<(String, Vec<bool>)> {
    let plages = crate::pseudonymize::plages_strictes(text);
    if plages.is_empty() {
        return None;
    }
    // Un passage sur les plages, puis un sur le texte : chercher la plage de
    // chaque caractère coûtait leur produit. Mesuré le 24/12/2026 sur un texte
    // chargé en téléphones : 73 ms pour 100 000 caractères, et le triple à
    // chaque doublement.
    let mut octets = vec![false; text.len()];
    for (d, f) in plages {
        let f = f.min(text.len());
        if d < f {
            octets[d..f].fill(true);
        }
    }
    let mut efface = Vec::new();
    let lu = text
        .char_indices()
        .map(|(i, c)| {
            let dedans = octets[i];
            efface.push(dedans);
            if dedans {
                ' '
            } else {
                c
            }
        })
        .collect();
    Some((lu, efface))
}

/// Marque, caractère par caractère, les lignes vides : toute suite d'espaces
/// qui contient au moins deux retours à la ligne.
fn lignes_vides(chars: &[char]) -> Vec<bool> {
    let mut vides = vec![false; chars.len()];
    let mut i = 0;
    while i < chars.len() {
        let debut = i;
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if chars[debut..i].iter().filter(|c| **c == '\n').count() >= 2 {
            vides[debut..i].fill(true);
        }
        if i == debut {
            i += 1;
        }
    }
    vides
}

/// Coupe `[debut, fin[` aux retours à la ligne qui séparent deux choses
/// distinctes, et rend les morceaux sans espaces de bord.
///
/// # Pourquoi
///
/// Sous un nom, l'étiquette de la ligne suivante était happée : « Claire
/// Martin⏎Adresse » sortait en une seule `PERSON` pour presque toutes les
/// étiquettes essayées (mesuré le 19/12/2026). La personne recevait un jeton
/// par formulaire, et le document perdait son étiquette.
///
/// # Où l'on coupe
///
/// Quand l'un des deux côtés est un mot qu'on ne masque pas, ou quand une
/// personne a déjà ses deux mots. « Claire⏎Martin », replié par un PDF, reste
/// d'un seul tenant.
fn couper_aux_lignes(
    chars: &[char],
    typ: Option<&str>,
    debut: usize,
    fin: usize,
) -> Vec<(usize, usize)> {
    let mut lignes: Vec<(usize, usize)> = Vec::new();
    let mut i = debut;
    while i < fin {
        let mut bout = i;
        while bout < fin && chars[bout] != '\n' {
            bout += 1;
        }
        let (mut d, mut f) = (i, bout);
        while d < f && chars[d].is_whitespace() {
            d += 1;
        }
        while f > d && chars[f - 1].is_whitespace() {
            f -= 1;
        }
        if f > d {
            lignes.push((d, f));
        }
        i = bout + 1;
    }
    let lu = |(d, f): (usize, usize)| chars[d..f].iter().collect::<String>();
    let ecarte = |v: &str| {
        typ.is_some_and(|t| exclusions::est_faux_positif(t, v))
            || exclusions::est_dans_une_expression_figee(None, v)
    };
    let mut morceaux: Vec<(usize, usize)> = Vec::new();
    for ligne in lignes {
        let Some(precedent) = morceaux.last_mut() else {
            morceaux.push(ligne);
            continue;
        };
        let avant = lu(*precedent);
        let complet = typ == Some("PERSON")
            && exclusions::sans_civilite(&avant).split_whitespace().count() >= 2;
        if complet || ecarte(&avant) || ecarte(&lu(ligne)) {
            morceaux.push(ligne);
        } else {
            precedent.1 = ligne.1;
        }
    }
    morceaux
}

/// Découpe chaque entité autour des lignes vides et des caractères effacés, et
/// retire les espaces de bord de chaque morceau.
///
/// # Les lignes vides
///
/// Un nom ne traverse pas un paragraphe, mais le modèle, lui, le traverse.
/// Mesuré le 18/12/2026 sur le texte d'un PDF : « Signature⏎⏎Fait » en
/// `PERSON` et « Accord de confidentialité⏎⏎18 décembre 2026 » en
/// `ORGANIZATION`. Coupés, les morceaux passent un à un devant
/// [`exclusions::est_faux_positif`], et un vrai nom resté dans l'un d'eux est
/// masqué. Un retour à la ligne simple ne coupe que dans les cas de
/// [`couper_aux_lignes`] : un PDF replie volontiers « Claire⏎Martin ».
///
/// # Les caractères effacés
///
/// Garde-fou plus que cas mesuré : si le modèle rendait d'un seul tenant
/// « Julie Robert ⟨NIR effacé⟩ Paul », la valeur lue dans le texte d'origine
/// contiendrait le numéro, chevaucherait le NIR — prioritaire — et serait
/// écartée en entier : les deux noms partiraient en clair. Découpée, elle
/// donne « Julie Robert » et « Paul ».
fn rogner(
    text: &str,
    entities: Vec<PresidioEntity>,
    efface: Option<&[bool]>,
) -> Vec<PresidioEntity> {
    let chars: Vec<char> = text.chars().collect();
    let vides = lignes_vides(&chars);
    let garde = |i: usize| i < chars.len() && !vides[i] && !efface.is_some_and(|e| e[i]);
    let mut sortie = Vec::new();
    for e in entities {
        let fin = e.end.min(chars.len());
        let mut i = e.start;
        while i < fin {
            while i < fin && (!garde(i) || chars[i].is_whitespace()) {
                i += 1;
            }
            let debut = i;
            while i < fin && garde(i) {
                i += 1;
            }
            let mut bout = i;
            while bout > debut && chars[bout - 1].is_whitespace() {
                bout -= 1;
            }
            for (start, end) in couper_aux_lignes(&chars, map_type(&e.entity_type), debut, bout) {
                sortie.push(PresidioEntity {
                    entity_type: e.entity_type.clone(),
                    start,
                    end,
                    score: e.score,
                });
            }
        }
    }
    sortie
}

/// Redresse les bords d'un lieu ou d'une organisation que le modèle a coupé sur
/// une préposition. Mesuré le 24/12/2026.
///
/// - « L'hôpital de Lyon » sort en « hôpital de » : le nom de la ville, juste
///   après, n'était dans aucune entité et partait en clair. Le mot capitalisé
///   qui suit rejoint la valeur ; s'il appartient déjà à une autre entité, c'est
///   la préposition qui est rendue au texte.
/// - « Il rentre de France » sort en « de France » : le pays n'était plus
///   reconnu comme tel, et recevait un autre jeton que « France ».
fn ajuster_les_lieux(text: &str, mut entities: Vec<PresidioEntity>) -> Vec<PresidioEntity> {
    let chars: Vec<char> = text.chars().collect();
    let bornes: Vec<(usize, usize)> = entities.iter().map(|e| (e.start, e.end)).collect();
    let commence_par = |i: usize, mot: &str| {
        let mot: Vec<char> = mot.chars().collect();
        chars.get(i..i + mot.len()) == Some(&mot[..])
    };
    let capitale = |i: usize| chars.get(i).is_some_and(|c| c.is_uppercase());
    for e in &mut entities {
        let typ = map_type(&e.entity_type);
        if !matches!(typ, Some("LOC" | "ORG")) || e.end > chars.len() {
            continue;
        }
        let queue = [" de", " du", " des", " d'", " d\u{2019}"].into_iter().find_map(|p| {
            let n = p.chars().count();
            (e.end > e.start + n && commence_par(e.end - n, p)).then_some(n)
        });
        if let Some(n) = queue {
            let colle = matches!(chars[e.end - 1], '\'' | '\u{2019}');
            let suite = if colle { e.end } else { e.end + 1 };
            let separe = colle || chars.get(e.end).is_some_and(|c| c.is_whitespace());
            if separe && capitale(suite) {
                if bornes.iter().any(|&(d, f)| d <= suite && suite < f) {
                    e.end -= n;
                } else {
                    e.end = fin_du_nom_propre(&chars, suite);
                }
            }
        }
        if typ == Some("LOC") {
            for p in ["de ", "du ", "d'", "d\u{2019}"] {
                let apres = e.start + p.chars().count();
                if apres < e.end
                    && commence_par(e.start, p)
                    && (capitale(apres) || commence_par(apres, "la ") || commence_par(apres, "l'"))
                {
                    e.start = apres;
                    break;
                }
            }
        }
    }
    entities
}

/// Fin du nom propre qui commence en `debut` : un mot, traits d'union et
/// apostrophes compris, et le suivant après « La », « Le », « Saint »…
fn fin_du_nom_propre(chars: &[char], debut: usize) -> usize {
    let mut i = debut;
    loop {
        let mot = i;
        while i < chars.len()
            && (chars[i].is_alphanumeric()
                || (matches!(chars[i], '-' | '\'' | '\u{2019}')
                    && chars.get(i + 1).is_some_and(|c| c.is_alphanumeric())))
        {
            i += 1;
        }
        let lu: String = chars[mot..i].iter().collect();
        let continue_ = matches!(lu.as_str(), "La" | "Le" | "Les" | "Saint" | "Sainte")
            && chars.get(i) == Some(&' ')
            && chars.get(i + 1).is_some_and(|c| c.is_uppercase());
        if !continue_ {
            return i;
        }
        i += 1;
    }
}

/// Ajoute à `terms` ce que la détection automatique trouve dans `text`.
///
/// Les deux appelants (l'endpoint `/v1/pseudonymize` et le proxy de filtrage)
/// passent par ici, pour qu'un texte soit masqué de la même façon quel que
/// soit le chemin emprunté.
///
/// **Un texte que le moteur n'a pas lu en entier est refusé** (`503`), avec
/// Presidio comme avec le modèle intégré. Jusqu'à la 0.5.31, un Presidio muet
/// ou trop lent laissait continuer avec les seuls formats stricts : la réponse
/// disait `200` et les noms partaient en clair. Mesuré le 24/12/2026 : passé
/// 200 000 caractères, Presidio dépassait son délai et 400 noms sur 400
/// restaient lisibles, sans autre signe qu'une ligne au journal. Un long
/// texte part désormais à Presidio par morceaux (cf. [`MORCEAU`]), et un seul
/// morceau sans réponse suffit à refuser le tout.
///
/// Qui veut tourner sans détection des noms l'écrit : `NER_MOTEUR=aucun`.
/// Aucun moteur n'est alors appelé, et rien n'est refusé.
///
/// Deux passes : le texte tel quel, puis — seulement s'il contient des mots en
/// capitales — sa version adoucie, pour les noms que le modèle rate autrement
/// (cf. [`adoucir_majuscules`]). Une valeur que le modèle rend à chaque
/// occurrence n'est gardée qu'une fois (cf. [`sans_doublons`]) ; celle que les
/// deux passes trouvent chacune reste en double, sans conséquence : le coffre
/// ne cherche un même terme qu'une fois.
///
/// Ce qui est d'une catégorie laissée `en_clair` (pays, banque, hôpital) n'est
/// pas ajouté ; les termes déjà présents dans `terms` ne sont jamais retirés.
pub async fn enrichir(
    text: &str,
    terms: &mut Vec<crate::pseudonymize::CustomTerm>,
    en_clair: &crate::pseudonymize::TypesEnClair,
) -> Result<(), crate::error::AppError> {
    let mut trouves = Vec::new();
    let moteur = moteur().map_err(crate::error::AppError::Unavailable)?;
    detecter(text, &mut trouves, moteur).await.map_err(|e| match e {
        Echec::TropLong(m) => crate::error::AppError::TexteTropLong(m),
        Echec::Indisponible(m) => {
            // Le détail (adresse de Presidio, erreur réseau) reste au journal :
            // l'appelant n'a pas à connaître l'intérieur de l'installation.
            tracing::error!(
                raison = %m,
                conseil = conseil(moteur),
                "détection des noms indisponible : texte refusé. Diagnostic : GET /health/ner"
            );
            crate::error::AppError::Unavailable(
                "détection des noms indisponible : texte refusé plutôt que masqué à moitié. \
                 Rien n'a été transmis ; réessayez dans un instant"
                    .to_string(),
            )
        }
    })?;
    completer_les_etablissements(text, &mut trouves);
    terms.extend(en_clair.trier(text, trouves));
    Ok(())
}

/// Ce que l'exploitant peut faire quand `moteur` n'a pas lu le texte.
///
/// Le refus d'un texte est la première chose que voit un client sans Docker,
/// chez qui Presidio n'existe pas : lui dire seulement « NER_MOTEUR=aucun »,
/// c'était lui montrer la sortie qui laisse partir les noms, et taire celle
/// qui les masque.
fn conseil(moteur: Moteur) -> &'static str {
    match moteur {
        Moteur::Presidio => {
            "Presidio ne répond pas : le relancer. Sans Presidio, pour masquer les noms : \
             « pseudo-gateway telecharger-modele » puis NER_MOTEUR=integre. Pour s'en passer \
             en connaissance de cause : NER_MOTEUR=aucun"
        }
        Moteur::Integre => {
            "le détecteur intégré n'a pas lu ce texte : vérifier le modèle avec \
             « pseudo-gateway telecharger-modele »"
        }
        Moteur::Aucun => "aucun moteur n'est appelé avec NER_MOTEUR=aucun",
    }
}

/// Ajoute le nom d'un établissement de soins là où rien de déjà trouvé ne le
/// couvre : quand le modèle l'a vu, son type et ses bornes restent les siens.
fn completer_les_etablissements(text: &str, trouves: &mut Vec<crate::pseudonymize::CustomTerm>) {
    let noms = crate::categories::noms_d_etablissement(text);
    if noms.is_empty() {
        return;
    }
    let mut couverture = Couverture::default();
    let valeurs: HashSet<&str> = trouves.iter().map(|t| t.value.as_str()).collect();
    couverture.ajouter(text, valeurs);
    for (debut, nom) in noms {
        if !couverture.contient(debut, debut + nom.len()) {
            couverture.ajouter(text, [nom]);
            trouves.push(crate::pseudonymize::CustomTerm {
                typ: "LOC".to_string(),
                value: nom.to_string(),
            });
        }
    }
}

/// Les endroits du texte qu'occupent les valeurs déjà trouvées.
///
/// Le texte est lu une fois par valeur, et non une fois par valeur **et** par
/// établissement. Mesuré le 24/12/2026 sur un compte rendu qui nomme trois
/// établissements par paragraphe : 95 ms pour 100 000 caractères, et le triple
/// à chaque doublement.
#[derive(Default)]
struct Couverture {
    /// Début et fin, en octets, de chaque occurrence ; triés.
    plages: Vec<(usize, usize)>,
    /// `fins[i]` : la fin la plus lointaine parmi `plages[..=i]`.
    fins: Vec<usize>,
}

impl Couverture {
    fn ajouter<'a>(&mut self, text: &str, valeurs: impl IntoIterator<Item = &'a str>) {
        // Une valeur vide ne couvre rien, et aurait une occurrence par caractère.
        for valeur in valeurs.into_iter().filter(|v| !v.is_empty()) {
            self.plages
                .extend(text.match_indices(valeur).map(|(i, v)| (i, i + v.len())));
        }
        // Tri stable : deux suites déjà triées s'y fusionnent en un passage.
        self.plages.sort();
        let mut fin = 0;
        self.fins = self
            .plages
            .iter()
            .map(|&(_, f)| {
                fin = fin.max(f);
                fin
            })
            .collect();
    }

    /// `[debut, fin[` tient-il tout entier dans une de ces occurrences ?
    fn contient(&self, debut: usize, fin: usize) -> bool {
        let avant = self.plages.partition_point(|&(d, _)| d <= debut);
        avant > 0 && self.fins[avant - 1] >= fin
    }
}

/// Taille visée d'un morceau envoyé au modèle, en caractères.
///
/// # Pourquoi découper
///
/// Le temps que Presidio met à lire un texte croît plus vite que ce texte.
/// Mesuré le 24/12/2026 sur un texte chargé en noms : 1,2 s pour 50 000
/// caractères, 10,5 s pour 250 000, 90 s pour un million. Passé le délai de
/// `PRESIDIO_TIMEOUT_MS` (4 s), la passerelle répondait sans lui : les noms
/// d'un long document partaient en clair. Le même texte de 250 000 caractères
/// lu par morceaux prend 5,4 à 6,2 s, que les morceaux fassent 5 000 ou 50 000
/// caractères, et rend les mêmes entités.
///
/// À 20 000 caractères, un appel dure 0,4 s sur la machine de mesure : le
/// délai, qui vaut désormais pour chaque morceau, garde de la marge sur une
/// machine plus lente. Un texte plus court part en un seul appel, comme avant.
const MORCEAU: usize = 20_000;

/// Découpe `text` en morceaux d'au plus `taille` caractères, qui se suivent
/// sans rien perdre ni répéter. Chaque morceau est rendu avec la place de son
/// premier caractère, en CARACTÈRES : c'est ce qu'il faut ajouter aux offsets
/// que le modèle rend sur lui.
///
/// # Où l'on coupe
///
/// Le modèle décide qu'un mot est un nom d'après ses voisins : couper change
/// ces voisins. On coupe donc là où le texte s'interrompt déjà, dans la
/// seconde moitié du morceau, au dernier endroit du meilleur rang trouvé :
///
/// 1. après une ligne vide — aucune entité ne la traverse (cf. [`rogner`]) ;
/// 2. après une ligne qui finit une phrase ;
/// 3. après une phrase ;
/// 4. après une ligne — un PDF replie « Claire⏎Martin », d'où ce rang ;
/// 5. après un mot.
///
/// Faute de mieux — dix mille caractères sans un espace —, à `taille`.
///
/// Un point ne finit une phrase que derrière un mot de cinq lettres au
/// moins : ni « M. », ni « Dr. », ni « Mlle. » ne séparent une civilité de son
/// nom.
fn decouper(text: &str, taille: usize) -> Vec<(usize, &str)> {
    let taille = taille.max(1);
    // Un texte vide part quand même : c'est l'appel qui dit si le moteur répond.
    if text.is_empty() {
        return vec![(0, text)];
    }
    let mut morceaux = Vec::new();
    // Début du morceau en cours : en octets, puis en caractères.
    let (mut debut, mut debut_car) = (0, 0);
    while debut < text.len() {
        // Dernière coupe vue pour chaque rang : fin en octets, longueur en
        // caractères.
        let mut coupes: [Option<(usize, usize)>; 5] = [None; 5];
        // À défaut : tout ce qui reste, ou `taille` caractères.
        let mut coupe = (text.len(), 0);
        let mut reste_entier = true;
        let (mut n, mut lettres, mut retours, mut phrase_finie) = (0, 0, 0, false);
        for (i, c) in text[debut..].char_indices() {
            if n == taille {
                coupe = (debut + i, n);
                reste_entier = false;
                break;
            }
            n += 1;
            if !c.is_whitespace() {
                phrase_finie = matches!(c, '!' | '?' | '…') || (c == '.' && lettres >= 5);
                lettres = if c.is_alphabetic() { lettres + 1 } else { 0 };
                retours = 0;
                continue;
            }
            lettres = 0;
            let ligne = c == '\n';
            retours += usize::from(ligne);
            let rang = match (ligne, phrase_finie) {
                (true, _) if retours >= 2 => 0,
                (true, true) => 1,
                (false, true) => 2,
                (true, false) => 3,
                (false, false) => 4,
            };
            if n >= taille / 2 {
                coupes[rang] = Some((debut + i + c.len_utf8(), n));
            }
        }
        if !reste_entier {
            coupe = coupes.into_iter().flatten().next().unwrap_or(coupe);
        }
        morceaux.push((debut_car, &text[debut..coupe.0]));
        debut_car += coupe.1;
        debut = coupe.0;
    }
    morceaux
}

/// Le morceau resté sans réponse, et où l'on en était.
struct Panne<E> {
    erreur: E,
    /// Morceaux lus avant lui.
    lus: usize,
    morceaux: usize,
}

/// Les entités de `text`, lu par `lire` morceau après morceau (cf.
/// [`MORCEAU`]), avec des offsets qui valent pour le texte entier.
///
/// # Quand un morceau reste sans réponse
///
/// Les suivants ne sont pas envoyés — un Presidio muet ferait attendre son
/// délai une fois par morceau — et la panne est rendue avec ce que les
/// précédents ont donné. L'appelant refuse alors le texte (cf. [`detecter`]) :
/// une moitié lue ne suffit pas à le dire masqué.
async fn lire_par_morceaux<F, Fut, E>(
    text: &str,
    taille: usize,
    lire: F,
) -> (Vec<PresidioEntity>, Option<Panne<E>>)
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<PresidioEntity>, E>>,
{
    let morceaux = decouper(text, taille);
    let mut entities = Vec::new();
    let mut panne = None;
    for (lus, &(decalage, morceau)) in morceaux.iter().enumerate() {
        match lire(morceau.to_string()).await {
            Ok(trouvees) => entities.extend(trouvees.into_iter().map(|mut e| {
                e.start += decalage;
                e.end += decalage;
                e
            })),
            Err(erreur) => {
                panne = Some(Panne { erreur, lus, morceaux: morceaux.len() });
                break;
            }
        }
    }
    if morceaux.len() > 1 {
        // L'ordre d'un seul appel : Presidio trie par score décroissant, puis
        // par début, puis du plus long au plus court. À valeur égale, le
        // premier type rendu l'emporte — il ne doit pas dépendre de la coupe.
        entities.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then(a.start.cmp(&b.start))
                .then((b.end - b.start).cmp(&(a.end - a.start)))
        });
    }
    (entities, panne)
}

/// Les entités de `text`, par le moteur choisi.
///
/// Seul Presidio lit par morceaux. Le modèle intégré reçoit le texte entier :
/// il le découpe lui-même en fenêtres qui se recouvrent, et son délai
/// (`NER_DELAI_S`) vaut pour tout le texte.
async fn analyser_par_morceaux(
    text: &str,
    moteur: Moteur,
) -> (Vec<PresidioEntity>, Option<Panne<Echec>>) {
    let taille = if moteur == Moteur::Presidio {
        MORCEAU
    } else {
        usize::MAX
    };
    lire_par_morceaux(text, taille, |morceau| async move { analyser(&morceau, moteur).await })
        .await
}

/// Le moteur n'a pas lu tout le texte : on le dit au journal, et on refuse.
fn refuser<T>(panne: Panne<Echec>, passe: &str) -> Result<T, Echec> {
    tracing::warn!(
        error = %panne.erreur,
        morceaux_lus = panne.lus,
        morceaux = panne.morceaux,
        passe,
        "détection des noms interrompue : texte refusé"
    );
    Err(panne.erreur)
}

/// `Err` dès que `moteur` n'a pas lu tout le texte : voir [`enrichir`].
async fn detecter(
    text: &str,
    terms: &mut Vec<crate::pseudonymize::CustomTerm>,
    moteur: Moteur,
) -> Result<(), Echec> {
    // Sans le modèle : c'est tout ce que trouve `NER_MOTEUR=aucun`.
    for (typ, value) in societes(text).into_iter().chain(lieux_etiquetes(text)) {
        terms.push(crate::pseudonymize::CustomTerm { typ, value });
    }
    if moteur == Moteur::Aucun {
        return Ok(());
    }

    // Le modèle lit le texte privé de ses données à format strict ; les
    // valeurs, elles, sont toujours extraites du texte d'origine.
    let effacement = effacer_formats_stricts(text);
    let lu = effacement.as_ref().map_or(text, |(t, _)| t.as_str());
    let efface = effacement.as_ref().map(|(_, e)| e.as_slice());

    let (entities, panne) = analyser_par_morceaux(lu, moteur).await;
    if let Some(p) = panne {
        return refuser(p, "texte");
    }
    let entities = ajuster_les_lieux(text, rogner(text, entities, efface));
    let mut trouves = sans_doublons(to_terms(text, &entities));
    trouves.extend(noms_de_famille(&trouves));
    for (typ, value) in trouves {
        terms.push(crate::pseudonymize::CustomTerm { typ, value });
    }

    let Some(adouci) = adoucir_majuscules(lu) else {
        return Ok(());
    };
    // Le modèle intégré lit les capitales sans aide (« CAMILLE ROUSSEL » sort
    // en personne) : la seconde passe doublait son temps de calcul sans rien
    // trouver de plus sur les 74 cas de `essais/detection` (24/12/2026).
    if moteur == Moteur::Integre {
        return Ok(());
    }
    // Interrompue, cette passe laisserait en clair les noms en capitales.
    let (entities, panne) = analyser_par_morceaux(&adouci, moteur).await;
    if let Some(p) = panne {
        return refuser(p, "capitales");
    }
    let entities = rogner(text, entities, efface);
    let mut noms = sans_doublons(noms_en_capitales(text, &entities));
    noms.extend(noms_de_famille(&noms));
    for (typ, value) in noms {
        terms.push(crate::pseudonymize::CustomTerm { typ, value });
    }
    Ok(())
}

/// Les mêmes termes sans leurs doublons, chacun à sa première place.
///
/// # Pourquoi
///
/// Le modèle rend une entité par occurrence : un nom écrit mille fois donnait
/// mille termes identiques, et chaque étape en aval — recherche dans le texte,
/// chevauchements — payait le texte entier pour chacun. Mesuré le 24/12/2026
/// sur 250 000 caractères : 5 182 termes pour 6 valeurs, 6,7 millions de
/// correspondances, 11 s et 880 Mo dans la passerelle.
///
/// Le masquage n'y perd rien : un terme répété retrouve les mêmes occurrences
/// que le premier.
fn sans_doublons(termes: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut vus = HashSet::new();
    termes.into_iter().filter(|t| vus.insert(t.clone())).collect()
}

/// Le dernier mot de chaque nom complet détecté, à masquer aussi quand il
/// reparaît seul.
///
/// # Pourquoi
///
/// Le modèle reconnaît « Antoine Lemoine » et rate « Succession Lemoine » trois
/// lignes plus haut : un nom seul derrière un mot capitalisé ne lui dit rien.
/// Le nom de famille partait donc en clair dans un courrier dont toutes les
/// personnes étaient par ailleurs masquées (constaté le 13/12/2026, lu dans la
/// réponse brute d'un modèle). Or ce nom, on le connaît : il vient d'être
/// détecté dans le même texte.
///
/// Le terme ajouté ne supplante jamais le nom complet — la résolution des
/// chevauchements garde le plus long — et ne se reconnaît qu'en mot entier, à
/// la casse où il est écrit : « Petit » ne masque pas « petit ».
///
/// # Limites assumées
///
/// - Le nom repris seul reçoit son propre jeton : rien ne dit s'il désigne
///   Antoine ou Clara Lemoine, et le texte en clair ne le disait pas non plus.
/// - Seul le dernier mot est repris. Dans « DUPONT Marie », c'est le prénom ;
///   le masquer là où il reparaît seul reste du bon côté de l'erreur.
/// - La reprise vaut pour le texte en cours, pas pour une requête ultérieure
///   où le nom figurerait seul.
pub fn noms_de_famille(termes: &[(String, String)]) -> Vec<(String, String)> {
    let mut noms: Vec<(String, String)> = Vec::new();
    for (typ, value) in termes {
        if typ != "PERSON" || value.split_whitespace().count() < 2 {
            continue;
        }
        let Some(dernier) = value.split_whitespace().next_back() else {
            continue;
        };
        let nom = dernier.trim_matches(|c: char| !c.is_alphanumeric());
        let capitalise = nom.chars().next().is_some_and(char::is_uppercase);
        // Moins de trois lettres : une particule ou une initiale, pas un nom.
        if !capitalise || nom.chars().filter(|c| c.is_alphabetic()).count() < 3 {
            continue;
        }
        if exclusions::est_faux_positif("PERSON", nom) {
            continue;
        }
        let deja = |(t, v): &(String, String)| t == "PERSON" && v == nom;
        if !termes.iter().any(deja) && !noms.iter().any(deja) {
            noms.push(("PERSON".to_string(), nom.to_string()));
        }
    }
    noms
}

/// Convertit les entités Presidio en couples (type interne, valeur réelle),
/// prêts à être jetonnés comme des `custom_terms`.
///
/// Les faux positifs connus du modèle sont écartés ici — vocabulaire de
/// facture, devises, codes d'État, pronoms : voir [`crate::exclusions`]. C'est
/// le seul point de passage des entités du NER vers le coffre, pour
/// l'endpoint comme pour le proxy.
pub fn to_terms(text: &str, entities: &[PresidioEntity]) -> Vec<(String, String)> {
    // Une seule copie du texte en caractères pour toutes les entités : un PDF
    // indexé fait des centaines de milliers de caractères et des centaines
    // d'entités, et la copie par entité coûtait leur produit.
    let chars: Vec<char> = text.chars().collect();
    entities
        .iter()
        .filter_map(|e| {
            let mut typ = map_type(&e.entity_type)?;
            let start = if typ == "ORG" {
                completer_raison_sociale(&chars, e.start, e.end)
            } else {
                e.start
            };
            if start >= e.end || e.end > chars.len() {
                return None;
            }
            let mut value: String = chars[start..e.end].iter().collect();
            // « SARL Dupont » rendu d'un bloc, souvent en lieu : le nom seul,
            // et comme organisation. « SAS de Lyon » reste le lieu « Lyon ».
            if let Some(reste) = exclusions::sans_forme_en_tete(&value) {
                let colle = value.split_whitespace().nth(1) == reste.split_whitespace().next();
                if typ == "LOC" && colle {
                    typ = "ORG";
                }
                value = reste.to_string();
            }
            if typ == "ORG" {
                let nom = exclusions::sans_forme_juridique(&value);
                let mots_min = if nom.len() < value.len() { 1 } else { 2 };
                value = exclusions::sans_mot_societe(nom, mots_min).to_string();
            }
            if typ == "PERSON" {
                // « Madame Clara Lemoine » et « Clara Lemoine » doivent
                // partager un jeton : la civilité reste en clair.
                value = exclusions::sans_civilite(&value).to_string();
            }
            // « Convention collective applicable Syntec » : l'étiquette du
            // champ reste lisible, seule la valeur est jetonnée.
            value = exclusions::sans_etiquette_en_tete(&value).to_string();
            if exclusions::est_faux_positif(typ, &value) {
                return None;
            }
            // « carte Vitale » : le mot n'est écarté que dans l'expression.
            let precedent = mot_precedent(&chars, start)
                .map(|d| chars[d..start - 1].iter().collect::<String>());
            if exclusions::est_dans_une_expression_figee(precedent.as_deref(), &value)
                || (typ == "LOC"
                    && exclusions::est_une_formule_d_appel(precedent.as_deref(), &value))
            {
                return None;
            }
            Some((typ.to_string(), value))
        })
        .collect()
}

/// Nombre de mots sur lesquels une organisation peut reculer.
const RECUL_MAX: usize = 4;

/// Recule le début d'une organisation sur le nom propre qui la précède, quand
/// le modèle n'en a retenu que le suffixe générique.
///
/// # Pourquoi
///
/// Le modèle français lit « Brightwood Consulting. » et ne rend que
/// « Consulting » : le nom de la société partait en clair, et l'aperçu
/// affichait « Brightwood [ORG_20]. » — la moitié qui n'identifie personne
/// était masquée, celle qui identifie ne l'était pas (07/12/2026).
///
/// # Ce qui est repris
///
/// Les mots à capitale initiale qui précèdent immédiatement, sur la même
/// ligne, séparés par une seule espace : « Brightwood », « Miller & Sons »
/// devant « LLC ». Le recul s'arrête au premier mot en minuscules, au premier
/// mot-outil ou mot de facture (« Invoice CloudNest Hosting » ne reprend pas
/// « Invoice »), à une ponctuation, et au bout de [`RECUL_MAX`] mots.
///
/// Une valeur qui porte déjà un nom (« Acme Hosting ») n'est pas touchée. Et
/// si le recul ne trouve aucun nom, la valeur reste un suffixe seul, que
/// `est_faux_positif` écarte.
fn completer_raison_sociale(chars: &[char], start: usize, end: usize) -> usize {
    if start >= end || end > chars.len() {
        return start;
    }
    let valeur: String = chars[start..end].iter().collect();
    if !exclusions::est_un_suffixe_de_societe(&valeur) {
        return start;
    }
    let mut debut = start; // ce qui est acquis
    let mut curseur = start; // où en est l'exploration
    for _ in 0..RECUL_MAX {
        let Some(d) = mot_precedent(chars, curseur) else {
            break;
        };
        let mot: String = chars[d..curseur - 1].iter().collect();
        // « & » relie deux noms : il n'est acquis que si un nom le précède.
        if mot == "&" {
            curseur = d;
            continue;
        }
        if !est_un_nom_propre(&mot) {
            break;
        }
        // « Banque », « Clinique » : écartés seuls, mais devant un nom propre
        // ils ouvrent celui de l'établissement (« Banque Populaire SA »).
        if !exclusions::est_mot_de_raison_sociale(&mot)
            && crate::categories::de("ORG", &mot).is_none()
            && exclusions::est_faux_positif("ORG", &mot)
        {
            break;
        }
        curseur = d;
        debut = d;
    }
    debut
}

/// Les sociétés nommées devant leur forme juridique : « Atelier Morel SAS »,
/// « Durand & Fils SARL », « Brightwood Inc. ». Rendues sans la forme (voir
/// [`exclusions::sans_forme_juridique`]).
///
/// # Pourquoi
///
/// Le modèle français ne voyait rien dans « Et Atelier Morel SAS, 8 avenue
/// Victor Hugo, 33000 Bordeaux » : la société, partie à un accord de
/// confidentialité, partait en clair alors que son adresse était masquée
/// (mesuré le 18/12/2026, `fr_core_news_lg`). Une forme juridique écrite après
/// un nom propre est un indice plus sûr que le modèle : la règle s'en sert
/// directement, sans lui.
///
/// Le nom est repris comme le fait [`completer_raison_sociale`] : mots à
/// capitale initiale, sur la même ligne, liés par des espaces ou un « & »,
/// au plus [`RECUL_MAX`], et le recul s'arrête sur un mot-outil (« Et »,
/// « Entre ») ou un mot de facture.
///
/// La forme peut aussi précéder le nom : « la SARL Durand » partait en clair
/// (mesuré le 19/12/2026). Voir [`nom_apres_la_forme`].
pub fn societes(text: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_whitespace() {
            i += 1;
            continue;
        }
        let debut = i;
        while i < chars.len() && !chars[i].is_whitespace() {
            i += 1;
        }
        let mut fin = i;
        while fin > debut && matches!(chars[fin - 1], '.' | ',' | ';' | ':' | ')' | '»') {
            fin -= 1;
        }
        let forme: String = chars[debut..fin].iter().collect();
        if !exclusions::est_une_forme_juridique_ecrite(&forme) {
            continue;
        }
        let d = completer_raison_sociale(&chars, debut, fin);
        let avant = (d < debut)
            .then(|| chars[d..debut - 1].iter().collect::<String>())
            .map(|nom| exclusions::sans_mot_societe(&nom, 1).to_string())
            .filter(|nom| !exclusions::est_faux_positif("ORG", nom));
        // Rien devant : la forme peut ouvrir le nom (« la SARL Durand »), si
        // aucune ponctuation ne la ferme et qu'elle a au moins trois lettres.
        let nom = avant.or_else(|| {
            (fin == i && fin - debut >= 3).then(|| nom_apres_la_forme(&chars, fin)).flatten()
        });
        if let Some(nom) = nom {
            if !out.iter().any(|(_, v)| *v == nom) {
                out.push(("ORG".to_string(), nom));
            }
        }
    }
    out
}

/// Une étiquette qui annonce un lieu, puis ce lieu : « Lieu de travail
/// Bordeaux », « Ville : Le Havre », « née à Saint-Étienne ».
static LIEU_ETIQUETE: Lazy<regex::Regex> = Lazy::new(|| {
    regex::Regex::new(concat!(
        r"(?:(?i:\blieu (?:de (?:travail|naissance|r[ée]sidence|livraison|mission|signature)",
        r"|d['’](?:ex[ée]cution|affectation|exercice))\b[ \t\u{a0}]*:?)",
        r"|(?i:\b(?:lieu|ville|commune|localit[ée])[ \t\u{a0}]*:)",
        r"|(?i:\bn[ée](?:e|\(e\))? [àa]))",
        r"[ \t\u{a0}]+",
        r"((?:(?:Le|La|Les) )?\p{Lu}[\p{L}'’-]*(?: \p{Lu}[\p{L}'’-]*){0,2})",
    ))
    .expect("regex de lieu étiqueté valide")
});

/// Les lieux annoncés par leur étiquette. Voir [`LIEU_ETIQUETE`].
///
/// # Pourquoi
///
/// Le modèle a besoin d'une phrase pour reconnaître une ville. Dans la ligne
/// d'un tableau — « Lieu de travail Bordeaux, télétravail partiel possible » —
/// il ne voyait rien, et la commune partait en clair alors que « né à Pau »,
/// trois lignes plus haut, était masqué (relevé en production le 23/12/2026).
/// L'étiquette dit ce qui la suit plus sûrement que lui.
///
/// Le lieu s'arrête au premier mot qui est lui-même une étiquette (« Lieu de
/// naissance Pau Nationalité française », quand un tableau est mis à plat) ou
/// qui n'est pas un endroit (« Lieu de travail Télétravail »).
pub fn lieux_etiquetes(text: &str) -> Vec<(String, String)> {
    const PAS_UN_ENDROIT: &[&str] = &["teletravail", "domicile", "distanciel", "itinerant"];
    let mut out: Vec<(String, String)> = Vec::new();
    for capture in LIEU_ETIQUETE.captures_iter(text) {
        let Some(brut) = capture.get(1) else { continue };
        let mut retenus: Vec<&str> = Vec::new();
        // Un article n'est gardé que si un nom le suit : « Le Havre », « Paris
        // La Défense » — pas « Bordeaux Le » ni un article seul.
        let mut articles: Vec<&str> = Vec::new();
        for mot in brut.as_str().split(' ') {
            if matches!(mot, "Le" | "La" | "Les") {
                articles.push(mot);
                continue;
            }
            let canonique = crate::normalize::base(mot);
            if exclusions::est_faux_positif("LOC", mot)
                || PAS_UN_ENDROIT.contains(&canonique.as_str())
            {
                break;
            }
            retenus.append(&mut articles);
            retenus.push(mot);
        }
        if retenus.is_empty() {
            continue;
        }
        let lieu = retenus.join(" ");
        let lieu = lieu.trim_end_matches(['-', '\'', '’']).to_string();
        if !out.iter().any(|(_, v)| *v == lieu) {
            out.push(("LOC".to_string(), lieu));
        }
    }
    out
}

/// Le nom qui suit une forme juridique finissant en `pos` : « SARL Durand, »,
/// « SAS Martin & Fils », « SCI Les Tilleuls ». Mêmes mots admis que dans
/// [`completer_raison_sociale`], plus un article en tête.
fn nom_apres_la_forme(chars: &[char], pos: usize) -> Option<String> {
    let mut curseur = pos; // fin du dernier mot exploré
    let mut acquis: Option<(usize, usize)> = None;
    for rang in 0..=RECUL_MAX {
        if !matches!(chars.get(curseur), Some(' ' | '\u{a0}')) {
            break;
        }
        let d = curseur + 1;
        let mut f = d;
        while f < chars.len() && !chars[f].is_whitespace() {
            f += 1;
        }
        let mut net = f;
        while net > d && matches!(chars[net - 1], '.' | ',' | ';' | ':' | ')' | '»') {
            net -= 1;
        }
        let mot: String = chars[d..net].iter().collect();
        curseur = f;
        if mot == "&" && acquis.is_some() {
            continue;
        }
        if rang == 0 && matches!(mot.as_str(), "Le" | "La" | "Les" | "LE" | "LA" | "LES") {
            acquis = Some((d, d)); // retenu si un nom suit
            continue;
        }
        if !est_un_nom_propre(&mot)
            || (!exclusions::est_mot_de_raison_sociale(&mot)
                && crate::categories::de("ORG", &mot).is_none()
                && exclusions::est_faux_positif("ORG", &mot))
            || exclusions::est_une_forme_juridique_ecrite(&mot)
        {
            break;
        }
        acquis = Some((acquis.map_or(d, |(debut, _)| debut), net));
        if net < f {
            break; // une ponctuation ferme le nom
        }
    }
    let (d, f) = acquis.filter(|(d, f)| f > d)?;
    let nom: String = chars[d..f].iter().collect();
    (!exclusions::est_faux_positif("ORG", &nom)).then_some(nom)
}

/// Début du mot placé juste avant `pos`, s'il n'en est séparé que par une
/// espace. `None` en début de ligne ou de texte.
fn mot_precedent(chars: &[char], pos: usize) -> Option<usize> {
    if pos < 2 || !matches!(chars[pos - 1], ' ' | '\u{a0}') {
        return None;
    }
    let fin = pos - 1;
    let mut i = fin;
    while i > 0 && !chars[i - 1].is_whitespace() {
        i -= 1;
    }
    (i < fin).then_some(i)
}

/// Un mot à capitale initiale, sans ponctuation collée : « Brightwood »,
/// « Saint-Gobain », « O'Reilly » — pas « Dear, » ni « (Acme ».
fn est_un_nom_propre(mot: &str) -> bool {
    mot.chars().next().is_some_and(char::is_uppercase)
        && mot.chars().filter(|c| c.is_alphabetic()).count() >= 2
        && mot
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '\'' | '’' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ce que l'entité désigne dans `texte`.
    fn valeur(texte: &str, e: &PresidioEntity) -> Option<String> {
        char_slice(&texte.chars().collect::<Vec<char>>(), e.start, e.end)
    }

    fn entite(typ: &str, start: usize, end: usize) -> PresidioEntity {
        PresidioEntity {
            entity_type: typ.to_string(),
            start,
            end,
            score: 0.85,
        }
    }

    /// Une faute de frappe dans le réglage ne doit pas ramener à Presidio en
    /// silence : chez un client sans Presidio, tous les noms partiraient.
    #[test]
    fn un_moteur_inconnu_est_une_erreur_et_non_un_repli() {
        for valeur in [None, Some(""), Some("presidio"), Some(" Presidio ")] {
            assert_eq!(lire_moteur(valeur), Ok(Moteur::Presidio), "{valeur:?}");
        }
        for valeur in ["integre", "INTEGRE", "intégré", " integre "] {
            assert_eq!(lire_moteur(Some(valeur)), Ok(Moteur::Integre), "{valeur}");
        }
        for valeur in ["aucun", "AUCUN", " aucun "] {
            assert_eq!(lire_moteur(Some(valeur)), Ok(Moteur::Aucun), "{valeur}");
        }
        for valeur in ["intgre", "interne", "oui", "non", "aucune", "tract"] {
            let erreur = lire_moteur(Some(valeur)).expect_err(valeur);
            assert!(erreur.contains(valeur), "{erreur}");
        }
    }

    /// La fuite du 24/12/2026 : Presidio ne répond pas, la passerelle rendait
    /// le texte avec ses noms et un code 200. Le texte est maintenant refusé.
    #[tokio::test]
    async fn sans_reponse_de_presidio_le_texte_est_refuse() {
        // Un port fermé : Presidio absent, comme chez un client sans Docker.
        std::env::set_var("PRESIDIO_URL", "http://127.0.0.1:1");
        let mut termes = Vec::new();
        let refus = detecter("Camille Roussel a signé le devis.", &mut termes, Moteur::Presidio)
            .await
            .expect_err("un texte non lu ne doit pas passer");
        assert!(matches!(refus, Echec::Indisponible(_)), "{refus:?}");
    }

    /// `NER_MOTEUR=aucun` est un choix, pas une panne : rien n'est refusé, aucun
    /// moteur n'est attendu, et ce qui se reconnaît sans modèle reste masqué.
    #[tokio::test]
    async fn sans_moteur_rien_n_est_refuse_et_les_formes_sures_restent_masquees() {
        let mut termes = Vec::new();
        detecter(
            "Camille Roussel travaille pour Atelier Morel SAS. Lieu de travail Bordeaux.",
            &mut termes,
            Moteur::Aucun,
        )
        .await
        .expect("sans moteur, pas de refus");
        let valeurs: Vec<&str> = termes.iter().map(|t| t.value.as_str()).collect();
        assert!(valeurs.contains(&"Atelier Morel"), "{valeurs:?}");
        assert!(valeurs.contains(&"Bordeaux"), "{valeurs:?}");
        assert!(!valeurs.iter().any(|v| v.contains("Roussel")), "{valeurs:?}");
    }

    /// Un client sans Docker doit lire la sortie qui masque les noms avant
    /// celle qui les laisse partir.
    #[test]
    fn le_conseil_cite_le_detecteur_integre_avant_de_proposer_de_s_en_passer() {
        let texte = conseil(Moteur::Presidio);
        let integre = texte.find("NER_MOTEUR=integre").expect("le détecteur intégré est cité");
        let aucun = texte.find("NER_MOTEUR=aucun").expect("le réglage pour s'en passer est cité");
        assert!(integre < aucun, "{texte}");
        assert!(texte.contains("telecharger-modele"), "{texte}");
        assert!(!conseil(Moteur::Integre).contains("NER_MOTEUR=aucun"));
    }

    #[test]
    fn un_lieu_coupe_sur_une_preposition_est_redresse() {
        let lu = |texte: &str, morceaux: &[(&str, &str)]| -> Vec<String> {
            let entites = morceaux
                .iter()
                .map(|(typ, m)| {
                    let debut = texte[..texte.find(m).unwrap()].chars().count();
                    entite(typ, debut, debut + m.chars().count())
                })
                .collect();
            ajuster_les_lieux(texte, entites)
                .iter()
                .map(|e| valeur(texte, e).unwrap())
                .collect()
        };
        for (texte, rendu, attendu) in [
            // La ville laissée dehors rejoint la valeur.
            ("L'hôpital de Lyon a répondu.", "hôpital de", "hôpital de Lyon"),
            ("L'hôpital de La Rochelle a répondu.", "hôpital de", "hôpital de La Rochelle"),
            ("L'hôpital de Saint-Étienne.", "hôpital de", "hôpital de Saint-Étienne"),
            ("L'hôpital d'Évreux, hier.", "hôpital d'", "hôpital d'Évreux"),
            ("L'hôpital de jour est plein.", "hôpital de", "hôpital de"),
            ("Il est à l'hôpital de", "hôpital de", "hôpital de"),
            // La préposition de tête est rendue au texte.
            ("Il rentre de France demain.", "de France", "France"),
            ("Il rentre d'Italie.", "d'Italie", "Italie"),
            ("Il rentre de la Réunion.", "de la Réunion", "la Réunion"),
            ("Il vit à Denver.", "Denver", "Denver"),
        ] {
            assert_eq!(lu(texte, &[("LOCATION", rendu)]), [attendu], "{texte}");
        }
        // Le nom qui suit est déjà pris par une autre entité : il lui reste.
        assert_eq!(
            lu(
                "L'hôpital de Camille Roussel.",
                &[("LOCATION", "hôpital de"), ("PERSON", "Camille Roussel")]
            ),
            ["hôpital", "Camille Roussel"]
        );
        // Une personne n'est jamais retouchée.
        assert_eq!(lu("Il cite de Gaulle.", &[("PERSON", "de Gaulle")]), ["de Gaulle"]);
    }

    #[test]
    fn un_etablissement_n_est_complete_que_si_le_modele_l_a_rate() {
        let complete = |texte: &str, deja: &[(&str, &str)]| -> Vec<(String, String)> {
            let mut termes = deja
                .iter()
                .map(|(t, v)| crate::pseudonymize::CustomTerm { typ: t.to_string(), value: v.to_string() })
                .collect();
            completer_les_etablissements(texte, &mut termes);
            termes.into_iter().map(|t| (t.typ, t.value)).collect()
        };
        let paire = |t: &str, v: &str| (t.to_string(), v.to_string());
        assert_eq!(complete("À l'hôpital de Lyon.", &[]), [paire("LOC", "Lyon")]);
        // « Lyon Sud », ailleurs, ne couvre pas cette occurrence-ci.
        assert_eq!(
            complete("Lyon Sud, puis l'hôpital de Lyon.", &[("LOC", "Lyon Sud")]),
            [paire("LOC", "Lyon Sud"), paire("LOC", "Lyon")]
        );
        for deja in [("PERSON", "Édouard Herriot"), ("LOC", "hôpital Édouard Herriot")] {
            assert_eq!(
                complete("À l'hôpital Édouard Herriot.", &[deja]),
                [paire(deja.0, deja.1)]
            );
        }
    }

    /// La recherche d'avant le 24/12/2026, gardée comme référence : pour
    /// chaque établissement, chaque valeur déjà trouvée était recherchée dans
    /// tout le texte.
    fn completer_par_recherche_directe(
        text: &str,
        trouves: &mut Vec<crate::pseudonymize::CustomTerm>,
    ) {
        for (debut, nom) in crate::categories::noms_d_etablissement(text) {
            let couvert = trouves.iter().any(|t| {
                text.match_indices(t.value.as_str())
                    .any(|(i, v)| i <= debut && debut + nom.len() <= i + v.len())
            });
            if !couvert {
                trouves.push(crate::pseudonymize::CustomTerm {
                    typ: "LOC".to_string(),
                    value: nom.to_string(),
                });
            }
        }
    }

    /// Lire le texte une fois par valeur ne change rien à ce qui est ajouté,
    /// que le modèle ait vu l'établissement en entier, à moitié ou pas du tout.
    #[test]
    fn un_etablissement_est_complete_comme_par_la_recherche_directe() {
        let texte = "Camille Roussel a été reçue à l'hôpital Édouard Herriot, puis au CHU de \
                     Bordeaux. Karim Benali, de la clinique Pasteur de Toulouse, a vu Bordeaux \
                     Métropole et l'hôpital de Lyon Sud.\n"
            .repeat(20);
        let cas: [&[(&str, &str)]; 5] = [
            &[],
            &[("PERSON", "Édouard Herriot"), ("LOC", "Bordeaux")],
            &[("LOC", "hôpital Édouard Herriot"), ("LOC", "Lyon Sud"), ("LOC", "Bordeaux Métropole")],
            &[("LOC", "CHU de Bordeaux. Karim"), ("ORG", "Pasteur de Toulouse"), ("LOC", "Lyon")],
            &[("PERSON", ""), ("LOC", "Pasteur"), ("LOC", "Pasteur"), ("PERSON", "Herriot")],
        ];
        for deja in cas {
            let termes = || -> Vec<crate::pseudonymize::CustomTerm> {
                deja.iter()
                    .map(|(t, v)| crate::pseudonymize::CustomTerm { typ: t.to_string(), value: v.to_string() })
                    .collect()
            };
            let lus = |t: Vec<crate::pseudonymize::CustomTerm>| -> Vec<(String, String)> {
                t.into_iter().map(|t| (t.typ, t.value)).collect()
            };
            let (mut attendu, mut rendu) = (termes(), termes());
            completer_par_recherche_directe(&texte, &mut attendu);
            completer_les_etablissements(&texte, &mut rendu);
            assert!(attendu.len() > deja.len(), "{deja:?} : rien à compléter, le cas ne prouve rien");
            assert_eq!(lus(rendu), lus(attendu), "{deja:?}");
        }
    }

    /// Mesuré le 24/12/2026 : le modèle rend une entité par occurrence, et un
    /// texte de 250 000 caractères donnait 5 182 termes pour 6 valeurs.
    #[test]
    fn une_valeur_rendue_a_chaque_occurrence_ne_donne_qu_un_terme() {
        let terme = |typ: &str, v: &str| (typ.to_string(), v.to_string());
        let rendus = vec![
            terme("PERSON", "Camille Roussel"),
            terme("LOC", "Lyon"),
            terme("PERSON", "Camille Roussel"),
            // Même valeur sous un autre type : ce n'est pas un doublon.
            terme("PERSON", "Lyon"),
            terme("LOC", "Lyon"),
        ];
        assert_eq!(
            sans_doublons(rendus),
            vec![terme("PERSON", "Camille Roussel"), terme("LOC", "Lyon"), terme("PERSON", "Lyon")]
        );
    }

    /// Toutes les occurrences de `valeur` dans `morceau`, en offsets de
    /// CARACTÈRES comptés depuis le début du morceau — ce que rend Presidio.
    fn occurrences(morceau: &str, valeur: &str) -> Vec<PresidioEntity> {
        morceau
            .match_indices(valeur)
            .map(|(i, v)| {
                let debut = morceau[..i].chars().count();
                entite("PERSON", debut, debut + v.chars().count())
            })
            .collect()
    }

    #[test]
    fn les_morceaux_se_suivent_sans_rien_perdre() {
        let textes = [
            "",
            "Camille Roussel",
            "Madame Camille Roussel, domiciliée à Lyon.\n\nSon dossier est suivi.\nÀ bientôt ! Été… fini ?",
            "ééééééééééééééééééééééééééééééééééééééééé",
            "\n\n\n   \n",
        ];
        for texte in textes {
            for taille in [0, 1, 2, 7, 20, 1000] {
                let morceaux = decouper(texte, taille);
                let recolle: String = morceaux.iter().map(|(_, m)| *m).collect();
                assert_eq!(recolle, texte, "taille {taille}");
                let mut attendu = 0;
                for (decalage, morceau) in morceaux {
                    assert_eq!(decalage, attendu, "{texte:?}, taille {taille}");
                    let n = morceau.chars().count();
                    assert!(n <= taille.max(1) && (n >= 1 || texte.is_empty()), "{morceau:?}");
                    attendu += n;
                }
            }
        }
    }

    #[test]
    fn un_texte_court_part_en_un_seul_morceau() {
        let texte = "Camille Roussel habite Lyon.\n\nKarim Benali aussi. ".repeat(300);
        assert!(texte.chars().count() < MORCEAU);
        assert_eq!(decouper(&texte, MORCEAU), vec![(0, texte.as_str())]);
    }

    #[test]
    fn on_coupe_la_ou_le_texte_s_interrompt_deja() {
        let premier = |texte: &'static str, taille: usize| decouper(texte, taille)[0].1;
        // La ligne vide l'emporte sur tout ce qui la suit.
        assert_eq!(
            premier("Premier paragraphe.\n\nSecond paragraphe. Sa suite.\nEt la fin du texte", 40),
            "Premier paragraphe.\n\n"
        );
        // La ligne qui finit une phrase, sur celle qui replie un nom.
        assert_eq!(
            premier("Première ligne terminée.\nClaire\nMartin est venue hier", 40),
            "Première ligne terminée.\n"
        );
        // La fin de phrase, sur la fin de mot.
        assert_eq!(
            premier("Il est venu hier matin. Puis il a pris le train de Lyon", 44),
            "Il est venu hier matin. "
        );
        // « M. » ne finit pas une phrase : on ne coupe pas devant le nom.
        assert_eq!(
            premier("Il a vu hier M. Dupont. Puis il a pris le train de Lyon", 30),
            "Il a vu hier M. Dupont. "
        );
        // La ligne, sur la fin de mot.
        assert_eq!(
            premier("Dossier de Claire Martin\nsuivi par Karim Benali de Lyon", 44),
            "Dossier de Claire Martin\n"
        );
        // Le mot, plutôt que son milieu.
        assert_eq!(premier("Camille Roussel et Karim Benali", 22), "Camille Roussel et ");
        // Rien dans la seconde moitié du morceau : à la taille.
        assert_eq!(premier("Un mot puis0123456789012345678901234567890", 30).chars().count(), 30);
    }

    #[tokio::test]
    async fn les_offsets_d_un_morceau_valent_pour_le_texte_entier() {
        let texte = "Été à Besançon : Camille Roussel a écrit.\n\nRéponse de Karim à Mme Roussel.\n\n".repeat(40);
        let (entities, panne) = lire_par_morceaux(&texte, 100, |morceau| {
            std::future::ready(Ok::<_, String>(occurrences(&morceau, "Roussel")))
        })
        .await;
        assert!(panne.is_none());
        assert_eq!(entities.len(), 80);
        let debuts: Vec<usize> = entities.iter().map(|e| e.start).collect();
        assert!(debuts.windows(2).all(|d| d[0] < d[1]), "dans l'ordre du texte");
        for e in &entities {
            assert_eq!(valeur(&texte, e).as_deref(), Some("Roussel"));
        }
    }

    #[tokio::test]
    async fn un_seul_morceau_garde_l_ordre_rendu() {
        let (entities, _) = lire_par_morceaux("Karim Benali et Camille Roussel", 1000, |_| {
            std::future::ready(Ok::<_, String>(vec![entite("PERSON", 16, 31), entite("PERSON", 0, 12)]))
        })
        .await;
        let debuts: Vec<usize> = entities.iter().map(|e| e.start).collect();
        assert_eq!(debuts, vec![16, 0]);
    }

    /// Sans appel, un moteur absent ne se verrait pas : avec le modèle
    /// intégré, c'est cet échec qui fait refuser la requête.
    #[tokio::test]
    async fn un_texte_vide_est_quand_meme_envoye() {
        let (entities, panne) = lire_par_morceaux("", usize::MAX, |_| {
            std::future::ready(Err::<Vec<PresidioEntity>, _>("moteur absent"))
        })
        .await;
        assert!(entities.is_empty());
        let panne = panne.expect("l'appel a eu lieu");
        assert_eq!((panne.erreur, panne.lus, panne.morceaux), ("moteur absent", 0, 1));
    }

    #[tokio::test]
    async fn un_morceau_sans_reponse_garde_ce_qui_precede() {
        let texte = "Camille Roussel a écrit.\n\nPANNE ici.\n\nKarim Benali a répondu.\n\nFin.\n\n";
        let appels = std::cell::Cell::new(0);
        let (entities, panne) = lire_par_morceaux(texte, 30, |morceau| {
            appels.set(appels.get() + 1);
            std::future::ready(if morceau.contains("PANNE") {
                Err("délai dépassé")
            } else {
                Ok(occurrences(&morceau, "Camille Roussel"))
            })
        })
        .await;
        let panne = panne.expect("le deuxième morceau ne répond pas");
        assert_eq!((panne.erreur, panne.lus, panne.morceaux), ("délai dépassé", 1, 3));
        assert_eq!(appels.get(), 2, "les morceaux suivants ne sont pas envoyés");
        assert_eq!(entities.len(), 1);
        assert_eq!(valeur(texte, &entities[0]).as_deref(), Some("Camille Roussel"));
    }

    #[test]
    fn un_nom_en_capitales_retrouve_sa_casse_de_titre() {
        assert_eq!(
            adoucir_majuscules("MAMADOU SOUMARE").as_deref(),
            Some("Mamadou Soumare")
        );
        assert_eq!(
            adoucir_majuscules("DUPONT Marie").as_deref(),
            Some("Dupont Marie")
        );
    }

    #[test]
    fn le_trait_d_union_separe_deux_mots() {
        // « Jean-pierre » serait un prenom improbable : chaque fragment garde sa
        // capitale, ce qui aide le modele plutot que de le gener.
        assert_eq!(
            adoucir_majuscules("JEAN-PIERRE LEFEVRE").as_deref(),
            Some("Jean-Pierre Lefevre")
        );
    }

    #[test]
    fn les_accents_survivent_a_l_adoucissement() {
        assert_eq!(
            adoucir_majuscules("HÉLÈNE LEFÈVRE").as_deref(),
            Some("Hélène Lefèvre")
        );
    }

    #[test]
    fn rien_a_adoucir_ne_declenche_pas_de_seconde_passe() {
        // `None` est le signal qui evite un appel Presidio inutile.
        assert_eq!(adoucir_majuscules("Marie Dupont habite ici."), None);
        assert_eq!(adoucir_majuscules(""), None);
        // Une initiale isolee n'est pas un mot en capitales.
        assert_eq!(adoucir_majuscules("J. Dupont"), None);
    }

    #[test]
    fn le_nombre_de_caracteres_est_preserve() {
        // L'invariant dont depend la reprojection des offsets de Presidio.
        for texte in [
            "MAMADOU SOUMARE\nDeveloppeur Full Stack\n\nEXPERIENCE",
            "HÉLÈNE LEFÈVRE, 06.11.81.18.14",
            "SNCF, CDI, BTS INFORMATIQUE",
            "ПРИВЕТ МИР",
        ] {
            if let Some(adouci) = adoucir_majuscules(texte) {
                assert_eq!(
                    adouci.chars().count(),
                    texte.chars().count(),
                    "« {texte} » a change de longueur"
                );
            }
        }
    }

    #[test]
    fn les_offsets_de_la_seconde_passe_designent_le_texte_d_origine() {
        let original = "MAMADOU SOUMARE\nDeveloppeur";
        let adouci = adoucir_majuscules(original).expect("il y a des capitales");
        assert_eq!(adouci, "Mamadou Soumare\nDeveloppeur");
        // Presidio travaille sur `adouci` ; on veut la valeur telle qu'ecrite.
        let trouves = noms_en_capitales(original, &[entite("PERSON", 0, 15)]);
        assert_eq!(
            trouves,
            vec![("PERSON".to_string(), "MAMADOU SOUMARE".to_string())]
        );
    }

    #[test]
    fn un_faux_positif_d_un_seul_mot_est_ecarte() {
        // Mesure du 31/10/2026 : « CDI » adouci en « Cdi » sort en PERSON.
        // Un nom de personne en tete de CV fait au moins deux mots.
        assert!(noms_en_capitales("CDI chez Acme", &[entite("PERSON", 0, 3)]).is_empty());
    }

    /// Entité sur la première occurrence de `valeur`, en positions de
    /// CARACTÈRES comme les rend Presidio — un « € » avant la valeur ne les
    /// décale pas.
    fn entite_sur(texte: &str, typ: &str, valeur: &str) -> PresidioEntity {
        let octet = texte.find(valeur).expect("la valeur est dans le texte");
        let debut = texte[..octet].chars().count();
        entite(typ, debut, debut + valeur.chars().count())
    }

    fn org(valeur: &str) -> Vec<(String, String)> {
        vec![("ORG".to_string(), valeur.to_string())]
    }

    /// Le cas du 13/12/2026 : le courrier écrit « Madame Clara Lemoine », la
    /// question « Clara Lemoine », et les deux doivent donner la même valeur —
    /// donc le même jeton.
    #[test]
    fn une_personne_garde_le_meme_nom_avec_ou_sans_civilite() {
        let personne = |v: &str| vec![("PERSON".to_string(), v.to_string())];

        let courrier = "Votre sœur, Madame Clara Lemoine, conteste le partage.";
        let entites = [entite_sur(courrier, "PERSON", "Madame Clara Lemoine")];
        assert_eq!(to_terms(courrier, &entites), personne("Clara Lemoine"));

        let question = "Quelle est l'adresse e-mail de Clara Lemoine ?";
        let entites = [entite_sur(question, "PERSON", "Clara Lemoine")];
        assert_eq!(to_terms(question, &entites), personne("Clara Lemoine"));

        // Le titre reste en clair, le nom seul est jetonné.
        let dossier = "Médecin traitant : Docteur Sophie Bernard.";
        let entites = [entite_sur(dossier, "PERSON", "Docteur Sophie Bernard")];
        assert_eq!(to_terms(dossier, &entites), personne("Sophie Bernard"));

        // Un titre que le modèle a pris seul pour une personne est écarté.
        let seul = "Cher Maître, je vous écris.";
        assert!(to_terms(seul, &[entite_sur(seul, "PERSON", "Maître")]).is_empty());

        // Seules les personnes sont concernées : une enseigne garde son nom.
        let enseigne = "Livré par Monsieur Bricolage hier.";
        let entites = [entite_sur(enseigne, "ORGANIZATION", "Monsieur Bricolage")];
        assert_eq!(
            to_terms(enseigne, &entites),
            vec![("ORG".to_string(), "Monsieur Bricolage".to_string())]
        );
    }

    #[test]
    fn le_nom_de_famille_est_repris_de_chaque_nom_complet() {
        let terme = |typ: &str, v: &str| (typ.to_string(), v.to_string());
        let termes = vec![
            terme("PERSON", "Antoine Lemoine"),
            terme("PERSON", "Clara Lemoine"),
            terme("PERSON", "Jean de La Fontaine"),
            terme("PERSON", "MAMADOU SOUMARE"),
            // Rien à reprendre : un seul mot, une particule, une organisation.
            terme("PERSON", "Karim"),
            terme("PERSON", "Marie-Claire Du"),
            terme("ORG", "Vauclair & Associés"),
        ];
        assert_eq!(
            noms_de_famille(&termes),
            vec![
                terme("PERSON", "Lemoine"),
                terme("PERSON", "Fontaine"),
                terme("PERSON", "SOUMARE"),
            ]
        );

        // Un nom déjà détecté seul n'est pas ajouté une seconde fois.
        let termes = vec![terme("PERSON", "Clara Lemoine"), terme("PERSON", "Lemoine")];
        assert!(noms_de_famille(&termes).is_empty());
    }

    /// Seconde passe : une civilité en capitales ne compte pas comme un mot du
    /// nom, sinon « MADAME DUPONT » passerait le seuil des deux mots.
    #[test]
    fn la_civilite_en_capitales_ne_compte_pas_dans_le_nom() {
        let original = "MADAME CLARA LEMOINE";
        assert_eq!(
            noms_en_capitales(original, &[entite("PERSON", 0, 20)]),
            vec![("PERSON".to_string(), "CLARA LEMOINE".to_string())]
        );
        assert!(noms_en_capitales("MADAME DUPONT", &[entite("PERSON", 0, 13)]).is_empty());
    }

    /// Le cas du 07/12/2026 : « Brightwood [ORG_20]. » dans l'aperçu.
    #[test]
    fn un_suffixe_de_societe_reprend_le_nom_qui_le_precede() {
        let texte = "Billed to\nBrightwood Consulting.\nAustin, TX";
        let entites = [entite_sur(texte, "ORGANIZATION", "Consulting")];
        assert_eq!(to_terms(texte, &entites), org("Brightwood Consulting"));

        // Même chose pour une forme juridique, et à travers un « & ». La
        // forme, elle, reste hors du jeton.
        let texte = "Total due 41.24 €\nBrightwood Inc.";
        assert_eq!(
            to_terms(texte, &[entite_sur(texte, "ORGANIZATION", "Inc")]),
            org("Brightwood")
        );
        let texte = "Signed by Miller & Sons LLC today";
        assert_eq!(
            to_terms(texte, &[entite_sur(texte, "ORGANIZATION", "LLC")]),
            org("Miller & Sons")
        );
        // Les mots génériques intermédiaires sont repris avec le nom.
        let texte = "chez Brightwood Digital Consulting";
        assert_eq!(
            to_terms(texte, &[entite_sur(texte, "ORGANIZATION", "Consulting")]),
            org("Brightwood Digital Consulting")
        );
    }

    /// Le cas du 18/12/2026 : un accord de confidentialité dont le modèle ne
    /// voyait aucune des deux sociétés, ou une seule à moitié.
    #[test]
    fn une_societe_est_reconnue_a_sa_forme_juridique() {
        let texte = "Accord de confidentialité\n Entre :\n Durand & Fils SARL, 14 rue de la République, 69002 Lyon, ci-après « la partie divulgatrice »\n Et Atelier Morel SAS, 8 avenue Victor Hugo, 33000 Bordeaux, ci-après « la partie réceptrice »";
        assert_eq!(
            societes(texte),
            vec![
                ("ORG".to_string(), "Durand & Fils".to_string()),
                ("ORG".to_string(), "Atelier Morel".to_string()),
            ]
        );
        for (texte, nom) in [
            ("Entre Atelier Morel SAS et nous", "Atelier Morel"),
            ("facturé par Brightwood Inc.", "Brightwood"),
            ("BERNARD FRERES SA, Lille", "BERNARD FRERES"),
            ("chez Müller GmbH", "Müller"),
            ("Société Morel SAS", "Morel"),
            ("la SARL Durand, au capital de 1 000 €", "Durand"),
            ("Contrat SAS Martin & Fils signé", "Martin & Fils"),
            ("avec la SCI Les Tilleuls.", "Les Tilleuls"),
            ("la société SAS Atelier Morel a signé", "Atelier Morel"),
        ] {
            assert_eq!(societes(texte), vec![("ORG".to_string(), nom.to_string())], "« {texte} »");
        }
    }

    /// Une forme juridique sans nom propre devant elle ne nomme rien, et un
    /// mot ordinaire n'est pas lu comme une forme.
    #[test]
    fn une_forme_juridique_sans_nom_n_est_pas_une_societe() {
        for texte in [
            "une SAS au capital de 1 000 €",
            "Statuts de la SARL",
            "Il a vendu sa maison",
            "Elle et sa Sa soeur",
            "Consulting SAS",
            "co-gérant de la société",
            "une SAS de Lyon",
            "la SARL Les",
            "SA FILLE EST LÀ",
            "une SAS, Monsieur",
        ] {
            assert!(societes(texte).is_empty(), "« {texte} » → {:?}", societes(texte));
        }
    }

    /// Mesuré le 19/12/2026 : l'étiquette de la ligne suivante entrait dans le
    /// nom, qui changeait de jeton d'un formulaire à l'autre.
    #[test]
    fn un_nom_n_avale_pas_l_etiquette_de_la_ligne_suivante() {
        for texte in [
            "Claire Martin\nAdresse",
            "Claire Martin\r\n  Date de naissance",
            "Bien cordialement\nClaire Martin",
            "Madame\nClaire Martin",
        ] {
            let e = rogner(texte, vec![entite_sur(texte, "PERSON", texte)], None);
            assert_eq!(
                to_terms(texte, &e),
                vec![("PERSON".to_string(), "Claire Martin".to_string())],
                "{texte:?}"
            );
        }
        // Deux personnes sur deux lignes restent deux personnes.
        let texte = "Paul Durand\nClaire Martin";
        let e = rogner(texte, vec![entite_sur(texte, "PERSON", texte)], None);
        assert_eq!(to_terms(texte, &e).len(), 2);
        // Un lieu replié n'est pas coupé.
        let texte = "Saint\nDenis";
        assert_eq!(rogner(texte, vec![entite_sur(texte, "LOCATION", texte)], None).len(), 1);
    }

    /// Les mesures du 19/12/2026 autour des sociétés et des formules.
    #[test]
    fn une_entite_est_debarrassee_de_ce_qui_n_est_pas_le_nom() {
        for (texte, typ, valeur, attendu) in [
            ("La SARL Dupont a signé", "LOCATION", "SARL Dupont", Some(("ORG", "Dupont"))),
            ("une SAS de Lyon", "LOCATION", "SAS de Lyon", Some(("LOC", "Lyon"))),
            ("La SARL du centre", "LOCATION", "SARL du centre", None),
            (
                "Société Atelier Morel",
                "ORGANIZATION",
                "Société Atelier Morel",
                Some(("ORG", "Atelier Morel")),
            ),
            ("Société Générale", "ORGANIZATION", "Société Générale", Some(("ORG", "Société Générale"))),
            ("Cher client", "LOCATION", "Cher", None),
            ("dans le Cher", "LOCATION", "Cher", Some(("LOC", "Cher"))),
        ] {
            let attendu: Vec<(String, String)> =
                attendu.into_iter().map(|(t, v)| (t.to_string(), v.to_string())).collect();
            assert_eq!(to_terms(texte, &[entite_sur(texte, typ, valeur)]), attendu, "« {texte} »");
        }
        let texte = "une SAS de Lyon";
        assert!(noms_en_capitales(texte, &[entite_sur(texte, "PERSON", "SAS de Lyon")]).is_empty());
    }

    /// Le texte du même PDF, sauts de ligne compris : le modèle rendait des
    /// entités à cheval sur deux paragraphes.
    #[test]
    fn une_entite_ne_traverse_pas_une_ligne_vide() {
        let texte = "Accord de confidentialité\r\n\r\n18 décembre 2026\r\n\r\nObjet\r\n\r\nSignature\r\n\r\nFait à Lyon";
        let e = rogner(
            texte,
            vec![
                entite_sur(texte, "ORGANIZATION", "Accord de confidentialité\r\n\r\n18 décembre 2026\r\n\r\n"),
                entite_sur(texte, "ORGANIZATION", "Objet\r\n\r\n"),
                entite_sur(texte, "PERSON", "Signature\r\n\r\nFait"),
            ],
            None,
        );
        assert!(to_terms(texte, &e).is_empty(), "{:?}", to_terms(texte, &e));

        // Un vrai nom pris dans le même bloc reste masqué…
        let texte = "Signature\n\nClaire Martin";
        let e = rogner(texte, vec![entite_sur(texte, "PERSON", texte)], None);
        assert_eq!(to_terms(texte, &e), vec![("PERSON".to_string(), "Claire Martin".to_string())]);
        // … et un nom replié sur la ligne suivante n'est pas coupé.
        let texte = "Claire\nMartin";
        assert_eq!(rogner(texte, vec![entite_sur(texte, "PERSON", texte)], None).len(), 1);
    }

    /// Le cas du 18/12/2026 : « Fait à Lyon » devenait « [PERSON_3] à [LOC_1] ».
    #[test]
    fn la_cloture_d_un_acte_n_est_pas_une_personne() {
        let texte = "Fait à Lyon, le 18/12/2026";
        assert_eq!(
            to_terms(
                texte,
                &[entite_sur(texte, "PERSON", "Fait"), entite_sur(texte, "LOCATION", "Lyon")]
            ),
            vec![("LOC".to_string(), "Lyon".to_string())]
        );
        // Dans un nom complet, le mot ne protège personne : le nom est masqué.
        let texte = "Madame Julie Fait";
        assert_eq!(
            to_terms(texte, &[entite_sur(texte, "PERSON", "Julie Fait")]),
            vec![("PERSON".to_string(), "Julie Fait".to_string())]
        );
    }

    /// La forme juridique reste hors du jeton : avec ou sans elle, la société
    /// garde le même.
    #[test]
    fn une_organisation_perd_sa_forme_juridique() {
        let texte = "contrat avec Atelier Morel SAS";
        assert_eq!(
            to_terms(texte, &[entite_sur(texte, "ORGANIZATION", "Atelier Morel SAS")]),
            org("Atelier Morel")
        );
        let texte = "Acme, Inc.";
        assert_eq!(
            to_terms(texte, &[entite_sur(texte, "ORGANIZATION", "Acme, Inc")]),
            org("Acme")
        );
    }

    /// Le recul ne reprend ni un mot de facture, ni un mot en minuscules, ni
    /// un mot à ponctuation collée.
    #[test]
    fn le_recul_s_arrete_a_ce_qui_n_est_pas_un_nom() {
        let texte = "Invoice CloudNest Hosting";
        assert_eq!(
            to_terms(texte, &[entite_sur(texte, "ORGANIZATION", "Hosting")]),
            org("CloudNest Hosting")
        );
        let texte = "Dear, Brightwood Consulting";
        assert_eq!(
            to_terms(texte, &[entite_sur(texte, "ORGANIZATION", "Consulting")]),
            org("Brightwood Consulting")
        );
        // Un « & » que rien de nommé ne précède n'est pas repris.
        let texte = "terms & Sons LLC";
        assert_eq!(
            to_terms(texte, &[entite_sur(texte, "ORGANIZATION", "LLC")]),
            org("Sons")
        );
    }

    /// Sans nom devant lui, un suffixe reste un mot ordinaire : rien n'est masqué.
    #[test]
    fn un_suffixe_sans_nom_devant_lui_n_est_pas_masque() {
        for texte in [
            "Consulting services are billed monthly.",
            "our consulting and Hosting plans",
            "Invoice Hosting",
        ] {
            let mot = if texte.contains("Consulting") { "Consulting" } else { "Hosting" };
            assert!(
                to_terms(texte, &[entite_sur(texte, "ORGANIZATION", mot)]).is_empty(),
                "« {texte} »"
            );
        }
    }

    /// Une organisation que le modèle a rendue entière n'est pas étendue.
    #[test]
    fn une_organisation_deja_nommee_ne_recule_pas() {
        let texte = "Contact Acme Hosting for details";
        assert_eq!(
            to_terms(texte, &[entite_sur(texte, "ORGANIZATION", "Acme Hosting")]),
            org("Acme Hosting")
        );
        // Et seul le type ORG recule : un lieu reste où le modèle l'a posé.
        let texte = "Brightwood Lyon";
        assert_eq!(
            to_terms(texte, &[entite_sur(texte, "LOCATION", "Lyon")]),
            vec![("LOC".to_string(), "Lyon".to_string())]
        );
    }

    /// Bug du 07/12/2026 : ce que le modèle français rend sur une facture
    /// anglaise. Seules les deux vraies entités doivent atteindre le coffre.
    #[test]
    fn les_faux_positifs_d_une_facture_n_atteignent_pas_le_coffre() {
        let texte = "Acme Hosting, Austin, TX\nSubtotal 32.78 EUR\nVAT 20%";
        let entites = [
            entite_sur(texte, "ORGANIZATION", "Acme Hosting"),
            entite_sur(texte, "LOCATION", "Austin"),
            entite_sur(texte, "ORGANIZATION", "TX"),
            entite_sur(texte, "LOCATION", "Subtotal"),
            entite_sur(texte, "LOCATION", "EUR"),
            entite_sur(texte, "ORGANIZATION", "VAT"),
        ];
        assert_eq!(
            to_terms(texte, &entites),
            vec![
                ("ORG".to_string(), "Acme Hosting".to_string()),
                ("LOC".to_string(), "Austin".to_string()),
            ]
        );
    }

    /// Bug du 07/12/2026 : le pronom anglais d'une transcription sortait en
    /// PERSON, et les réponses affichaient « I présente ».
    #[test]
    fn un_pronom_n_atteint_pas_le_coffre() {
        let texte = "I upload my invoice. Il presente le produit.";
        let entites = [entite_sur(texte, "PERSON", "I"), entite_sur(texte, "PERSON", "Il")];
        assert!(to_terms(texte, &entites).is_empty());
    }

    /// La seconde passe adoucit « TOTAL TTC » en « Total Ttc », que le modèle
    /// peut lire comme un prénom suivi d'un nom.
    #[test]
    fn un_en_tete_de_facture_en_capitales_n_est_pas_un_nom() {
        assert!(noms_en_capitales("TOTAL TTC", &[entite("PERSON", 0, 9)]).is_empty());
        // Un vrai nom en capitales, lui, passe toujours.
        assert_eq!(
            noms_en_capitales("MAMADOU SOUMARE", &[entite("PERSON", 0, 15)]),
            vec![("PERSON".to_string(), "MAMADOU SOUMARE".to_string())]
        );
    }

    /// Le cas du 18/12/2026 : le NIR collé au nom trompait le modèle. Le texte
    /// lu ne garde que le nom, au même nombre de caractères.
    #[test]
    fn le_modele_ne_lit_pas_les_donnees_a_format_strict() {
        let texte = "Né à Évry : Julie Robert 2 79 11 69 384 027 ; julie@exemple.fr";
        let (lu, efface) = effacer_formats_stricts(texte).expect("NIR et e-mail présents");
        assert_eq!(lu.chars().count(), texte.chars().count());
        assert_eq!(efface.len(), texte.chars().count());
        assert_eq!(
            lu.trim_end(),
            "Né à Évry : Julie Robert                    ;"
        );
        // Les offsets du texte lu désignent le nom dans le texte d'origine.
        let debut = texte.chars().position(|c| c == 'J').unwrap();
        let e = rogner(
            texte,
            vec![entite("PERSON", debut, debut + 12)],
            Some(&efface),
        );
        assert_eq!(
            to_terms(texte, &e),
            vec![("PERSON".to_string(), "Julie Robert".to_string())]
        );
        assert!(effacer_formats_stricts("Julie Robert habite à Lyon.").is_none());
        // Chaque donnée est effacée, où qu'elle soit, et rien d'autre.
        let texte = "Éric : 06 12 34 56 78, éric@exemple.fr ; Zoé : 07 98 76 54 32 — fin";
        let (lu, _) = effacer_formats_stricts(texte).unwrap();
        assert_eq!(lu, "Éric :               ,                 ; Zoé :                — fin");
    }

    /// Garde-fou : une entité qui enjamberait une donnée effacée est coupée en
    /// deux, au lieu d'emporter le numéro et d'être écartée en entier.
    #[test]
    fn une_entite_qui_enjambe_un_numero_est_coupee_autour() {
        let texte = "Julie Robert 06 12 34 56 78 Paul Martin";
        let (_, efface) = effacer_formats_stricts(texte).unwrap();
        let tout = texte.chars().count();
        let e = rogner(texte, vec![entite("PERSON", 0, tout)], Some(&efface));
        assert_eq!(
            to_terms(texte, &e),
            vec![
                ("PERSON".to_string(), "Julie Robert".to_string()),
                ("PERSON".to_string(), "Paul Martin".to_string()),
            ]
        );
        // Sans rien d'effacé, les entités passent telles quelles.
        assert_eq!(rogner(texte, vec![entite("PERSON", 0, 12)], None).len(), 1);
    }

    /// Le cas du 18/12/2026 : « carte Vitale » devenait « carte [PERSON_8] ».
    #[test]
    fn la_carte_vitale_n_est_pas_une_personne() {
        for (texte, mot) in [
            ("Voici sa carte Vitale.", "Vitale"),
            ("Présentez la Carte Vitale", "Vitale"),
            ("carte vitale", "vitale"),
        ] {
            let e = entite_sur(texte, "PERSON", mot);
            assert!(to_terms(texte, &[e]).is_empty(), "« {texte} »");
        }
        // L'expression entière, rendue en lieu (mesuré le 18/12/2026).
        let texte = "Claire Martin, carte Vitale à jour.";
        let e = entite_sur(texte, "LOCATION", "carte Vitale");
        assert!(to_terms(texte, &[e]).is_empty());
        // Ailleurs, Vitale reste un nom de famille.
        for (texte, nom) in [
            ("Écrire à Marco Vitale.", "Marco Vitale"),
            ("Madame Vitale arrive.", "Vitale"),
        ] {
            assert_eq!(
                to_terms(texte, &[entite_sur(texte, "PERSON", nom)]),
                vec![("PERSON".to_string(), nom.to_string())],
                "« {texte} »"
            );
        }
    }

    #[test]
    fn seules_les_personnes_sont_reprises_de_la_seconde_passe() {
        // Ni les organisations ni les lieux ne gagnent a l'adoucissement.
        let e = [entite("ORG", 0, 16), entite("LOCATION", 0, 16)];
        assert!(noms_en_capitales("SOCIETE GENERALE", &e).is_empty());
    }

    /// Relevé en production le 23/12/2026 : la réponse affichait « L'employeur
    /// est L'employeur Atelier Morel SAS », l'étiquette du tableau étant
    /// entrée dans le nom de la société.
    #[test]
    fn l_etiquette_du_champ_n_entre_pas_dans_le_nom_de_la_societe() {
        let orgs = |texte: &str| -> Vec<String> {
            societes(texte).into_iter().map(|(_, v)| v).collect()
        };
        assert_eq!(
            orgs("L'employeur Atelier Morel SAS, dont le siège social est situé 12 quai des Chartrons"),
            vec!["Atelier Morel"]
        );
        assert_eq!(orgs("L’acquéreur Durand & Fils SARL"), vec!["Durand & Fils"]);
        assert_eq!(orgs("Le Bailleur Immo Sud SCI"), vec!["Immo Sud"]);
        // Un nom qui commence par un article élidé reste entier.
        assert_eq!(orgs("L'Occitane Provence SA"), vec!["L'Occitane Provence"]);
    }

    /// Même relevé : « Convention collective applicable Syntec » partait d'un
    /// bloc dans un jeton, et « Développeur web », « Rémunération » en étaient
    /// chacun un.
    #[test]
    fn une_etiquette_ou_un_metier_ne_sont_pas_des_organisations() {
        let texte = "Le salarié est engagé en qualité de Développeur web confirmé.\n\
                     Convention collective applicable Syntec (IDCC 1486)\n\
                     Rémunération brute mensuelle 3 200,00 EUR";
        let entites = [
            entite_sur(texte, "ORGANIZATION", "Développeur web"),
            entite_sur(texte, "ORGANIZATION", "Convention collective applicable Syntec"),
            entite_sur(texte, "ORGANIZATION", "Rémunération"),
        ];
        assert_eq!(to_terms(texte, &entites), vec![("ORG".to_string(), "Syntec".to_string())]);
    }

    /// Même relevé : « Lieu de travail Bordeaux » partait en clair, le modèle
    /// ne reconnaissant pas une ville dans la ligne d'un tableau.
    #[test]
    fn un_lieu_annonce_par_son_etiquette_est_releve() {
        let lieux = |texte: &str| -> Vec<String> {
            lieux_etiquetes(texte).into_iter().map(|(_, v)| v).collect()
        };
        assert_eq!(
            lieux("Lieu de travail Bordeaux, télétravail partiel possible"),
            vec!["Bordeaux"]
        );
        assert_eq!(lieux("Lieu de travail : Paris La Défense"), vec!["Paris La Défense"]);
        assert_eq!(lieux("LIEU DE NAISSANCE Le Havre"), vec!["Le Havre"]);
        assert_eq!(lieux("Ville : Aix-en-Provence\nCommune: Pau"), vec!["Aix-en-Provence", "Pau"]);
        assert_eq!(lieux("née à Saint-Étienne, de nationalité française"), vec!["Saint-Étienne"]);
        assert_eq!(lieux("né(e) à Pau et né à Pau"), vec!["Pau"]);
        // Tableau mis à plat : le lieu s'arrête à l'étiquette suivante.
        assert_eq!(lieux("Lieu de naissance Pau Nationalité française"), vec!["Pau"]);
        // Rien qui soit un endroit, ou pas d'étiquette qui en annonce un.
        for texte in [
            "Lieu de travail Télétravail complet",
            "Lieu de travail à définir",
            "Lieu de travail La",
            "La ville Lumière",
            "en ville Samedi",
            "Il est né le 14/03/1994",
            "Milieu de travail Agréable",
        ] {
            assert!(lieux(texte).is_empty(), "{texte} : {:?}", lieux(texte));
        }
    }
}
