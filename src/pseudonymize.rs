//! Logique de pseudonymisation réversible.
//!
//! - `pseudonymize` : détecte les données sensibles (regex + termes fournis),
//!   les remplace par des jetons `[TYPE_N]`, et chiffre la valeur réelle dans le coffre.
//! - `depseudonymize` : retrouve chaque jeton et le remplace par sa valeur déchiffrée.
//!
//! Cohérence : une même valeur reçoit toujours le même jeton (déduplication par
//! **blind index**, cf. [`crate::keys`]), pour que le LLM garde le fil au sein d'un
//! document — et désormais aussi d'une requête à l'autre dès que le store est
//! persistant (Phase 2).
//!
//! La persistance passe par le trait [`VaultStore`] : ni le clair ni les clés ne
//! transitent par le store.

use crate::adresse;
use crate::categories::Categorie;
use crate::error::VaultError;
use crate::normalize;
use crate::keys::Keyring;
use crate::store::VaultStore;
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Terme nommé fourni par l'appelant (nom de personne, organisation, etc.)
/// que la regex seule ne sait pas détecter.
pub struct CustomTerm {
    pub typ: String,
    pub value: String,
}

/// Les types que la détection automatique sait produire.
pub const TYPES_DETECTES: &[&str] = &[
    "PERSON", "ORG", "LOC", "ADDRESS", "EMAIL", "PHONE", "IBAN", "CARD", "NIR",
];

/// Les catégories que l'appelant demande de **laisser en clair**.
///
/// L'option se dit dans ce sens, et non « ne masquer que… », pour que l'oubli
/// reste du bon côté : sans elle tout est masqué.
///
/// Seules les catégories de [`Categorie`] se choisissent : pays, banques,
/// hôpitaux. Les types de [`TYPES_DETECTES`] sont masqués d'office — la 0.5.27
/// permettait de les laisser en clair, noms de personnes et numéros de sécurité
/// sociale compris, ce qui a été retiré le 24/12/2026.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TypesEnClair(Vec<Categorie>);

impl TypesEnClair {
    /// Lit les noms fournis par l'appelant, sans tenir compte de la casse ; un
    /// nom vide est ignoré. Un nom inconnu est refusé : ignoré, il laisserait
    /// croire à l'appelant que son choix est appliqué. Un type masqué d'office
    /// l'est aussi, pour la même raison.
    pub fn lire<'a>(noms: impl IntoIterator<Item = &'a str>) -> Result<Self, String> {
        let mut categories = Vec::new();
        for nom in noms.into_iter().map(str::trim).filter(|n| !n.is_empty()) {
            match Categorie::lire(nom) {
                Some(c) if categories.contains(&c) => {}
                Some(c) => categories.push(c),
                None if TYPES_DETECTES.iter().any(|t| t.eq_ignore_ascii_case(nom)) => {
                    return Err(format!(
                        "le type « {nom} » est toujours masqué. Seuls peuvent être laissés \
                         en clair : {}.",
                        Categorie::liste()
                    ))
                }
                None => {
                    return Err(format!(
                        "catégorie « {nom} » inconnue. Peuvent être laissés en clair : {}.",
                        Categorie::liste()
                    ))
                }
            }
        }
        Ok(TypesEnClair(categories))
    }

    /// Le choix enregistré dans un compte. Un nom que cette version ne connaît
    /// pas est ignoré, donc masqué : le compte doit rester utilisable.
    pub fn du_compte(noms: &[String]) -> Self {
        TypesEnClair(
            Categorie::TOUTES
                .into_iter()
                .filter(|c| noms.iter().any(|n| n == c.nom()))
                .collect(),
        )
    }

    pub fn noms(&self) -> Vec<String> {
        self.0.iter().map(|c| c.nom().to_string()).collect()
    }

    /// Cette valeur détectée est-elle d'une catégorie laissée en clair ?
    pub fn laisse(&self, typ: &str, value: &str) -> bool {
        !self.0.is_empty()
            && crate::categories::de(typ, value).is_some_and(|c| self.0.contains(&c))
    }

    /// Retire de `trouves` — ce que la détection a relevé dans `text` — les
    /// valeurs que l'appelant laisse en clair.
    ///
    /// Un nom relevé **à l'intérieur** d'une telle valeur part avec elle :
    /// « Hôpital Édouard Herriot » laissé lisible ne doit pas devenir « Hôpital
    /// `[PERSON_1]` ». Sauf s'il figure aussi ailleurs dans le texte : il
    /// désigne alors peut-être quelqu'un, et dans le doute il reste masqué
    /// partout.
    ///
    /// De même pour la ville d'un hôpital, que le modèle rend souvent seule :
    /// « Bordeaux » dans « CHU de Bordeaux ». Jamais pour une personne : « la
    /// clinique du docteur Roussel » garde son jeton.
    pub fn trier(&self, text: &str, trouves: Vec<CustomTerm>) -> Vec<CustomTerm> {
        let mut laissees: Vec<&str> = trouves
            .iter()
            .filter(|t| self.laisse(&t.typ, &t.value))
            .map(|t| t.value.as_str())
            .collect();
        if self.0.contains(&Categorie::Hopital) {
            for t in trouves.iter().filter(|t| matches!(t.typ.as_str(), "LOC" | "ORG")) {
                for (i, valeur) in text.match_indices(t.value.as_str()) {
                    let fin = i + valeur.len();
                    let mot_entier = !text[fin..].starts_with(char::is_alphanumeric);
                    if let Some(debut) =
                        crate::categories::debut_d_hopital(&text[..i]).filter(|_| mot_entier)
                    {
                        laissees.push(&text[debut..fin]);
                    }
                }
            }
        }
        if laissees.is_empty() {
            return trouves;
        }
        // Une valeur relevée à chaque occurrence n'est retirée qu'une fois :
        // la fois suivante ne trouverait plus rien, après avoir relu et
        // recopié tout le texte. Seule une valeur à cheval sur deux lignes
        // peut reparaître une fois ses voisines retirées ; elle est rejouée.
        let mut vues = HashSet::new();
        laissees.retain(|v| v.is_empty() || v.contains('\n') || vues.insert(*v));
        let mut ailleurs = text.to_string();
        for valeur in &laissees {
            ailleurs = ailleurs.replace(valeur, "\n");
        }
        let garde: Vec<bool> = trouves
            .iter()
            .map(|t| {
                !laissees.iter().any(|l| l.contains(t.value.as_str()))
                    || (!laissees.contains(&t.value.as_str()) && ailleurs.contains(&t.value))
            })
            .collect();
        let mut garde = garde.into_iter();
        trouves.into_iter().filter(|_| garde.next().unwrap_or(true)).collect()
    }
}

/// Une espace, insécables comprises (un PDF en produit volontiers).
const BLANC: &str = r"[ \t\u{a0}\u{202f}]";

/// Un saut de ligne, entouré d'au plus deux espaces de chaque côté : ce que
/// laisse une marge de PDF au milieu d'un numéro. Un seul saut : une ligne
/// vide sépare deux paragraphes, pas deux moitiés d'un numéro.
fn saut_de_ligne() -> String {
    format!(r"{BLANC}{{0,2}}\r?\n{BLANC}{{0,2}}")
}

/// Détecteurs pour les données à format strict. L'ordre compte : on traite
/// EMAIL/IBAN/CARD avant PHONE pour éviter les faux positifs sur des suites de chiffres.
///
/// **E-mail : le domaine ne peut pas finir par un point.** Il s'écrit en
/// labels séparés par des points, `(?:\.[\w-]+)+`, et non d'une classe qui
/// accepte le point n'importe où. Avec l'ancienne forme, une adresse en fin de
/// phrase emportait le point final dans sa valeur : « …@exemple.fr. » et
/// « …@exemple.fr » recevaient deux jetons, et un modèle interrogé sur la
/// personne répondait qu'elle avait deux adresses (constaté le 13/12/2026).
///
/// **Téléphone : `+33` peut être suivi d'un espace ou d'un point.** C'est
/// l'écriture courante, « +33 6 12 34 56 78 » ; sans cette tolérance le numéro
/// n'était pas détecté du tout et partait en clair.
///
/// **NIR (numéro de sécurité sociale français).** Sexe, année, mois, département
/// (ou `2A`/`2B`), commune, ordre, puis la clé facultative : treize ou quinze
/// chiffres, groupés ou d'un bloc. Aucun détecteur ne le couvrait, et c'est un
/// modèle de langage qui l'a fait remarquer en le lisant en clair dans un
/// dossier par ailleurs masqué (13/12/2026). Le mois refuse `00` et `13` à
/// `19`, ce qui écarte l'essentiel des suites de chiffres quelconques.
///
/// **Le NIR peut être coupé par un retour à la ligne.** Un PDF met en page le
/// numéro et le replie où tombe la marge : le texte extrait portait
/// « 2 85 07 75\n 123 456 78 », que l'ancienne regex — une espace au plus
/// entre deux groupes — ne reconnaissait pas, et le numéro partait en clair
/// dans un accord de confidentialité (constaté le 18/12/2026). Entre deux
/// groupes : jusqu'à deux espaces (y compris insécables, qu'un PDF produit
/// volontiers), et au plus un saut de ligne. Le jeton ne change pas : la
/// forme indexée d'un NIR ne garde que ses chiffres.
///
/// **Le téléphone et l'IBAN aussi.** Même repli, même fuite : un séparateur
/// peut être un saut de ligne. Pour l'IBAN, le groupe qui suit un saut de ligne
/// doit contenir un chiffre — sinon le premier mot en capitales de la ligne
/// suivante (« BIC », « LE CLIENT ») serait pris pour la fin du numéro. Les
/// jetons ne changent pas : téléphone et IBAN sont indexés sur leurs seuls
/// caractères alphanumériques.
///
/// **Tirets, points, barres, indicatif.** Mesuré le 19/12/2026 : le NIR
/// « 2-85-07-75-123-456-78 », les téléphones « 06-23-45-67-89 »,
/// « 06/23/45/67/89 », « 0033 6… » et « +33 (0)6… » partaient en clair. Dans un
/// téléphone, tirets et barres doivent séparer TOUS les groupes : mêlés aux
/// espaces, ils feraient de « 01/08/2026 12:30 » un numéro.
///
/// Ces regex ne s'emploient qu'à travers [`donnees_strictes`], qui borne
/// l'IBAN et écarte les dates.
static PATTERNS: Lazy<Vec<(&'static str, Regex)>> = Lazy::new(|| {
    let saut = saut_de_ligne();
    // NIR : jusqu'à deux espaces, puis au plus un saut de ligne, un tiret, un
    // point ou une barre.
    let sep_nir = format!(r"{BLANC}{{0,2}}(?:(?:\r?\n|[-.\u{{2011}}/]){BLANC}{{0,2}})?");
    // Téléphone : une espace ou un point, ou un saut de ligne.
    let sep_tel = format!(r"(?:[.\u{{a0}}\u{{202f}} ]|{saut})?");
    // Indicatif français : « +33 » ou « 0033 », suivi ou non de « (0) ».
    let telephone = {
        let souple = format!(
            r"(?:(?:\+|\b00)33{sep_tel}(?:\(0\){sep_tel})?|0)[1-9](?:{sep_tel}\d{{2}}){{4}}"
        );
        let uniforme = |sep: &str| {
            format!(
                r"(?:(?:\+|\b00)33[ {sep}]?(?:\(0\)[ {sep}]?)?|\b0)[1-9](?:[{sep}]\d{{2}}){{4}}\b"
            )
        };
        [souple, uniforme(r"\-\u{2011}"), uniforme("/")].join("|")
    };
    // IBAN : un groupe de 2 à 4 caractères ; après un saut de ligne, il doit
    // contenir un chiffre (énuméré : le moteur n'a pas d'anticipation).
    let groupe_chiffre = r"(?:\d[A-Z0-9]{1,3}|[A-Z]\d[A-Z0-9]{0,2}|[A-Z]{2}\d[A-Z0-9]?|[A-Z]{3}\d)";
    let groupe_iban = format!(r"(?:[ \u{{a0}}\u{{202f}}]?[A-Z0-9]{{2,4}}|{saut}{groupe_chiffre})");
    vec![
        (
            "NIR",
            Regex::new(
                &r"\b[12]_\d{2}_(?:0[1-9]|1[0-2]|[2-9]\d)_(?:\d{2}|2[AB])_\d{3}_\d{3}(?:_\d{2})?\b"
                    .replace('_', &sep_nir),
            )
            .unwrap(),
        ),
        ("EMAIL", Regex::new(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+").unwrap()),
        (
            "IBAN",
            Regex::new(&format!(r"\b[A-Z]{{2}}\d{{2}}{groupe_iban}{{2,7}}\b")).unwrap(),
        ),
        ("CARD", Regex::new(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b").unwrap()),
        (
            "PHONE",
            Regex::new(&telephone).unwrap(),
        ),
    ]
});

/// Longueur d'un IBAN selon son pays (ISO 13616), pour les pays SEPA.
const LONGUEURS_IBAN: &[(&str, usize)] = &[
    ("AD", 24), ("AT", 20), ("BE", 16), ("BG", 22), ("CH", 21), ("CY", 28), ("CZ", 24),
    ("DE", 22), ("DK", 18), ("EE", 20), ("ES", 24), ("FI", 18), ("FR", 27), ("GB", 22),
    ("GI", 23), ("GR", 27), ("HR", 21), ("HU", 28), ("IE", 22), ("IS", 26), ("IT", 27),
    ("LI", 21), ("LT", 20), ("LU", 20), ("LV", 21), ("MC", 27), ("MT", 31), ("NL", 18),
    ("NO", 15), ("PL", 28), ("PT", 25), ("RO", 24), ("SE", 24), ("SI", 19), ("SK", 24),
    ("SM", 27), ("VA", 22),
];

/// Nombre d'octets de `valeur` qui appartiennent vraiment à l'IBAN.
///
/// La regex ne connaît pas la longueur : dans « …7890 189⏎06 23 45 67 89 »,
/// elle prenait « 06 » pour un dernier groupe. L'IBAN changeait de jeton selon
/// ce qui le suivait et, pire, le téléphone ainsi amputé n'était plus reconnu :
/// « 23 45 67 89 » partait en clair (mesuré le 19/12/2026).
fn longueur_utile_iban(valeur: &str) -> usize {
    let Some((_, attendue)) = LONGUEURS_IBAN.iter().find(|(pays, _)| valeur.starts_with(pays))
    else {
        return valeur.len();
    };
    valeur
        .char_indices()
        .filter(|(_, c)| c.is_ascii_alphanumeric())
        .nth(attendue - 1)
        .map_or(valeur.len(), |(i, c)| i + c.len_utf8())
}

/// Si ce que la regex a pris pour un téléphone est une date suivie d'un nombre
/// (« 01.08.2026 12:30 », « 21.08.2026 06 23… »), la longueur de la date.
///
/// Un téléphone ne s'écrit jamais avec quatre chiffres d'affilée au milieu de
/// groupes séparés : c'est l'année.
fn longueur_de_date(avant: &str, valeur: &str) -> Option<usize> {
    static DATE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"^(\d{2}[. ]\d{2}[. ](?:19|20)\d{2})[^\d]").unwrap());
    static MOIS_ANNEE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"^(\d{2}[. ](?:19|20)\d{2})[^\d]").unwrap());
    static JOUR: Lazy<Regex> = Lazy::new(|| Regex::new(r"\d[. ]$").unwrap());
    DATE.captures(valeur)
        .or_else(|| MOIS_ANNEE.captures(valeur).filter(|_| JOUR.is_match(avant)))
        .and_then(|c| c.get(1))
        .map(|m| m.end())
}

/// Les données à format strict de `text` : type, début, fin (octets).
fn donnees_strictes(text: &str) -> Vec<(&'static str, usize, usize)> {
    let mut out = Vec::new();
    for (typ, rx) in PATTERNS.iter() {
        let mut pos = 0;
        while let Some(m) = rx.find_at(text, pos) {
            if *typ == "PHONE" {
                if let Some(n) = longueur_de_date(&text[..m.start()], m.as_str()) {
                    // On reprend juste après la date : un vrai numéro peut suivre.
                    pos = m.start() + n;
                    continue;
                }
            }
            let fin = match *typ {
                "IBAN" => m.start() + longueur_utile_iban(m.as_str()),
                _ => m.end(),
            };
            out.push((*typ, m.start(), fin));
            pos = fin;
        }
    }
    out
}

/// Plages d'octets des données à format strict (NIR, e-mail, IBAN, carte,
/// téléphone) : celles que les regex masquent quoi que dise le NER. Voir
/// `ner::effacer_formats_stricts`, qui les retire du texte lu par le modèle.
pub fn plages_strictes(text: &str) -> Vec<(usize, usize)> {
    donnees_strictes(text).into_iter().map(|(_, debut, fin)| (debut, fin)).collect()
}

/// Le nom d'un jeton, sans crochets, et rien d'autre.
static NOM_DE_JETON: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[A-Z]+_\d+$").unwrap());

/// Reconnaît un jeton écrit exactement, `[TYPE_N]`.
static TOKEN_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\[([A-Z]+_\d+)\]").unwrap());

/// Tout ce qui, dans une réponse, peut être un jeton recopié de travers.
///
/// Un modèle ne rend pas toujours `[PERSON_1]` tel qu'il l'a reçu. Mesuré le
/// 22/12/2026 : sur six écritures approchantes, une seule était restituée
/// (`**[PERSON_1]**`), et les cinq autres traversaient la restitution sans
/// même figurer dans `unresolved`.
///
/// Deux familles, que la restitution traite différemment :
///
/// 1. **Les deux crochets sont là.** La casse, le séparateur et les
///    échappements Markdown peuvent varier : `[person_1]`, `[PERSON 1]`,
///    `\[PERSON\_1\]`. Les crochets délimitent la mention sans ambiguïté, et
///    chacune de ces écritures ne désigne qu'un nom de jeton possible.
/// 2. **Un crochet manque, ou les deux** : `PERSON_1`, `[PERSON_1`. Seule
///    l'écriture exacte du nom est alors relevée, et elle n'est jamais
///    restituée — voir [`Vault::depseudonymize_detaille`].
static MENTION_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(concat!(
        r"\\?\[([A-Za-z]+)(?:\\?_|[ \u{a0}\u{202f}])(\d+)\\?\]",
        r"|(?:\\?\[)?\b([A-Z]+)\\?_(\d+)\b",
    ))
    .unwrap()
});

/// Au-delà, une écriture approchante n'est plus lue comme un jeton : aucun
/// numéro attribué n'a autant de chiffres.
const NUMERO_MAX: usize = 10;

/// Un jeton est-il écrit, exactement, dans ce texte ?
pub fn contient_un_jeton(text: &str) -> bool {
    TOKEN_RE.is_match(text)
}

/// Début du code postal français qui précède, sur la même ligne, la position
/// `fin` — ou `None` si ce qui précède n'en est pas un.
///
/// Cinq chiffres, une ou deux espaces, et rien de collé devant : ni lettre ni
/// chiffre, ni la virgule ou le point d'un nombre décimal.
fn code_postal_avant(text: &str, fin: usize) -> Option<usize> {
    let avant = &text[..fin];
    let sans_blanc = avant.trim_end_matches([' ', '\t', '\u{a0}', '\u{202f}']);
    let blancs = avant[sans_blanc.len()..].chars().count();
    if blancs == 0 || blancs > 2 || sans_blanc.len() < 5 {
        return None;
    }
    let debut = sans_blanc.len() - 5;
    if !sans_blanc.is_char_boundary(debut) {
        return None;
    }
    let code = &sans_blanc[debut..];
    // « 00 » n'ouvre aucun code postal.
    if !code.bytes().all(|b| b.is_ascii_digit()) || code.starts_with("00") {
        return None;
    }
    let mut devant = sans_blanc[..debut].chars().rev();
    match (devant.next(), devant.next()) {
        (Some(c), _) if c.is_alphanumeric() => None,
        (Some('.' | ','), Some(c)) if c.is_ascii_digit() => None,
        _ => Some(debut),
    }
}

/// Rattache à un lieu le code postal qui le précède.
///
/// Le NER étiquette la commune et laisse le code postal devant elle : « 69003
/// [LOC_3] ». Le module d'adresses ne le rattrape que derrière un numéro de
/// voie, et refuse à raison de masquer tout nombre de cinq chiffres suivi d'un
/// mot capitalisé (« 35000 Euros »). Ici, le mot qui suit **est** un lieu
/// détecté : le nombre devant lui est son code postal. Mesuré le 22/12/2026
/// sur « rue des Lilas, 69003 Lyon » et « Le siège est à 69003 Lyon ».
fn rattacher_codes_postaux(text: &str, hits: &mut [Hit]) {
    for h in hits.iter_mut().filter(|h| h.typ == "LOC") {
        if let Some(debut) = code_postal_avant(text, h.start) {
            h.start = debut;
            h.value = text[h.start..h.end].to_string();
        }
    }
}

/// Plages d'octets occupées par des jetons `[TYPE_N]` déjà présents.
///
/// Elles sont soustraites à la détection : sans cela, le NER prend le **nom**
/// du jeton pour une donnée et le re-masque sous son propre nom. Constaté en
/// production le 11/11/2026 : le coffre contenait une entrée `LOC_3` dont la
/// valeur déchiffrée était la chaîne « LOC_3 ». Le compteur étant séquentiel
/// par (espace, type), un texte réingéré portant `[LOC_1] [LOC_2] [LOC_3]`
/// dans l'ordre produit ce point fixe, et la valeur d'origine est perdue.
fn plages_jetonnees(text: &str) -> Vec<(usize, usize)> {
    TOKEN_RE
        .find_iter(text)
        .map(|m| (m.start(), m.end()))
        .collect()
}

/// Noms des jetons déjà présents dans un texte, sans doublon et sans crochets.
/// Sert à la journalisation : un appel de masquage portant des jetons signale
/// soit un historique de conversation (normal), soit une réingestion de texte
/// déjà masqué (à surveiller).
pub fn jetons_presents(text: &str) -> Vec<String> {
    let mut vus = HashSet::new();
    TOKEN_RE
        .captures_iter(text)
        .filter_map(|c| c.get(1).map(|g| g.as_str().to_string()))
        .filter(|t| vus.insert(t.clone()))
        .collect()
}

/// Lettre ou chiffre d'une écriture qui sépare ses mots par des espaces.
///
/// Les idéogrammes et les écritures sans casse (chinois, japonais, arabe,
/// hébreu…) n'en sont pas : un nom chinois est collé à ses voisins sans que
/// cela en fasse un fragment de mot, et lui imposer une frontière le
/// laisserait partir en clair.
fn lettre_de_mot(c: char) -> bool {
    c.is_ascii_alphanumeric() || c.is_lowercase() || c.is_uppercase()
}

/// Dit si la plage `[start, end)` tombe sur des frontières de mot.
///
/// Un terme ne se reconnaît qu'en mot entier. Sans cela, la valeur « I » —
/// le pronom anglais, que le modèle français prend pour une personne —
/// remplaçait le « I » de chaque « Il » : le contexte devenait
/// « [PERSON_4]l présente », le modèle de langage reprenait le jeton comme un
/// nom, et l'utilisateur lisait « I présente » (constaté le 07/12/2026 sur des
/// réponses vidéo et audio). Même défaut, moins visible, pour « Marie » dans
/// « Mariette » ou « Lyon » dans « Lyonnaise ».
///
/// Seule une jonction lettre-contre-lettre est refusée : un terme qui commence
/// ou finit par une ponctuation n'a pas de frontière à respecter de ce côté.
fn mot_entier(text: &str, start: usize, end: usize) -> bool {
    let colle = |gauche: Option<char>, droite: Option<char>| {
        matches!((gauche, droite), (Some(g), Some(d)) if lettre_de_mot(g) && lettre_de_mot(d))
    };
    let valeur = &text[start..end];
    !colle(text[..start].chars().next_back(), valeur.chars().next())
        && !colle(valeur.chars().next_back(), text[end..].chars().next())
}

/// Écrit une valeur comme le contenu d'une chaîne JSON, sans ses guillemets.
fn contenu_de_chaine_json(valeur: &str) -> String {
    // `to_string` d'une chaîne ne peut pas échouer ; le repli garde la valeur.
    let chaine = serde_json::to_string(valeur).unwrap_or_else(|_| format!("\"{valeur}\""));
    chaine[1..chaine.len() - 1].to_string()
}

/// Résultat détaillé d'une restitution.
///
/// `non_resolus` est la part de vérité qui manquait : un jeton qu'aucune entrée
/// du coffre ne couvre traverse la restitution tel quel et s'affiche à
/// l'utilisateur. Sans ce décompte, ni l'appelant ni l'exploitant ne peuvent
/// distinguer une restitution complète d'une restitution muette et partielle.
pub struct Restitution {
    pub texte: String,
    /// Nombre de jetons remplacés par leur valeur réelle (occurrences).
    pub resolus: usize,
    /// Jetons laissés tels quels, sans doublon et sans crochets. Causes
    /// possibles : mauvais espace de jetons, jeton inventé par le modèle,
    /// valeur chiffrée sous une clé maîtresse antérieure, ou jeton recopié
    /// sans ses crochets (`PERSON_1`, `[PERSON_1`), jamais restitué.
    pub non_resolus: Vec<String>,
}

/// Verdict d'une sonde de jeton. Jamais la valeur : seulement son sort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sonde {
    /// Aucun jeton de ce nom dans cet espace. Cause quasi systématique : le
    /// masquage a eu lieu dans un autre espace (sous-espace oublié).
    Absent,
    /// Jeton présent, mais chiffré sous une version de clé qui n'est plus
    /// chargée. La restitution le laisserait intact, comme s'il était inconnu.
    CleManquante,
    /// Jeton présent et déchiffrable : la restitution rend la valeur.
    Restituable,
}

/// Une correspondance détectée dans le texte : plage d'octets + type + valeur.
struct Hit {
    start: usize,
    end: usize,
    typ: String,
    value: String,
    /// Détecteur à format strict (regex : EMAIL, IBAN, CARD, PHONE, ADDRESS) par
    /// opposition aux termes fournis et au NER, qui sont probabilistes.
    ///
    /// Une adresse en est : « numéro + type de voie » n'est pas une devinette
    /// statistique, et elle doit primer sur le `LOC` que le NER pose sur la
    /// seule voie. Elle n'écarte pas pour autant ce `LOC`, elle l'absorbe —
    /// voir [`fusionner_adresses`].
    strict: bool,
}

/// Étend chaque adresse sur les lieux qui la chevauchent, puis écarte ces
/// lieux — désormais couverts par la plage de l'adresse.
///
/// Seuls les lieux sont absorbés. Une personne ou un courriel qui chevaucherait
/// une adresse relève d'une détection fausse, pas d'une adresse plus longue :
/// l'absorber rangerait sa valeur sous le type `ADDRESS`, et la même valeur
/// rencontrée ailleurs recevrait un autre jeton.
///
/// Les lieux sont pris dans l'ordre du texte, si bien qu'une adresse étendue par
/// le premier absorbe aussi celui qui ne la touchait qu'après extension.
fn fusionner_adresses(text: &str, hits: &mut Vec<Hit>) {
    let mut lieux: Vec<(usize, usize)> = hits
        .iter()
        .filter(|h| h.typ == "LOC")
        .map(|h| (h.start, h.end))
        .collect();
    if lieux.is_empty() {
        return;
    }
    lieux.sort_unstable();

    for h in hits.iter_mut().filter(|h| h.typ == "ADDRESS") {
        for (debut, fin) in &lieux {
            if h.start < *fin && *debut < h.end {
                h.start = h.start.min(*debut);
                h.end = h.end.max(*fin);
            }
        }
        h.value = text[h.start..h.end].to_string();
    }

    let adresses: Vec<(usize, usize)> = hits
        .iter()
        .filter(|h| h.typ == "ADDRESS")
        .map(|h| (h.start, h.end))
        .collect();
    hits.retain(|h| {
        h.typ != "LOC" || !adresses.iter().any(|(d, f)| h.start < *f && *d < h.end)
    });
}

/// Coffre logique : détient les clés (chiffrement + blind index) et délègue la
/// persistance à un [`VaultStore`] interchangeable (mémoire, Redis, …).
/// Où en est le rattachement des anciennes valeurs à leur jeton
/// ([`Vault::lancer_lien`]).
#[derive(Clone, Debug, PartialEq, serde::Serialize, utoipa::ToSchema)]
pub struct BilanLien {
    /// `jamais_lance`, `en_cours`, `termine` ou `echec`.
    pub etat: &'static str,
    /// `true` : rien n'a été écrit, les nombres disent ce qui le serait.
    pub simulation: bool,
    /// Espaces de jetons parcourus.
    pub espaces: usize,
    /// Valeurs examinées.
    pub examinees: usize,
    /// Valeurs déjà liées à leur jeton : laissées telles quelles.
    pub deja_liees: usize,
    /// Valeurs liées par ce passage (en simulation : qui le seraient).
    pub liees: usize,
    /// Valeurs chiffrées sous une clé qui n'est plus chargée : laissées
    /// telles quelles, elles étaient déjà illisibles.
    pub illisibles: usize,
    /// Valeurs qui ont changé entre leur lecture et leur écriture : laissées
    /// telles quelles, un nouveau passage les reprendra.
    pub modifiees: usize,
    pub erreur: Option<String>,
}

impl BilanLien {
    fn nouveau(etat: &'static str, simulation: bool) -> Self {
        BilanLien {
            etat,
            simulation,
            espaces: 0,
            examinees: 0,
            deja_liees: 0,
            liees: 0,
            illisibles: 0,
            modifiees: 0,
            erreur: None,
        }
    }
}

pub struct Vault {
    keyring: Keyring,
    store: Arc<dyn VaultStore>,
    lien: std::sync::Mutex<BilanLien>,
}

impl Vault {
    pub fn new(keyring: Keyring, store: Arc<dyn VaultStore>) -> Self {
        Vault {
            keyring,
            store,
            lien: std::sync::Mutex::new(BilanLien::nouveau("jamais_lance", true)),
        }
    }

    /// Lie à son jeton chaque valeur de `tenant` encore à l'ancien format.
    ///
    /// # Ce qui ne change pas
    ///
    /// Ni le nom des jetons, ni leur numérotation, ni les index : un texte déjà
    /// masqué — un document indexé ailleurs, une conversation — se restitue
    /// après exactement comme avant. Seule change la façon dont la valeur est
    /// chiffrée dans le store.
    ///
    /// # Précautions
    ///
    /// Chaque valeur est traitée seule. Le nouveau blob est relu avant d'être
    /// écrit, et il ne remplace l'ancien que si celui-ci n'a pas bougé depuis sa
    /// lecture. Une interruption laisse donc chaque valeur lisible, à l'ancien
    /// format ou au nouveau, et le passage se relance sans risque. Une valeur
    /// illisible (clé absente) n'est pas touchée.
    pub async fn lier_espace(
        &self,
        tenant: &str,
        simulation: bool,
        bilan: &mut BilanLien,
    ) -> Result<(), VaultError> {
        for (token, blob) in self.store.tokens(tenant).await? {
            if !NOM_DE_JETON.is_match(&token) {
                continue;
            }
            bilan.examinees += 1;
            if Keyring::est_lie(&blob) {
                bilan.deja_liees += 1;
                continue;
            }
            let Some(valeur) = self.keyring.decrypt(&blob, tenant, &token) else {
                bilan.illisibles += 1;
                continue;
            };
            let nouveau = self.keyring.encrypt(&valeur, tenant, &token);
            if self.keyring.decrypt(&nouveau, tenant, &token).as_deref() != Some(valeur.as_str()) {
                return Err(VaultError::Store(format!(
                    "relecture impossible après rechiffrement de {token} : rien n'a été écrit"
                )));
            }
            if simulation || self.store.replace_blob(tenant, &token, &blob, &nouveau).await? {
                bilan.liees += 1;
            } else {
                bilan.modifiees += 1;
            }
        }
        Ok(())
    }

    /// Où en est le dernier passage.
    pub fn etat_lien(&self) -> BilanLien {
        self.lien.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Lance, en tâche de fond, [`Self::lier_espace`] sur tous les espaces du
    /// store. `None` si un passage est déjà en cours.
    ///
    /// En tâche de fond parce qu'un store de quelques dizaines de milliers de
    /// valeurs dépasse le délai d'une requête : l'appelant suit l'avancement
    /// avec [`Self::etat_lien`].
    pub fn lancer_lien(self: &Arc<Self>, simulation: bool) -> Option<BilanLien> {
        let depart = BilanLien::nouveau("en_cours", simulation);
        {
            let mut etat = self.lien.lock().unwrap_or_else(|e| e.into_inner());
            if etat.etat == "en_cours" {
                return None;
            }
            *etat = depart.clone();
        }
        let coffre = self.clone();
        let mut bilan = depart.clone();
        tokio::spawn(async move {
            let publier = |b: &BilanLien| {
                *coffre.lien.lock().unwrap_or_else(|e| e.into_inner()) = b.clone();
            };
            let resultat = async {
                for (espace, _) in coffre.store.espaces("").await? {
                    coffre.lier_espace(&espace, simulation, &mut bilan).await?;
                    bilan.espaces += 1;
                    publier(&bilan);
                }
                Ok::<(), VaultError>(())
            }
            .await;
            match resultat {
                Ok(()) => bilan.etat = "termine",
                Err(e) => {
                    bilan.etat = "echec";
                    bilan.erreur = Some(e.to_string());
                }
            }
            tracing::info!(
                etat = bilan.etat,
                simulation,
                espaces = bilan.espaces,
                examinees = bilan.examinees,
                liees = bilan.liees,
                deja_liees = bilan.deja_liees,
                illisibles = bilan.illisibles,
                modifiees = bilan.modifiees,
                "rattachement des valeurs à leur jeton"
            );
            publier(&bilan);
        });
        Some(depart)
    }

    /// Sonde la disponibilité du store sous-jacent (pour `GET /health`).
    pub async fn ping(&self) -> Result<(), VaultError> {
        self.store.ping().await
    }

    /// Renvoie le jeton existant pour `value`, ou en crée un nouveau et chiffre la valeur.
    /// Jeton d'une valeur, créé si elle est nouvelle.
    ///
    /// L'index porte sur la FORME CANONIQUE de la valeur ([`crate::normalize`])
    /// et non sur la chaîne brute : sans cela, « MAMADOU SOUMARE » dans un
    /// document et « Soumare Mamadou » dans une question reçoivent deux jetons
    /// différents, et le modèle ne peut plus relier la question au contexte.
    ///
    /// Le blob chiffré, lui, garde la valeur TELLE QU'ÉCRITE la première fois :
    /// la restitution rend la vraie orthographe, pas la forme d'index.
    async fn token_for(&self, tenant: &str, typ: &str, value: &str) -> Result<String, VaultError> {
        let bi = self.keyring.blind_index(tenant, typ, &normalize::index_form(typ, value));
        if let Some(token) = self.store.token_for_index(tenant, &bi).await? {
            return Ok(token);
        }

        // Repli sur l'index historique (chaîne brute) : les jetons créés avant
        // la normalisation sont rangés sous cet index-là. On les retrouve, et
        // on rattache la forme canonique au même jeton pour que la variante
        // d'écriture suivante n'ait plus à faire ce détour.
        let legacy = self.keyring.blind_index(tenant, typ, value);
        if legacy != bi {
            if let Some(token) = self.store.token_for_index(tenant, &legacy).await? {
                self.store.alias_index(tenant, &bi, &token).await?;
                return Ok(token);
            }
        }

        // Le nom du jeton d'abord : la valeur est chiffrée pour lui.
        let token = self.store.reserve_token(tenant, typ).await?;
        let blob = self.keyring.encrypt(value, tenant, &token);
        self.store.commit_token(tenant, &bi, &token, &blob).await
    }

    /// Rattache la forme canonique de chaque valeur déjà au coffre à son jeton.
    ///
    /// Nécessaire une fois, pour les documents indexés AVANT la normalisation :
    /// leur jeton est rangé sous l'index de la chaîne brute, qu'une question
    /// écrite autrement ne reproduit pas. Sans ce rattrapage, il faudrait
    /// réimporter les documents.
    ///
    /// Purement additif : aucune valeur n'est modifiée, aucun jeton n'est créé.
    /// Rejouable sans effet de bord.
    pub async fn reindex(&self, tenant: &str) -> Result<(usize, usize), VaultError> {
        let entries = self.store.tokens(tenant).await?;
        let total = entries.len();
        let mut aliased = 0usize;

        for (token, blob) in entries {
            // Le type vit dans le nom du jeton : « PERSON_12 » -> « PERSON ».
            let Some(typ) = token.rsplit_once('_').map(|(t, _)| t) else {
                continue;
            };
            let Some(value) = self.keyring.decrypt(&blob, tenant, &token) else {
                continue; // blob d'une ancienne clé : on le laisse tel quel
            };
            let canonical = normalize::index_form(typ, &value);
            let bi = self.keyring.blind_index(tenant, typ, &canonical);
            if self.store.token_for_index(tenant, &bi).await?.is_none() {
                self.store.alias_index(tenant, &bi, &token).await?;
                aliased += 1;
            }
        }
        Ok((total, aliased))
    }

    /// Espaces de jetons dont le nom commence par `prefix`, avec leur taille.
    pub async fn espaces(&self, prefix: &str) -> Result<Vec<(String, usize)>, VaultError> {
        self.store.espaces(prefix).await
    }

    /// Dit si un jeton serait restitué dans cet espace, **sans rendre la valeur**.
    ///
    /// Vu de l'API publique, « jeton inconnu dans cet espace » et « blob chiffré
    /// sous une clé qui n'est plus chargée » se ressemblent : les deux laissent
    /// le jeton intact et l'inscrivent dans `unresolved`. Les distinguer
    /// demandait de lire les journaux. Cette sonde répond directement, et elle
    /// reste sûre pour l'administration : elle déchiffre pour vérifier, puis
    /// jette la valeur.
    pub async fn sonder(&self, tenant: &str, token: &str) -> Result<Sonde, VaultError> {
        Ok(match self.store.blob_for_token(tenant, token).await? {
            None => Sonde::Absent,
            Some(blob) => match self.keyring.decrypt(&blob, tenant, token) {
                Some(_) => Sonde::Restituable,
                None => Sonde::CleManquante,
            },
        })
    }

    /// Remplace les données sensibles par des jetons. Renvoie le texte « propre »
    /// (envoyable au LLM) et la liste des jetons créés/utilisés.
    ///
    /// Tout ce qui est reconnu ici est masqué : les formats stricts, les
    /// adresses et les termes de `custom`. Le choix de l'appelant
    /// ([`TypesEnClair`]) ne porte que sur ce que le NER relève, et s'applique
    /// avant, dans `ner::enrichir`.
    pub async fn pseudonymize(
        &self,
        tenant: &str,
        text: &str,
        custom: &[CustomTerm],
    ) -> Result<(String, Vec<String>), VaultError> {
        // 0) Plages déjà jetonnées. Un texte peut légitimement contenir des
        //    jetons : l'historique d'une conversation, un document réindexé.
        //    Ces plages sont sanctuarisées — voir `plages_jetonnees`.
        let protegees = plages_jetonnees(text);

        // 1) Collecte de TOUTES les correspondances sur le texte d'origine
        //    (termes fournis + regex), avec leurs plages d'octets. On ne mute pas
        //    le texte pendant la détection (fini les collisions de sous-chaînes /
        //    l'ordre de remplacement sensible de l'ancien `out.replace`).
        //
        //    Un terme fourni deux fois n'est cherché qu'une fois : le second
        //    retrouverait les mêmes plages, que la résolution des chevauchements
        //    écarte de toute façon — mais après les avoir toutes comparées.
        let mut hits: Vec<Hit> = Vec::new();
        let mut vus: HashSet<(&str, &str)> = HashSet::new();
        for t in custom {
            if t.value.is_empty() || !vus.insert((t.typ.as_str(), t.value.as_str())) {
                continue;
            }
            for (start, sub) in text.match_indices(t.value.as_str()) {
                // En mot entier seulement — voir `mot_entier`.
                if !mot_entier(text, start, start + sub.len()) {
                    continue;
                }
                hits.push(Hit {
                    start,
                    end: start + sub.len(),
                    typ: t.typ.clone(),
                    value: t.value.clone(),
                    strict: false,
                });
            }
        }
        for (typ, start, end) in donnees_strictes(text) {
            hits.push(Hit {
                start,
                end,
                typ: typ.to_string(),
                value: text[start..end].to_string(),
                strict: true,
            });
        }

        // 1 bis) Adresses postales. Le NER étiquette la voie mais jamais le
        //    numéro qui la précède — un nombre seul n'est pas une entité — et
        //    laissait donc « 12 » en clair devant un `[LOC_1]`. Voir
        //    [`crate::adresse`] pour le détail de la détection et ses limites.
        for (start, end) in adresse::trouver(text) {
            hits.push(Hit {
                start,
                end,
                typ: "ADDRESS".to_string(),
                value: text[start..end].to_string(),
                strict: true,
            });
        }

        // 1 ter) On écarte tout ce qui tombe dans un jeton déjà présent, avant
        //    la résolution des chevauchements : un jeton n'est pas une donnée.
        hits.retain(|h| !protegees.iter().any(|(s, e)| h.start < *e && *s < h.end));

        // 1 ter bis) Le code postal qui précède un lieu lui est rattaché : il
        //    restait en clair devant la commune.
        rattacher_codes_postaux(text, &mut hits);

        // 1 quater) Une adresse ABSORBE les lieux qui la chevauchent au lieu de
        //    les supplanter. Sans cela, un NER qui étiquette « rue des Lilas a
        //    Lyon » d'un seul tenant verrait son étiquette écartée par l'adresse
        //    — plus courte, mais à format strict, donc prioritaire — et la ville
        //    repartirait en clair : le correctif du numéro aurait coûté la
        //    commune.
        fusionner_adresses(text, &mut hits);

        // 2) Résolution des chevauchements : les détecteurs à format strict
        //    d'abord, puis « la plus longue gagne ». Toute correspondance qui en
        //    chevauche une déjà retenue est écartée (ex. « Marie » est écarté au
        //    profit de « Marie Dupont »).
        //
        //    Pourquoi le format strict prime : le NER étiquette parfois une
        //    adresse e-mail comme LOCATION (constaté avec le modèle français de
        //    Presidio sur `marie.dupont@gmail.com`, même plage exacte que la
        //    regex). La donnée restait masquée, mais sous un type faux. Une regex
        //    d'e-mail/IBAN/carte ne se trompe pas sur la nature de ce qu'elle
        //    reconnaît, contrairement à un modèle statistique.
        hits.sort_by(|a, b| {
            b.strict
                .cmp(&a.strict)
                .then((b.end - b.start).cmp(&(a.end - a.start)))
                .then(a.start.cmp(&b.start))
        });
        let mut selected: Vec<Hit> = Vec::new();
        for h in hits {
            let overlaps = selected.iter().any(|s| h.start < s.end && s.start < h.end);
            if !overlaps {
                selected.push(h);
            }
        }

        // 3) Découpage dans l'ordre du texte : on insère chaque jeton par plage.
        selected.sort_by_key(|h| h.start);
        let mut out = String::with_capacity(text.len());
        let mut tokens = Vec::new();
        let mut seen = HashSet::new();
        let mut cursor = 0usize;
        for h in &selected {
            out.push_str(&text[cursor..h.start]);
            let tok = self.token_for(tenant, &h.typ, &h.value).await?;
            out.push('[');
            out.push_str(&tok);
            out.push(']');
            if seen.insert(tok.clone()) {
                tokens.push(tok);
            }
            cursor = h.end;
        }
        out.push_str(&text[cursor..]);

        Ok((out, tokens))
    }

    /// Remplace chaque `[TYPE_N]` par sa valeur réelle déchiffrée. Les jetons
    /// inconnus (mauvais tenant, jamais créés…) sont laissés tels quels — aucune
    /// fuite cross-tenant possible.
    pub async fn depseudonymize(&self, tenant: &str, text: &str) -> Result<String, VaultError> {
        Ok(self.depseudonymize_detaille(tenant, text).await?.texte)
    }

    /// Comme [`Vault::depseudonymize`], pour un texte qui est lui-même du JSON
    /// (ou un fragment de JSON) : chaque valeur est écrite comme le contenu
    /// d'une chaîne JSON, guillemets, barres obliques inverses et sauts de
    /// ligne échappés.
    ///
    /// Les arguments d'un appel d'outil arrivent ainsi, du JSON rangé dans une
    /// chaîne. Un jeton ne peut s'y trouver que dans une chaîne — hors d'une
    /// chaîne, `[PERSON_1]` ne serait pas du JSON — donc la valeur échappée y
    /// est toujours à sa place, et le document reste lisible.
    pub async fn depseudonymize_json(&self, tenant: &str, text: &str) -> Result<String, VaultError> {
        Ok(self.restituer(tenant, text, true).await?.texte)
    }

    /// Valeur réelle d'un jeton de cet espace, ou `None` s'il n'existe pas ou
    /// ne se déchiffre plus.
    async fn valeur(&self, tenant: &str, token: &str) -> Result<Option<String>, VaultError> {
        Ok(self
            .store
            .blob_for_token(tenant, token)
            .await?
            .and_then(|blob| self.keyring.decrypt(&blob, tenant, token)))
    }

    /// Comme [`Vault::depseudonymize`], en rapportant ce qui n'a pas pu être
    /// restitué. À préférer partout où un humain lira le résultat.
    ///
    /// # Jetons recopiés de travers
    ///
    /// Trois règles, dans cet ordre (voir [`MENTION_RE`]) :
    ///
    /// - **Rien n'est restitué au hasard.** Une écriture n'est remplacée que si
    ///   elle désigne un seul nom de jeton, et que ce jeton existe dans cet
    ///   espace et s'y déchiffre.
    /// - **Les deux crochets présents** (`[person_1]`, `[PERSON 1]`,
    ///   `\[PERSON\_1\]`) : restituée, échappements compris.
    /// - **Un crochet manquant** (`PERSON_1`, `[PERSON_1`) : jamais restituée.
    ///   Sans ses crochets, `EMAIL_1` est aussi un nom de colonne et `UTF_8`
    ///   un encodage ; et un `[PERSON_1` en fin de réponse tronquée peut être
    ///   le début de `[PERSON_12]`, donc quelqu'un d'autre.
    ///
    /// Ce qui n'est pas restitué figure dans `non_resolus`. Pour une écriture
    /// approchante, à une condition : que son type soit un type de cet espace.
    /// Sans elle, chaque « [Source 1] » d'une réponse sourcée serait signalé
    /// comme un jeton perdu.
    pub async fn depseudonymize_detaille(
        &self,
        tenant: &str,
        text: &str,
    ) -> Result<Restitution, VaultError> {
        self.restituer(tenant, text, false).await
    }

    /// Restitution commune. `en_json` : le texte est du JSON, les valeurs y
    /// sont écrites échappées (voir [`Vault::depseudonymize_json`]).
    async fn restituer(
        &self,
        tenant: &str,
        text: &str,
        en_json: bool,
    ) -> Result<Restitution, VaultError> {
        let mut result = String::with_capacity(text.len());
        let mut resolus = 0usize;
        let mut non_resolus: Vec<String> = Vec::new();
        let mut vus = HashSet::new();
        // Une lecture du coffre par jeton et par type, quel que soit le nombre
        // de mentions dans le texte.
        let mut valeurs: HashMap<String, Option<String>> = HashMap::new();
        let mut types: HashMap<String, bool> = HashMap::new();
        let mut last = 0usize;
        for caps in MENTION_RE.captures_iter(text) {
            // Le groupe 0 (match complet) existe toujours pour une capture.
            let Some(whole) = caps.get(0) else { continue };
            let (typ, numero, deux_crochets) =
                match (caps.get(1), caps.get(2), caps.get(3), caps.get(4)) {
                    (Some(t), Some(n), _, _) => (t.as_str(), n.as_str(), true),
                    (_, _, Some(t), Some(n)) => (t.as_str(), n.as_str(), false),
                    _ => continue,
                };
            let token = format!("{}_{numero}", typ.to_ascii_uppercase());
            let exact = deux_crochets
                && whole.as_str().len() == token.len() + 2
                && whole.as_str()[1..].starts_with(token.as_str());
            if !exact && (typ.len() > normalize::TYPE_MAX || numero.len() > NUMERO_MAX) {
                continue;
            }

            let valeur = if !deux_crochets {
                None
            } else if let Some(connue) = valeurs.get(&token) {
                connue.clone()
            } else {
                let lue = self.valeur(tenant, &token).await?;
                valeurs.insert(token.clone(), lue.clone());
                lue
            };
            if let Some(valeur) = valeur {
                result.push_str(&text[last..whole.start()]);
                if en_json {
                    result.push_str(&contenu_de_chaine_json(&valeur));
                } else {
                    result.push_str(&valeur);
                }
                last = whole.end();
                resolus += 1;
                continue;
            }

            // Laissée telle quelle dans le texte. Reste à dire si c'est un
            // jeton perdu ou une suite de caractères qui n'en a que la forme.
            let signalee = if exact {
                true
            } else {
                let typ = typ.to_ascii_uppercase();
                match types.get(&typ) {
                    Some(connu) => *connu,
                    None => {
                        let connu = self.store.type_connu(tenant, &typ).await?;
                        types.insert(typ, connu);
                        connu
                    }
                }
            };
            if signalee && vus.insert(token.clone()) {
                non_resolus.push(token);
            }
        }
        result.push_str(&text[last..]);
        Ok(Restitution {
            texte: result,
            resolus,
            non_resolus,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::InMemoryVaultStore;

    fn vault() -> Vault {
        let keyring = Keyring::from_master(&[7u8; 32]);
        Vault::new(keyring, Arc::new(InMemoryVaultStore::new()))
    }

    /// Audit du 19/12/2026 : qui écrit dans le store sans connaître la clé ne
    /// doit rien pouvoir lire en déplaçant une valeur.
    #[tokio::test]
    async fn une_valeur_deplacee_dans_le_store_n_est_pas_restituee() {
        let store = Arc::new(InMemoryVaultStore::new());
        let v = Vault::new(Keyring::from_master(&[5u8; 32]), store.clone());
        let (masque, _) = v.pseudonymize("acc_victime", "paul@exemple.fr", &[]).await.unwrap();
        assert_eq!(masque, "[EMAIL_1]");
        let vole = store.blob_for_token("acc_victime", "EMAIL_1").await.unwrap().unwrap();

        // Recopiée sous un jeton d'un autre compte.
        let ailleurs = store.reserve_token("acc_attaquant", "EMAIL").await.unwrap();
        store.commit_token("acc_attaquant", "index-forgé", &ailleurs, &vole).await.unwrap();
        let r = v.depseudonymize_detaille("acc_attaquant", "[EMAIL_1]").await.unwrap();
        assert_eq!(r.texte, "[EMAIL_1]");
        assert_eq!(r.non_resolus, vec!["EMAIL_1"]);

        // Recopiée sous un autre jeton du même compte.
        let voisin = store.reserve_token("acc_victime", "EMAIL").await.unwrap();
        store.commit_token("acc_victime", "index-forgé", &voisin, &vole).await.unwrap();
        assert_eq!(voisin, "EMAIL_2");
        assert_eq!(
            v.depseudonymize("acc_victime", "[EMAIL_1] [EMAIL_2]").await.unwrap(),
            "paul@exemple.fr [EMAIL_2]"
        );
        assert_eq!(v.sonder("acc_victime", "EMAIL_2").await.unwrap(), Sonde::CleManquante);
    }

    /// La migration des valeurs d'avant la 0.5.19 : tout ce dont un texte déjà
    /// masqué dépend — nom du jeton, index — reste en place.
    #[tokio::test]
    async fn les_anciennes_valeurs_sont_liees_sans_changer_de_jeton() {
        let cle = [9u8; 32];
        let ancien = Keyring::from_master(&cle);
        let store = Arc::new(InMemoryVaultStore::new());
        // Un store d'avant : la valeur est chiffrée sans lien avec son jeton.
        let bi = ancien.blind_index("acc_a:dossier", "EMAIL", "paul@exemple.fr");
        let blob = ancien.encrypt_sans_lien("paul@exemple.fr");
        let jeton = store.reserve_token("acc_a:dossier", "EMAIL").await.unwrap();
        store.commit_token("acc_a:dossier", &bi, &jeton, &blob).await.unwrap();
        // Une valeur sous une clé qui n'est plus là, et un nom qui n'est pas un jeton.
        let perdu = Keyring::from_master(&[1u8; 32]).encrypt_sans_lien("x");
        let illisible = store.reserve_token("acc_a:dossier", "PERSON").await.unwrap();
        store.commit_token("acc_a:dossier", "autre-index", &illisible, &perdu).await.unwrap();
        store.commit_token("acc_a:dossier", "index-3", "pas un jeton", &blob).await.unwrap();

        let v = Vault::new(Keyring::from_master(&cle), store.clone());
        let lire = || store.blob_for_token("acc_a:dossier", "EMAIL_1");

        // Simulation : les nombres, et rien d'écrit.
        let mut bilan = BilanLien::nouveau("en_cours", true);
        v.lier_espace("acc_a:dossier", true, &mut bilan).await.unwrap();
        assert_eq!((bilan.examinees, bilan.liees, bilan.illisibles), (2, 1, 1));
        assert_eq!(lire().await.unwrap().unwrap(), blob);

        // Passage réel.
        let mut bilan = BilanLien::nouveau("en_cours", false);
        v.lier_espace("acc_a:dossier", false, &mut bilan).await.unwrap();
        assert_eq!((bilan.examinees, bilan.liees, bilan.illisibles, bilan.modifiees), (2, 1, 1, 0));
        let lie = lire().await.unwrap().unwrap();
        assert!(Keyring::est_lie(&lie) && lie != blob);
        // Le jeton rend la même valeur, et la même valeur retrouve le même jeton.
        assert_eq!(v.depseudonymize("acc_a:dossier", "[EMAIL_1]").await.unwrap(), "paul@exemple.fr");
        let (masque, _) = v.pseudonymize("acc_a:dossier", "paul@exemple.fr", &[]).await.unwrap();
        assert_eq!(masque, "[EMAIL_1]");
        // Ce qui était illisible, ou n'était pas un jeton, n'a pas été touché.
        assert_eq!(store.blob_for_token("acc_a:dossier", &illisible).await.unwrap().unwrap(), perdu);
        assert_eq!(store.blob_for_token("acc_a:dossier", "pas un jeton").await.unwrap().unwrap(), blob);

        // La valeur liée ne se lit plus ailleurs.
        let ailleurs = store.reserve_token("acc_b", "EMAIL").await.unwrap();
        store.commit_token("acc_b", "index-forgé", &ailleurs, &lie).await.unwrap();
        assert_eq!(v.depseudonymize("acc_b", "[EMAIL_1]").await.unwrap(), "[EMAIL_1]");

        // Relancer ne refait rien.
        let mut bilan = BilanLien::nouveau("en_cours", false);
        v.lier_espace("acc_a:dossier", false, &mut bilan).await.unwrap();
        assert_eq!((bilan.deja_liees, bilan.liees), (1, 0));
        assert_eq!(lire().await.unwrap().unwrap(), lie);
    }

    /// Le passage complet, en tâche de fond, sur tous les espaces.
    #[tokio::test]
    async fn le_passage_de_fond_couvre_tous_les_espaces() {
        let cle = [9u8; 32];
        let ancien = Keyring::from_master(&cle);
        let store = Arc::new(InMemoryVaultStore::new());
        for (i, espace) in ["acc_a", "acc_a:dossier", "_global"].into_iter().enumerate() {
            let jeton = store.reserve_token(espace, "EMAIL").await.unwrap();
            let blob = ancien.encrypt_sans_lien(&format!("p{i}@exemple.fr"));
            store.commit_token(espace, &format!("index-{i}"), &jeton, &blob).await.unwrap();
        }
        let v = Arc::new(Vault::new(Keyring::from_master(&cle), store.clone()));
        assert_eq!(v.etat_lien().etat, "jamais_lance");

        assert_eq!(v.lancer_lien(false).unwrap().etat, "en_cours");
        let mut bilan = v.etat_lien();
        for _ in 0..200 {
            if bilan.etat != "en_cours" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            bilan = v.etat_lien();
        }
        assert_eq!(
            (bilan.etat, bilan.espaces, bilan.examinees, bilan.liees, bilan.erreur.clone()),
            ("termine", 3, 3, 3, None)
        );
        assert_eq!(v.depseudonymize("_global", "[EMAIL_1]").await.unwrap(), "p2@exemple.fr");
        assert!(Keyring::est_lie(&store.blob_for_token("acc_a", "EMAIL_1").await.unwrap().unwrap()));
    }

    /// Deux demandes simultanées pour la même valeur neuve : un seul jeton, et
    /// sa valeur se déchiffre — le blob gardé est bien celui chiffré pour lui.
    #[tokio::test]
    async fn deux_creations_simultanees_donnent_un_seul_jeton_lisible() {
        let v = Arc::new(Vault::new(
            Keyring::from_master(&[6u8; 32]),
            Arc::new(InMemoryVaultStore::new()),
        ));
        let taches: Vec<_> = (0..16)
            .map(|_| {
                let v = v.clone();
                tokio::spawn(async move { v.pseudonymize("t", "paul@exemple.fr", &[]).await.unwrap().0 })
            })
            .collect();
        let mut masques = Vec::new();
        for t in taches {
            masques.push(t.await.unwrap());
        }
        masques.dedup();
        assert_eq!(masques.len(), 1, "{masques:?}");
        assert_eq!(v.depseudonymize("t", &masques[0]).await.unwrap(), "paul@exemple.fr");
    }

    /// Les deux causes d'un jeton laissé intact, que l'API publique confond.
    #[tokio::test]
    async fn la_sonde_distingue_le_mauvais_espace_de_la_cle_absente() {
        let store = Arc::new(InMemoryVaultStore::new());
        let v = Vault::new(Keyring::from_master(&[7u8; 32]), store.clone());
        v.pseudonymize("acc_1:delta-weaver", "jean@exemple.fr", &[])
            .await
            .unwrap();

        assert_eq!(
            v.sonder("acc_1:delta-weaver", "EMAIL_1").await.unwrap(),
            Sonde::Restituable
        );
        // Même compte, mais l'espace nu : le jeton n'y est pas.
        assert_eq!(v.sonder("acc_1", "EMAIL_1").await.unwrap(), Sonde::Absent);

        // Même coffre, clé de chiffrement remplacée : le blob est là, illisible.
        let autre = Vault::new(Keyring::from_master(&[8u8; 32]), store);
        assert_eq!(
            autre.sonder("acc_1:delta-weaver", "EMAIL_1").await.unwrap(),
            Sonde::CleManquante
        );
    }

    /// L'énumération ne franchit pas la frontière d'un compte.
    #[tokio::test]
    async fn les_espaces_se_listent_par_compte() {
        let v = vault();
        v.pseudonymize("acc_1", "jean@exemple.fr", &[]).await.unwrap();
        v.pseudonymize("acc_1:delta-weaver", "marie@exemple.fr", &[])
            .await
            .unwrap();
        v.pseudonymize("acc_2:ailleurs", "paul@exemple.fr", &[])
            .await
            .unwrap();

        assert_eq!(
            v.espaces("acc_1").await.unwrap(),
            vec![("acc_1".to_string(), 1), ("acc_1:delta-weaver".to_string(), 1)]
        );
        assert_eq!(
            v.espaces("acc_2").await.unwrap(),
            vec![("acc_2:ailleurs".to_string(), 1)]
        );
    }

    #[tokio::test]
    async fn round_trip_texte_francais_accentue() {
        let v = vault();
        let terms = vec![CustomTerm {
            typ: "PERSON".into(),
            value: "Hélène Béa".into(),
        }];
        let text = "Hélène Béa a écrit à marie@example.fr, IBAN FR76 3000 1007 9412.";
        let (clean, tokens) = v.pseudonymize("_global", text, &terms).await.unwrap();

        assert!(!clean.contains("Hélène Béa"), "le nom ne doit plus apparaître");
        assert!(!clean.contains("marie@example.fr"), "l'email ne doit plus apparaître");
        assert!(clean.contains("[PERSON_1]"));
        assert!(tokens.contains(&"PERSON_1".to_string()));

        let restored = v.depseudonymize("_global", &clean).await.unwrap();
        assert_eq!(restored, text, "le round-trip doit restituer l'original exact");
    }

    /// Le cas qui a motivé la normalisation (30/10/2026).
    ///
    /// Un CV est indexé avec « MAMADOU SOUMARE ». L'utilisateur demande ensuite
    /// « qui est soumare mamadou ? ». Avant la forme canonique, les deux
    /// écritures recevaient deux jetons différents : le modèle lisait un
    /// contexte sur [PERSON_1] et une question sur [PERSON_2], et répondait que
    /// l'information ne s'y trouvait pas — alors que le bon document avait bien
    /// été retrouvé et cité en source.
    #[tokio::test]
    async fn une_question_retrouve_le_nom_du_document_quelle_que_soit_l_ecriture() {
        let v = vault();
        let nom = |valeur: &str| {
            vec![CustomTerm {
                typ: "PERSON".into(),
                value: valeur.into(),
            }]
        };

        let (cv, _) = v
            .pseudonymize("t1", "MAMADOU SOUMARE — développeur full stack", &nom("MAMADOU SOUMARE"))
            .await
            .unwrap();
        let (question, _) = v
            .pseudonymize("t1", "qui est soumare mamadou ?", &nom("soumare mamadou"))
            .await
            .unwrap();

        assert!(cv.contains("[PERSON_1]"), "le CV : {cv}");
        assert!(
            question.contains("[PERSON_1]"),
            "la question doit porter sur le MÊME jeton que le document : {question}"
        );
    }

    /// La restitution rend l'orthographe d'origine, pas la forme d'index.
    #[tokio::test]
    async fn la_forme_canonique_ne_deteint_pas_sur_la_valeur_restituee() {
        let v = vault();
        let terms = vec![CustomTerm {
            typ: "PERSON".into(),
            value: "MAMADOU SOUMARE".into(),
        }];
        let (clean, _) = v.pseudonymize("t1", "Signé MAMADOU SOUMARE", &terms).await.unwrap();
        let restored = v.depseudonymize("t1", &clean).await.unwrap();
        assert_eq!(restored, "Signé MAMADOU SOUMARE");
    }

    /// Un numéro écrit avec ou sans espaces est le même numéro.
    #[tokio::test]
    async fn un_telephone_garde_son_jeton_quelle_que_soit_sa_ponctuation() {
        let v = vault();
        let (a, _) = v.pseudonymize("t1", "tel 0611811814", &[]).await.unwrap();
        let (b, _) = v.pseudonymize("t1", "tel 06 11 81 18 14", &[]).await.unwrap();
        assert!(a.contains("[PHONE_1]"), "{a}");
        assert!(b.contains("[PHONE_1]"), "{b}");
    }

    fn terme(typ: &str, value: &str) -> CustomTerm {
        CustomTerm { typ: typ.into(), value: value.into() }
    }

    /// Décision du 24/12/2026 : seuls les pays, les banques et les hôpitaux se
    /// laissent en clair. Tout le reste est masqué d'office, et le demander est
    /// refusé plutôt qu'ignoré.
    #[test]
    fn seules_trois_categories_se_laissent_en_clair() {
        for nom in ["COUNTRY", "bank", "Hospital", "pays", "BANQUE", "hôpital"] {
            assert!(TypesEnClair::lire([nom]).is_ok(), "{nom}");
        }
        for nom in TYPES_DETECTES {
            let e = TypesEnClair::lire([*nom]).unwrap_err();
            assert!(e.contains("toujours masqué") && e.contains("COUNTRY"), "{nom} : {e}");
        }
        let e = TypesEnClair::lire(["COUNTRY", "VILLE"]).unwrap_err();
        assert!(e.contains("VILLE") && e.contains("inconnue") && e.contains("HOSPITAL"), "{e}");
        assert_eq!(TypesEnClair::lire(["", " "]).unwrap(), TypesEnClair::default());
    }

    #[test]
    fn le_choix_ne_retire_que_les_valeurs_de_la_categorie() {
        let trouves = || {
            vec![
                terme("PERSON", "Marie Dupont"),
                terme("LOC", "Lyon"),
                terme("LOC", "France"),
                terme("ORG", "Banque Populaire"),
                terme("ORG", "Atelier Morel"),
                terme("ORG", "Clinique Pasteur"),
            ]
        };
        let restants = |types: &[&str]| -> Vec<String> {
            TypesEnClair::lire(types.iter().copied())
                .unwrap()
                .trier("", trouves())
                .into_iter()
                .map(|t| t.value)
                .collect()
        };
        assert_eq!(restants(&[]).len(), 6, "sans choix, tout reste à masquer");
        assert_eq!(
            restants(&["COUNTRY"]),
            ["Marie Dupont", "Lyon", "Banque Populaire", "Atelier Morel", "Clinique Pasteur"]
        );
        assert_eq!(
            restants(&["BANK", "HOSPITAL"]),
            ["Marie Dupont", "Lyon", "France", "Atelier Morel"]
        );
        assert_eq!(
            restants(&["COUNTRY", "BANK", "HOSPITAL"]),
            ["Marie Dupont", "Lyon", "Atelier Morel"]
        );
    }

    /// Un hôpital laissé lisible l'est en entier : le nom qu'il porte ne
    /// devient pas un jeton au milieu. Sauf si ce nom figure aussi ailleurs.
    #[test]
    fn un_nom_dans_un_hopital_laisse_en_clair_part_avec_lui() {
        let hopital = TypesEnClair::lire(["HOSPITAL"]).unwrap();
        let trouves = || {
            vec![
                terme("ORG", "Hôpital Édouard Herriot"),
                terme("PERSON", "Édouard Herriot"),
                terme("PERSON", "Camille Roussel"),
            ]
        };
        let restants = |texte: &str| -> Vec<String> {
            hopital.trier(texte, trouves()).into_iter().map(|t| t.value).collect()
        };
        assert_eq!(
            restants("Camille Roussel est suivie à l'Hôpital Édouard Herriot."),
            ["Camille Roussel"]
        );
        assert_eq!(
            restants("Hôpital Édouard Herriot : M. Édouard Herriot, cousin de Camille Roussel."),
            ["Édouard Herriot", "Camille Roussel"]
        );
    }

    /// Le modèle ne rend que la ville : elle part avec son hôpital, sauf si elle
    /// est aussi citée pour elle-même, ou si l'établissement n'est pas nommé.
    #[test]
    fn la_ville_d_un_hopital_laisse_en_clair_part_avec_lui() {
        let restants = |types: &[&str], texte: &str| -> Vec<String> {
            TypesEnClair::lire(types.iter().copied())
                .unwrap()
                .trier(texte, vec![terme("LOC", "Bordeaux"), terme("PERSON", "Roussel")])
                .into_iter()
                .map(|t| t.value)
                .collect()
        };
        let hopital = &["HOSPITAL"][..];
        assert_eq!(restants(hopital, "Roussel est au CHU de Bordeaux."), ["Roussel"]);
        // Nommé deux fois, l'établissement donne le même verdict.
        assert_eq!(
            restants(hopital, "Roussel est au CHU de Bordeaux. Le CHU de Bordeaux l'a gardé."),
            ["Roussel"]
        );
        for texte in [
            "Roussel travaille au CHU de Bordeaux et habite à Bordeaux.",
            "Roussel est dans une clinique de Bordeaux.",
            "Roussel est au CHU de Bordeauxville.",
        ] {
            assert_eq!(restants(hopital, texte), ["Bordeaux", "Roussel"], "{texte}");
        }
        assert_eq!(restants(&["COUNTRY"], "Roussel, CHU de Bordeaux"), ["Bordeaux", "Roussel"]);
        assert_eq!(restants(hopital, "Bordeaux, clinique du Roussel"), ["Bordeaux", "Roussel"]);
    }

    /// Les formats stricts, les adresses et les termes fournis par l'appelant
    /// sont masqués quel que soit son choix.
    #[tokio::test]
    async fn le_choix_ne_touche_ni_les_formats_stricts_ni_les_termes_fournis() {
        let tout = TypesEnClair::lire(["COUNTRY", "BANK", "HOSPITAL"]).unwrap();
        let texte = "Marie, France, a@b.co, 06 12 34 56 78, 12 rue des Lilas, 69003 Lyon";
        // Ce que l'appelant a nommé lui-même n'est jamais trié.
        let fournis = [terme("LOC", "France")];
        let detectes = tout.trier(texte, vec![terme("PERSON", "Marie"), terme("LOC", "France")]);
        let termes: Vec<CustomTerm> = fournis.into_iter().chain(detectes).collect();
        let (masque, _) = vault().pseudonymize("t1", texte, &termes).await.unwrap();
        assert_eq!(masque, "[PERSON_1], [LOC_1], [EMAIL_1], [PHONE_1], [ADDRESS_1]");
    }

    /// Le cas du 13/12/2026 : la même adresse en fin de phrase et en milieu de
    /// phrase. Le point final appartient à la phrase, pas à l'adresse — il doit
    /// rester dans le texte, et les deux écritures partager un jeton.
    #[tokio::test]
    async fn le_point_final_ne_fait_pas_partie_de_l_adresse() {
        let v = vault();
        let (fin, _) = v
            .pseudonymize("t1", "Contactez-la sur marie.dupont@exemple.fr. Merci.", &[])
            .await
            .unwrap();
        let (milieu, _) = v
            .pseudonymize("t1", "L'adresse marie.dupont@exemple.fr ne répond plus.", &[])
            .await
            .unwrap();
        assert_eq!(fin, "Contactez-la sur [EMAIL_1]. Merci.");
        assert_eq!(milieu, "L'adresse [EMAIL_1] ne répond plus.");

        // Un sous-domaine reste entier, une virgule ou une parenthèse ne gênent pas.
        let (autre, _) = v
            .pseudonymize("t1", "(paul@sous.domaine.exemple.fr), puis a@b.co.uk.", &[])
            .await
            .unwrap();
        assert_eq!(autre, "([EMAIL_2]), puis [EMAIL_3].");
        assert_eq!(
            v.depseudonymize("t1", &autre).await.unwrap(),
            "(paul@sous.domaine.exemple.fr), puis a@b.co.uk."
        );
    }

    /// « +33 6 12 34 56 78 » partait en clair : la regex voulait un chiffre
    /// collé au « +33 ». Toutes les écritures courantes sont détectées.
    #[tokio::test]
    async fn un_telephone_international_est_detecte_avec_ses_espaces() {
        let v = vault();
        for ecrit in [
            "+33 6 12 34 56 78",
            "+33612345678",
            "+33.6.12.34.56.78",
            "06 12 34 56 78",
            "0612345678",
        ] {
            let (masque, _) = v.pseudonymize("t1", &format!("tel {ecrit} merci"), &[]).await.unwrap();
            assert!(
                masque.starts_with("tel [PHONE_") && masque.ends_with("] merci"),
                "« {ecrit} » → {masque}"
            );
        }
    }

    /// Mesuré le 19/12/2026 : ces écritures partaient en clair, ou recevaient
    /// un autre jeton que « 06… ». Un numéro n'a qu'un jeton.
    #[tokio::test]
    async fn un_telephone_a_un_seul_jeton_quelle_que_soit_son_ecriture() {
        let v = vault();
        for ecrit in [
            "06 23 45 67 89",
            "06-23-45-67-89",
            "06/23/45/67/89",
            "06.23.45.67.89",
            "+33 6 23 45 67 89",
            "+33-6-23-45-67-89",
            "+33 6-23-45-67-89",
            "0033 6 23 45 67 89",
            "0033623456789",
            "+33 (0)6 23 45 67 89",
            "+33(0)623456789",
        ] {
            let (m, _) = v.pseudonymize("t1", &format!("tel {ecrit}, merci"), &[]).await.unwrap();
            assert_eq!(m, "tel [PHONE_1], merci", "« {ecrit} »");
        }
    }

    /// Une date suivie d'une heure n'est pas un téléphone, et n'empêche pas de
    /// voir celui qui la suit.
    #[tokio::test]
    async fn une_date_n_est_pas_un_telephone() {
        let v = vault();
        for texte in [
            "le 01.08.2026 12:30",
            "le 01/08/2026 12:30",
            "le 01-08-2026 12:30",
            "le 01 08 2026 12:30",
            "réf 3f2a-0123-4567-89ab",
        ] {
            let (m, _) = v.pseudonymize("t1", texte, &[]).await.unwrap();
            assert_eq!(m, texte);
        }
        for date in ["01.08.2026", "21.08.2026", "21/08/2026"] {
            let texte = format!("le {date} 06 23 45 67 89");
            let (m, _) = v.pseudonymize("t1", &texte, &[]).await.unwrap();
            assert_eq!(m, format!("le {date} [PHONE_1]"));
        }
    }

    /// L'IBAN s'arrête à la longueur de son pays : le nombre qui le suit reste
    /// lisible, et le téléphone qui le suit reste masqué en entier.
    #[tokio::test]
    async fn un_iban_n_avale_pas_le_nombre_qui_le_suit() {
        let v = vault();
        let iban = "FR76 3000 6000 0112 3456 7890 189";
        for (suite, attendu) in [
            ("\n06 23 45 67 89", "\n[PHONE_1]"),
            (" 06 23 45 67 89", " [PHONE_1]"),
            ("\n2026 est une bonne année", "\n2026 est une bonne année"),
            ("", ""),
        ] {
            let (m, _) = v.pseudonymize("t1", &format!("IBAN {iban}{suite}"), &[]).await.unwrap();
            assert_eq!(m, format!("IBAN [IBAN_1]{attendu}"));
        }
        let (m, _) = v
            .pseudonymize("t1", "DE89 3704 0044 0532 0130 00\n12 exemplaires", &[])
            .await
            .unwrap();
        assert_eq!(m, "[IBAN_2]\n12 exemplaires");
    }

    /// Même repli de PDF que pour le NIR (18/12/2026) : un téléphone ou un IBAN
    /// coupé en fin de ligne reste masqué, sous le jeton de la forme d'un tenant.
    #[tokio::test]
    async fn un_telephone_ou_un_iban_coupe_en_fin_de_ligne_reste_masque() {
        let v = vault();
        for replie in [
            "tel 06 23 45\n67 89 merci",
            "tel 06 23 45 67\r\n 89 merci",
            "tel 06\u{a0}23\u{a0}45\u{a0}67\u{a0}89 merci",
        ] {
            let (m, _) = v.pseudonymize("t1", replie, &[]).await.unwrap();
            assert_eq!(m, "tel [PHONE_1] merci", "{replie:?}");
        }
        let (m, _) = v.pseudonymize("t1", "tel 06 23 45 67 89 merci", &[]).await.unwrap();
        assert_eq!(m, "tel [PHONE_1] merci");
        // « +33 » replié : masqué aussi, sous le jeton de « 06… ».
        let (m, _) = v.pseudonymize("t1", "tel +33\n6 23 45 67 89 merci", &[]).await.unwrap();
        assert_eq!(m, "tel [PHONE_1] merci");

        let iban = "FR76 3000 6000 0112 3456 7890 189";
        let (seul, _) = v.pseudonymize("t2", &format!("IBAN {iban}."), &[]).await.unwrap();
        assert_eq!(seul, "IBAN [IBAN_1].");
        for replie in [
            "IBAN FR76 3000 6000 0112\n3456 7890 189.",
            "IBAN FR76 3000 6000 0112 3456\r\n  7890 189.",
            "IBAN FR76\n3000 6000 0112 3456 7890 189.",
        ] {
            let (m, _) = v.pseudonymize("t2", replie, &[]).await.unwrap();
            assert_eq!(m, "IBAN [IBAN_1].", "{replie:?}");
        }
        // La ligne suivante n'est pas avalée : un mot sans chiffre n'est pas la
        // fin d'un IBAN.
        let (m, _) = v
            .pseudonymize("t2", &format!("IBAN {iban}\nBIC BNPAFRPP"), &[])
            .await
            .unwrap();
        assert_eq!(m, "IBAN [IBAN_1]\nBIC BNPAFRPP");
        // Une ligne vide coupe toujours.
        let (m, _) = v.pseudonymize("t3", "tel 06 23 45\n\n67 89", &[]).await.unwrap();
        assert!(!m.contains("PHONE_"), "{m}");
    }

    /// Le numéro de sécurité sociale, sous ses écritures courantes, et le même
    /// jeton quelle que soit la façon de le grouper.
    #[tokio::test]
    async fn un_numero_de_securite_sociale_est_masque() {
        let v = vault();
        for ecrit in [
            "2 88 06 44 109 082 31",
            "288064410908231",
            "2 88 06 44 109 082",
            "1 75 11 2A 388 210 54",
            "2-88-06-44-109-082-31",
            "2.88.06.44.109.082.31",
            "2 88 06 44 109 082 - 31",
        ] {
            let (masque, _) = v.pseudonymize("t1", &format!("NIR : {ecrit}."), &[]).await.unwrap();
            assert!(
                masque.starts_with("NIR : [NIR_") && masque.ends_with("]."),
                "« {ecrit} » → {masque}"
            );
        }
        let (a, _) = v.pseudonymize("t2", "n° 2 88 06 44 109 082 31", &[]).await.unwrap();
        let (b, _) = v.pseudonymize("t2", "n° 288064410908231", &[]).await.unwrap();
        assert_eq!(a, "n° [NIR_1]");
        assert_eq!(b, "n° [NIR_1]");

        // Le cas du 18/12/2026 : un PDF replie le numéro en fin de ligne. Il
        // reste masqué, sous le même jeton que sur une seule ligne.
        for replie in [
            "n° 2 88 06 44\n 109 082 31",
            "n° 2 88 06 44 109\r\n082 31",
            "n° 2\u{a0}88\u{a0}06\u{a0}44\u{a0}109\u{a0}082\u{a0}31",
            "n° 2 88 06  44 109 082 31",
        ] {
            let (m, _) = v.pseudonymize("t2", replie, &[]).await.unwrap();
            assert_eq!(m, "n° [NIR_1]", "{replie:?}");
        }
        // Une ligne vide coupe le numéro : ce ne sont plus deux lignes d'un
        // même paragraphe.
        let (coupe, _) = v
            .pseudonymize("t4", "réf 2 88 06 44\n\n109 082 31", &[])
            .await
            .unwrap();
        assert!(!coupe.contains("NIR_"), "{coupe}");

        // Ni un téléphone, ni une carte, ni un montant ne deviennent un NIR.
        let (autres, _) = v
            .pseudonymize("t3", "tel 06 12 34 56 78, carte 4539 1488 0343 6467, 1 250,00 €", &[])
            .await
            .unwrap();
        assert!(!autres.contains("NIR_"), "{autres}");
    }

    /// Le cas du 13/12/2026 : « Succession Lemoine » partait en clair dans un
    /// courrier où « Antoine Lemoine » était masqué deux lignes plus bas.
    #[tokio::test]
    async fn un_nom_de_famille_repris_seul_est_masque() {
        let v = vault();
        let texte = "Dossier — Succession Lemoine\nMaître Hélène Vauclair à Monsieur Antoine Lemoine.";
        let mut termes = termes_du_ner(
            texte,
            &[("PERSON", "Hélène Vauclair"), ("PERSON", "Antoine Lemoine")],
        );
        let noms: Vec<(String, String)> =
            termes.iter().map(|t| (t.typ.clone(), t.value.clone())).collect();
        for (typ, value) in crate::ner::noms_de_famille(&noms) {
            termes.push(CustomTerm { typ, value });
        }

        let (masque, _) = v.pseudonymize("t1", texte, &termes).await.unwrap();
        assert_eq!(
            masque,
            "Dossier — Succession [PERSON_1]\nMaître [PERSON_2] à Monsieur [PERSON_3]."
        );
        assert_eq!(v.depseudonymize("t1", &masque).await.unwrap(), texte);
    }

    /// Le rattrapage relie les jetons d'avant la normalisation.
    ///
    /// On simule l'existant en rangeant un jeton sous l'index de la chaîne
    /// brute, comme le faisait l'ancienne version, puis on vérifie qu'après
    /// `reindex` une autre écriture retrouve ce jeton-là.
    #[tokio::test]
    async fn le_rattrapage_relie_les_jetons_deja_crees() {
        let keyring = Keyring::from_master(&[9u8; 32]);
        let store = Arc::new(InMemoryVaultStore::new());

        // Ancien schéma : index = HMAC de la chaîne brute.
        let brut = keyring.blind_index("t1", "PERSON", "MAMADOU SOUMARE");
        // … et valeur chiffrée sans lien avec son jeton, comme avant la 0.5.19.
        let blob = keyring.encrypt_sans_lien("MAMADOU SOUMARE");
        let token = store.reserve_token("t1", "PERSON").await.unwrap();
        store.commit_token("t1", &brut, &token, &blob).await.unwrap();

        let v = Vault::new(keyring, store);
        let (examines, rattaches) = v.reindex("t1").await.unwrap();
        assert_eq!(examines, 1);
        assert_eq!(rattaches, 1);

        let terms = vec![CustomTerm {
            typ: "PERSON".into(),
            value: "soumare mamadou".into(),
        }];
        let (question, _) = v.pseudonymize("t1", "qui est soumare mamadou ?", &terms).await.unwrap();
        assert!(
            question.contains(&format!("[{token}]")),
            "la question doit retomber sur le jeton existant {token} : {question}"
        );
    }

    #[tokio::test]
    async fn meme_valeur_meme_jeton() {
        let v = vault();
        let (clean, _) = v
            .pseudonymize("_global", "a@b.fr puis encore a@b.fr", &[])
            .await
            .unwrap();
        assert_eq!(clean, "[EMAIL_1] puis encore [EMAIL_1]");
    }

    #[tokio::test]
    async fn chevauchement_la_plus_longue_gagne() {
        let v = vault();
        // « Marie » est inclus dans « Marie Dupont » : seul le plus long est jetonné,
        // pas de « [PERSON_x] Dupont » bancal.
        let terms = vec![
            CustomTerm { typ: "PERSON".into(), value: "Marie".into() },
            CustomTerm { typ: "PERSON".into(), value: "Marie Dupont".into() },
        ];
        let (clean, tokens) = v
            .pseudonymize("_global", "Marie Dupont arrive demain", &terms)
            .await
            .unwrap();
        assert_eq!(clean, "[PERSON_1] arrive demain");
        assert_eq!(tokens, vec!["PERSON_1".to_string()]);
    }

    /// Mesuré le 24/12/2026 : le modèle rend un terme par occurrence, et un
    /// texte de 250 000 caractères en fournissait 5 182 pour 6 valeurs — 11 s
    /// et 880 Mo. Répétés, les termes doivent donner exactement le masquage
    /// des termes uniques, y compris quand deux types se disputent une valeur :
    /// le premier fourni l'emporte.
    #[tokio::test]
    async fn un_terme_repete_ne_change_pas_le_masquage() {
        let texte = "Marie Dupont habite 12 rue des Lilas, 69003 Lyon. \
                     Lyon plaît à Marie Dupont, et Dupont à Lyon.";
        let uniques = || {
            vec![
                terme("PERSON", "Marie Dupont"),
                terme("LOC", "Lyon"),
                terme("PERSON", "Lyon"),
                terme("PERSON", "Dupont"),
            ]
        };
        let repetes: Vec<CustomTerm> = (0..50).flat_map(|_| uniques()).collect();
        let une_fois = vault().pseudonymize("t1", texte, &uniques()).await.unwrap();
        let cinquante = vault().pseudonymize("t1", texte, &repetes).await.unwrap();
        assert_eq!(une_fois, cinquante);
        assert_eq!(
            une_fois.0,
            "[PERSON_1] habite [ADDRESS_1]. [LOC_1] plaît à [PERSON_1], et [PERSON_2] à [LOC_1]."
        );
    }

    /// Le NER (Presidio FR) étiquette parfois une adresse e-mail comme LOCATION,
    /// sur la plage exacte de la regex. Le format strict doit l'emporter, sinon
    /// l'e-mail sort en `[LOC_n]` — masqué, mais sous un type faux.
    #[tokio::test]
    async fn format_strict_prime_sur_le_ner() {
        let v = vault();
        let terms = vec![
            CustomTerm { typ: "LOC".into(), value: "marie.dupont@gmail.com".into() },
            // Même cas avec un terme plus long que la regex.
            CustomTerm { typ: "LOC".into(), value: "au 06 12 34 56 78".into() },
        ];
        let (clean, _) = v
            .pseudonymize(
                "_global",
                "Ecrire a marie.dupont@gmail.com ou au 06 12 34 56 78",
                &terms,
            )
            .await
            .unwrap();
        assert_eq!(clean, "Ecrire a [EMAIL_1] ou au [PHONE_1]");
    }

    /// Dans un texte qui est du JSON, la valeur est écrite comme le contenu
    /// d'une chaîne : le document reste lisible, et sa lecture rend la valeur
    /// exacte. Ailleurs, rien ne change.
    #[tokio::test]
    async fn une_valeur_restituee_dans_du_json_y_est_echappee() {
        let v = vault();
        let valeur = "SCI \"Les Lilas\" \\ Nord\n\tétage 2";
        let terme = CustomTerm {
            value: valeur.to_string(),
            typ: "ORG".to_string(),
        };
        let (masque, _) = v.pseudonymize("t", &format!("Client : {valeur}."), &[terme]).await.unwrap();
        assert_eq!(masque, "Client : [ORG_1].");

        let json = r#"{"client": "[ORG_1]", "inconnu": "[ORG_9]"}"#;
        let rendu = v.depseudonymize_json("t", json).await.unwrap();
        let document: serde_json::Value = serde_json::from_str(&rendu).expect(&rendu);
        assert_eq!(document["client"], valeur);
        assert_eq!(document["inconnu"], "[ORG_9]");
        // Les accents ne sont pas des caractères à échapper.
        assert!(rendu.contains("étage 2"), "{rendu}");

        assert_eq!(v.depseudonymize("t", "[ORG_1]").await.unwrap(), valeur);
    }

    #[tokio::test]
    async fn jeton_inconnu_laisse_tel_quel() {
        let v = vault();
        let out = v
            .depseudonymize("_global", "Voir [PERSON_9] svp")
            .await
            .unwrap();
        assert_eq!(out, "Voir [PERSON_9] svp");
    }

    #[tokio::test]
    async fn isolation_tenant_pas_de_restitution_croisee() {
        let v = vault();
        // Le tenant A jetonne un secret -> EMAIL_1.
        let (clean_a, _) = v.pseudonymize("A", "secret-a@x.fr", &[]).await.unwrap();
        assert_eq!(clean_a, "[EMAIL_1]");

        // Le tenant B demande à restituer le MÊME libellé de jeton : il n'a jamais
        // créé EMAIL_1 -> aucune fuite, le jeton reste tel quel.
        let out_b = v.depseudonymize("B", "[EMAIL_1]").await.unwrap();
        assert_eq!(out_b, "[EMAIL_1]");

        // A restitue correctement le sien.
        let out_a = v.depseudonymize("A", "[EMAIL_1]").await.unwrap();
        assert_eq!(out_a, "secret-a@x.fr");
    }

    /// Le cas qui a motivé la sanctuarisation des jetons (11/11/2026).
    ///
    /// Un texte déjà masqué repasse au masquage — réingestion d'un document,
    /// ou historique de conversation renvoyé avec la question. Le NER y voit
    /// « LOC_3 » et le propose comme localisation. Si on le masquait, le coffre
    /// se retrouverait avec une entrée dont la valeur est un nom de jeton, et
    /// l'adresse d'origine ne serait plus restituable par personne.
    #[tokio::test]
    async fn un_texte_deja_jetonne_ne_se_remasque_pas() {
        let v = vault();
        let texte = "47 rue [LOC_3], 75002 [LOC_4]";
        // Ce que renvoie Presidio sur un tel texte : les noms de jetons eux-mêmes.
        let terms = vec![
            CustomTerm {
                typ: "LOC".into(),
                value: "LOC_3".into(),
            },
            CustomTerm {
                typ: "LOC".into(),
                value: "LOC_4".into(),
            },
        ];

        let (clean, tokens) = v.pseudonymize("t1", texte, &terms).await.unwrap();

        // Les jetons traversent intacts. Le « 47 rue » qui les précède, lui, est
        // le numéro de voie que la passerelle de l'époque laissait en clair :
        // depuis `crate::adresse`, il est masqué — c'est le seul changement.
        assert_eq!(clean, "[ADDRESS_1] [LOC_3], 75002 [LOC_4]");
        assert_eq!(
            tokens,
            vec!["ADDRESS_1".to_string()],
            "aucun jeton ne doit être créé pour un nom de jeton : {tokens:?}"
        );
        // Et surtout : le coffre ne contient pas « LOC_3 » comme valeur.
        let out = v.depseudonymize("t1", "[LOC_3]").await.unwrap();
        assert_eq!(out, "[LOC_3]");
    }

    /// Une vraie donnée voisine d'un jeton reste masquée : la sanctuarisation
    /// ne couvre que les plages des jetons, pas le reste de la phrase.
    #[tokio::test]
    async fn une_donnee_a_cote_d_un_jeton_reste_masquee() {
        let v = vault();
        let (clean, tokens) = v
            .pseudonymize("t1", "[PERSON_1] écrit à marie@exemple.fr", &[])
            .await
            .unwrap();
        assert_eq!(clean, "[PERSON_1] écrit à [EMAIL_1]");
        assert_eq!(tokens, vec!["EMAIL_1".to_string()]);
    }

    /// Le défaut mesuré en production le 11/11/2026 : « 12 » partait en clair.
    ///
    /// Presidio étiquette la voie et la ville, jamais le numéro — un nombre seul
    /// n'est pas une entité. Le modèle recevait donc « 12 [LOC_1] a [LOC_2] »,
    /// et un numéro de voie plus une ville suffisent à retrouver un foyer.
    #[tokio::test]
    async fn le_numero_de_voie_ne_part_plus_en_clair() {
        let v = vault();
        let texte = "Jean Martin habite 12 rue des Lilas a Lyon, jean.martin@exemple.fr";
        let terms = vec![
            CustomTerm {
                typ: "PERSON".into(),
                value: "Jean Martin".into(),
            },
            CustomTerm {
                typ: "LOC".into(),
                value: "rue des Lilas".into(),
            },
            CustomTerm {
                typ: "LOC".into(),
                value: "Lyon".into(),
            },
        ];

        let (clean, _) = v.pseudonymize("t1", texte, &terms).await.unwrap();

        assert_eq!(clean, "[PERSON_1] habite [ADDRESS_1] a [LOC_1], [EMAIL_1]");
        assert!(!clean.contains("12"), "le numéro de voie : {clean}");
        assert_eq!(
            v.depseudonymize("t1", &clean).await.unwrap(),
            texte,
            "le round-trip doit restituer l'adresse exacte"
        );
    }

    /// Un NER qui étiquette la voie ET la ville d'un seul tenant.
    ///
    /// L'adresse est plus courte mais à format strict, donc prioritaire : si
    /// elle écartait ce lieu au lieu de l'absorber, le correctif du numéro
    /// coûterait la commune, qui repartirait en clair.
    #[tokio::test]
    async fn une_adresse_absorbe_le_lieu_quelle_chevauche() {
        let v = vault();
        let texte = "habite 12 rue des Lilas a Lyon depuis 2012";
        let terms = vec![CustomTerm {
            typ: "LOC".into(),
            value: "rue des Lilas a Lyon".into(),
        }];

        let (clean, tokens) = v.pseudonymize("t1", texte, &terms).await.unwrap();

        assert_eq!(clean, "habite [ADDRESS_1] depuis 2012");
        assert_eq!(tokens, vec!["ADDRESS_1".to_string()]);
        assert_eq!(v.depseudonymize("t1", &clean).await.unwrap(), texte);
    }

    #[tokio::test]
    async fn la_restitution_signale_les_jetons_non_resolus() {
        let v = vault();
        v.pseudonymize("t1", "marie@exemple.fr", &[]).await.unwrap();

        let r = v
            .depseudonymize_detaille("t1", "[EMAIL_1] vu avec [ORG_1] et [ORG_1]")
            .await
            .unwrap();

        assert_eq!(r.texte, "marie@exemple.fr vu avec [ORG_1] et [ORG_1]");
        assert_eq!(r.resolus, 1);
        assert_eq!(
            r.non_resolus,
            vec!["ORG_1".to_string()],
            "un même jeton non résolu ne doit être signalé qu'une fois"
        );
    }

    /// Convertit ce que rendrait Presidio en termes à jetonner, par le même
    /// chemin que la passerelle (`ner::to_terms`, donc avec ses exclusions).
    /// `valeurs` : (type Presidio, valeur). Presidio compte en CARACTÈRES, pas
    /// en octets : les positions sont converties, pour qu'un « € » ou un « · »
    /// placé avant la valeur ne les décale pas.
    fn termes_du_ner(texte: &str, valeurs: &[(&str, &str)]) -> Vec<CustomTerm> {
        let entites: Vec<crate::ner::PresidioEntity> = valeurs
            .iter()
            .map(|(typ, valeur)| {
                let octet = texte.find(valeur).expect("la valeur est dans le texte");
                let debut = texte[..octet].chars().count();
                crate::ner::PresidioEntity {
                    entity_type: (*typ).to_string(),
                    start: debut,
                    end: debut + valeur.chars().count(),
                    score: 0.85,
                }
            })
            .collect();
        crate::ner::to_terms(texte, &entites)
            .into_iter()
            .map(|(typ, value)| CustomTerm { typ, value })
            .collect()
    }

    /// Bug du 07/12/2026 : une facture anglaise lue par le modèle français.
    ///
    /// « Subtotal » sortait en `[LOC]`, « VAT » et « TX » en `[ORG]`, et la
    /// devise en `[LOC]` : le modèle de langage recevait une facture dont les
    /// libellés et la monnaie avaient disparu. Les vraies entités, elles,
    /// doivent rester masquées.
    #[tokio::test]
    async fn une_facture_anglaise_garde_son_vocabulaire_et_sa_devise() {
        let v = vault();
        let texte = "Acme Hosting LLC - Austin, TX 78701\n\
                     Hosted in Europe\n\
                     Dedicated server 24.79 EUR\n\
                     VPS Starter 7.99 EUR\n\
                     Subtotal 32.78 EUR\n\
                     VAT 20% 6.56 EUR";
        let terms = termes_du_ner(
            texte,
            &[
                ("ORGANIZATION", "Acme Hosting"),
                ("LOCATION", "Austin"),
                ("ORGANIZATION", "TX"),
                ("LOCATION", "Europe"),
                ("LOCATION", "EUR"),
                ("LOCATION", "Subtotal"),
                ("ORGANIZATION", "VAT"),
            ],
        );

        let (clean, tokens) = v.pseudonymize("t1", texte, &terms).await.unwrap();

        for intact in ["TX 78701", "24.79 EUR", "7.99 EUR", "Subtotal 32.78 EUR", "VAT 20%"] {
            assert!(clean.contains(intact), "« {intact} » devait rester lisible : {clean}");
        }
        assert_eq!(
            tokens,
            vec!["ORG_1".to_string(), "LOC_1".to_string(), "LOC_2".to_string()],
            "seuls l'éditeur, la ville et la région sont des données : {clean}"
        );
        assert!(!clean.contains("Acme Hosting") && !clean.contains("Austin"), "{clean}");

        // La devise n'étant plus un jeton, aucune restitution ne peut la
        // changer : « EUR » revient « EUR », et « Europe » ne revient que là
        // où le modèle a écrit le jeton de l'Europe.
        let reponse = v
            .depseudonymize("t1", "The VPS costs 7.99 EUR. It is hosted in [LOC_2].")
            .await
            .unwrap();
        assert_eq!(reponse, "The VPS costs 7.99 EUR. It is hosted in Europe.");
        assert_eq!(v.depseudonymize("t1", &clean).await.unwrap(), texte);
    }

    /// La facture de démonstration telle que l'aperçu de confidentialité l'a
    /// montrée en production le 07/12/2026 : « 4 masked item(s) · 1× LOC ·
    /// 3× ORG », et aucun des quatre n'était une donnée.
    ///
    /// ```text
    /// Brightwood [ORG_20].
    /// Austin, [ORG_21] Amount
    /// [LOC_12] (excl. [ORG_22]) €34.37
    /// [ORG_22] 20% €6.87
    /// ```
    ///
    /// Trois étaient des mots de facture. Le quatrième, « Consulting », était
    /// la seconde moitié de « Brightwood Consulting » : le seul vrai nom du
    /// document, dont la moitié qui identifie restait en clair.
    #[tokio::test]
    async fn la_facture_de_demonstration_ne_masque_que_le_nom_du_client() {
        let v = vault();
        let texte = "Invoice CloudNest Hosting\n\
                     No. 2026-001 · June 16, 2026 Web hosting provider (demo)\n\n\
                     Billed to\n\
                     Brightwood Consulting.\n\
                     Austin, TX\n\n\
                     Description Amount\n\n\
                     Email hosting (5 mailboxes) €1.59\n\n\
                     VPS hosting (monthly plan) €7.99\n\n\
                     Dedicated server (monthly plan) €24.79\n\n\
                     Subtotal (excl. VAT) €34.37\n\
                     VAT 20% €6.87\n\
                     Total (incl. VAT) €41.24";
        // Les quatre entités que le modèle français y voyait — la deuxième
        // enjambait deux lignes, d'où l'en-tête « Description » avalé.
        let terms = termes_du_ner(
            texte,
            &[
                ("ORGANIZATION", "Consulting"),
                ("ORGANIZATION", "TX\n\nDescription"),
                ("LOCATION", "Subtotal"),
                ("ORGANIZATION", "VAT"),
            ],
        );

        let (clean, tokens) = v.pseudonymize("t1", texte, &terms).await.unwrap();

        assert_eq!(
            clean,
            texte.replace("Brightwood Consulting", "[ORG_1]"),
            "seul le nom du client est une donnée"
        );
        assert_eq!(tokens, vec!["ORG_1".to_string()]);
        assert_eq!(v.depseudonymize("t1", &clean).await.unwrap(), texte);
    }

    /// Bug du 07/12/2026 : « I présente », « I évoque » dans les réponses sur
    /// une vidéo ou un audio.
    ///
    /// Le modèle français étiquette le pronom anglais « I » comme une
    /// personne. Jetonné, il était repris par le modèle de langage comme le
    /// nom de l'orateur, et la restitution l'affichait tel quel.
    #[tokio::test]
    async fn le_pronom_d_une_transcription_ne_devient_pas_l_orateur() {
        let v = vault();
        let texte = "I upload my invoice and ask a question. Il presente RoostDrive.";
        let terms = termes_du_ner(texte, &[("PERSON", "I"), ("PERSON", "Il")]);

        assert!(terms.is_empty(), "un pronom n'est pas une personne");
        let (clean, tokens) = v.pseudonymize("t1", texte, &terms).await.unwrap();
        assert_eq!(clean, texte);
        assert!(tokens.is_empty(), "{tokens:?}");
    }

    /// Second verrou du même bug : même fournie explicitement, une valeur ne
    /// se reconnaît qu'en mot entier. Le « I » de « Il » et le « Marie » de
    /// « Mariette » ne sont pas des occurrences du terme.
    #[tokio::test]
    async fn un_terme_ne_se_reconnait_qu_en_mot_entier() {
        let v = vault();
        let terms = vec![
            CustomTerm {
                typ: "PERSON".into(),
                value: "I".into(),
            },
            CustomTerm {
                typ: "PERSON".into(),
                value: "Marie".into(),
            },
        ];
        let texte = "Il présente la démo. I think Mariette et Marie sont là, l'Irlande aussi.";

        let (clean, _) = v.pseudonymize("t1", texte, &terms).await.unwrap();

        assert_eq!(
            clean,
            "Il présente la démo. [PERSON_1] think Mariette et [PERSON_2] sont là, l'Irlande aussi."
        );
        assert_eq!(v.depseudonymize("t1", &clean).await.unwrap(), texte);
    }

    /// La frontière de mot ne vaut que pour les écritures qui séparent leurs
    /// mots : un nom chinois, collé à ses voisins, doit rester masqué.
    #[tokio::test]
    async fn un_nom_dans_une_ecriture_sans_espaces_reste_masque() {
        let v = vault();
        let terms = vec![CustomTerm {
            typ: "PERSON".into(),
            value: "张伟".into(),
        }];
        let (clean, _) = v.pseudonymize("t1", "我是张伟的朋友", &terms).await.unwrap();
        assert_eq!(clean, "我是[PERSON_1]的朋友");
    }

    /// Ce que l'isolation ne protège **pas**, et qu'il faut documenter.
    ///
    /// Le compteur de jetons est propre à chaque (espace, type) : deux
    /// sous-espaces d'un même compte attribuent tous deux `EMAIL_1`, à des
    /// valeurs différentes. Restituer dans le mauvais espace ne renvoie donc
    /// pas toujours le jeton intact : cela peut renvoyer, sans aucun signal,
    /// la donnée de quelqu'un d'autre. `non_resolus` ne rattrape pas ce cas —
    /// le jeton est résolu, simplement vers la mauvaise personne. Seul
    /// l'appelant peut l'éviter, en passant le même `tenant_id` au masquage et
    /// à la restitution.
    #[tokio::test]
    async fn un_meme_libelle_designe_deux_personnes_dans_deux_sous_espaces() {
        let v = vault();
        let (a, _) = v
            .pseudonymize("cpt", "reelle@client.fr", &[])
            .await
            .unwrap();
        let (b, _) = v
            .pseudonymize("cpt:dossier", "autre@client.fr", &[])
            .await
            .unwrap();
        assert_eq!(a, "[EMAIL_1]");
        assert_eq!(b, "[EMAIL_1]", "les compteurs sont indépendants par espace");

        let r = v.depseudonymize_detaille("cpt", &b).await.unwrap();
        assert_eq!(r.texte, "reelle@client.fr", "substitution silencieuse");
        assert!(
            r.non_resolus.is_empty(),
            "rien ne signale l'erreur : le jeton a bien été résolu"
        );
    }

    /// Les six écritures relevées le 22/12/2026. Avant, seule la dernière
    /// était restituée, et aucune des autres ne figurait dans `non_resolus`.
    #[tokio::test]
    async fn un_jeton_recopie_de_travers_est_restitue_ou_signale() {
        let v = vault();
        let terme = [CustomTerm { typ: "PERSON".into(), value: "Camille Roussel".into() }];
        let (masque, _) = v.pseudonymize("t1", "Camille Roussel", &terme).await.unwrap();
        assert_eq!(masque, "[PERSON_1]");

        // Les deux crochets sont là : restitué, quelle que soit l'écriture.
        for (ecrit, attendu) in [
            ("[PERSON_1]", "Camille Roussel"),
            ("[person_1]", "Camille Roussel"),
            ("[Person_1]", "Camille Roussel"),
            ("[PERSON 1]", "Camille Roussel"),
            ("[PERSON\u{a0}1]", "Camille Roussel"),
            (r"\[PERSON\_1\]", "Camille Roussel"),
            (r"\[person\_1\]", "Camille Roussel"),
            ("**[PERSON_1]**", "**Camille Roussel**"),
        ] {
            let r = v
                .depseudonymize_detaille("t1", &format!("Signé par {ecrit} hier."))
                .await
                .unwrap();
            assert_eq!(r.texte, format!("Signé par {attendu} hier."), "{ecrit}");
            assert_eq!(r.resolus, 1, "{ecrit}");
            assert!(r.non_resolus.is_empty(), "{ecrit} : {:?}", r.non_resolus);
        }

        // Un crochet manque : jamais restitué, toujours signalé.
        for ecrit in ["PERSON_1", "[PERSON_1", "PERSON_1]", r"PERSON\_1"] {
            let texte = format!("Signé par {ecrit} hier.");
            let r = v.depseudonymize_detaille("t1", &texte).await.unwrap();
            assert_eq!(r.texte, texte, "{ecrit} ne doit pas être restitué");
            assert_eq!(r.resolus, 0, "{ecrit}");
            assert_eq!(r.non_resolus, vec!["PERSON_1".to_string()], "{ecrit}");
        }

        // La troncature qui justifie ce refus : « [PERSON_1 » en fin de
        // réponse coupée peut être le début de « [PERSON_12] ».
        let r = v.depseudonymize_detaille("t1", "Signé par [PERSON_1").await.unwrap();
        assert_eq!(r.texte, "Signé par [PERSON_1");
    }

    /// « Ne restitue jamais au hasard » : une écriture approchante ne rend une
    /// valeur que si le jeton qu'elle désigne existe dans cet espace.
    #[tokio::test]
    async fn une_ecriture_approchante_ne_restitue_que_son_propre_jeton() {
        let v = vault();
        let terme = [CustomTerm { typ: "PERSON".into(), value: "Camille Roussel".into() }];
        v.pseudonymize("t1", "Camille Roussel", &terme).await.unwrap();

        // Jeton d'un type connu, mais jamais attribué : laissé, et signalé.
        let r = v
            .depseudonymize_detaille("t1", "[person_7] puis [PERSON 12] puis PERSON_9")
            .await
            .unwrap();
        assert_eq!(r.texte, "[person_7] puis [PERSON 12] puis PERSON_9");
        assert_eq!(r.resolus, 0);
        assert_eq!(r.non_resolus, vec!["PERSON_7", "PERSON_12", "PERSON_9"]);

        // Le même jeton vu d'un autre espace : rien n'en sort. Le type n'y a
        // jamais servi, l'écriture approchante n'y est donc même pas signalée.
        let r = v.depseudonymize_detaille("autre", "[person_1] et PERSON_1").await.unwrap();
        assert_eq!(r.texte, "[person_1] et PERSON_1");
        assert!(r.non_resolus.is_empty(), "{:?}", r.non_resolus);
        // L'écriture exacte, elle, reste signalée comme avant.
        let r = v.depseudonymize_detaille("autre", "[PERSON_1]").await.unwrap();
        assert_eq!(r.texte, "[PERSON_1]");
        assert_eq!(r.non_resolus, vec!["PERSON_1"]);
    }

    /// Ce qui a la forme d'un jeton sans en être un ne doit ni changer, ni
    /// remplir `non_resolus` : une réponse sourcée en est pleine.
    #[tokio::test]
    async fn ce_qui_ressemble_a_un_jeton_sans_en_etre_un_est_ignore() {
        let v = vault();
        v.pseudonymize("t1", "marie@exemple.fr", &[]).await.unwrap();

        let texte = "Voir [Source 1], [note 2] et [Figure 3] ; encodage UTF_8, \
                     norme ISO_9001, [x](http://exemple.fr/a_1), article 12.";
        let r = v.depseudonymize_detaille("t1", texte).await.unwrap();
        assert_eq!(r.texte, texte);
        assert_eq!(r.resolus, 0);
        assert!(r.non_resolus.is_empty(), "{:?}", r.non_resolus);

        // Collé à un mot, ce n'est plus le nom d'un jeton.
        let r = v.depseudonymize_detaille("t1", "MON_EMAIL_1 et EMAIL_1bis").await.unwrap();
        assert!(r.non_resolus.is_empty(), "{:?}", r.non_resolus);
        // Seul, c'en est un — signalé, pas restitué : c'est aussi un nom de colonne.
        let r = v.depseudonymize_detaille("t1", "la colonne EMAIL_1").await.unwrap();
        assert_eq!(r.texte, "la colonne EMAIL_1");
        assert_eq!(r.non_resolus, vec!["EMAIL_1"]);
    }

    /// Mesuré le 22/12/2026 : « 69003 [LOC_3] ». Le code postal restait en
    /// clair devant la commune, seul ou derrière une voie sans numéro.
    #[tokio::test]
    async fn le_code_postal_suit_la_commune_dans_son_jeton() {
        let v = vault();
        let lieux = [
            CustomTerm { typ: "LOC".into(), value: "Lyon".into() },
            CustomTerm { typ: "LOC".into(), value: "rue des Lilas".into() },
        ];
        for (texte, attendu) in [
            ("Le siège est à 69003 Lyon.", "Le siège est à [LOC_1]."),
            ("Elle habite rue des Lilas, 69003 Lyon depuis mars.", "Elle habite [LOC_2], [LOC_1] depuis mars."),
            ("Camille\n69003 Lyon", "Camille\n[LOC_1]"),
        ] {
            let (masque, _) = v.pseudonymize("t1", texte, &lieux).await.unwrap();
            assert_eq!(masque, attendu, "{texte}");
            assert_eq!(v.depseudonymize("t1", &masque).await.unwrap(), texte);
        }
        // Une espace insécable sépare aussi le code de la commune.
        let (masque, _) = v.pseudonymize("t1", "à 69003\u{a0}Lyon", &lieux).await.unwrap();
        assert_eq!(masque, "à [LOC_1]");
        // Un nombre de cinq chiffres n'est un code postal que devant le lieu.
        for texte in [
            "Budget de 35000 euros pour Lyon.",
            "Réf. A69003 Lyon",
            "Total 1,69003 Lyon",
            "Dossier 690031 Lyon",
            "Code 00123 Lyon",
            "69003\nLyon",
        ] {
            let (masque, _) = v.pseudonymize("t1", texte, &lieux).await.unwrap();
            assert_eq!(masque, texte.replace("Lyon", "[LOC_3]"), "{texte}");
        }
    }
}
