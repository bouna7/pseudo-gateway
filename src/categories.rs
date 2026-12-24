//! Les catégories de données que l'appelant peut choisir de laisser en clair.
//!
//! # Pourquoi si peu
//!
//! La 0.5.27 laissait l'appelant démasquer n'importe quel type, y compris les
//! noms de personnes, les e-mails ou les numéros de sécurité sociale. Décision
//! du 24/12/2026 : ce que la passerelle masquait depuis l'origine reste masqué
//! **d'office**. Le choix ne porte plus que sur des informations qui situent un
//! texte sans désigner quelqu'un, et dont le modèle a souvent besoin pour
//! répondre : un pays, le nom d'une banque, celui d'un hôpital.
//!
//! # Comment une valeur est rangée
//!
//! Par des listes et des mots-clés, sans modèle : la passerelle ne décide pas
//! de laisser une valeur en clair sur une devinette statistique. Une valeur
//! détectée comme **personne** n'entre dans aucune catégorie — « France » ou
//! « Dominique », quand c'est un prénom, reste masqué.

use crate::normalize;
use once_cell::sync::Lazy;
use regex::Regex;

/// Une catégorie que l'appelant peut laisser en clair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Categorie {
    Pays,
    Banque,
    Hopital,
}

impl Categorie {
    pub const TOUTES: [Categorie; 3] = [Categorie::Pays, Categorie::Banque, Categorie::Hopital];

    /// Le nom que l'appelant écrit dans `unmasked_types`.
    pub fn nom(self) -> &'static str {
        match self {
            Categorie::Pays => "COUNTRY",
            Categorie::Banque => "BANK",
            Categorie::Hopital => "HOSPITAL",
        }
    }

    /// Ce que la catégorie couvre, pour les messages d'erreur.
    pub fn libelle(self) -> &'static str {
        match self {
            Categorie::Pays => "pays",
            Categorie::Banque => "banques",
            Categorie::Hopital => "hôpitaux et cliniques",
        }
    }

    /// Lit un nom fourni par l'appelant, sans tenir compte de la casse ni des
    /// accents. Le nom français est accepté aussi.
    pub fn lire(nom: &str) -> Option<Categorie> {
        match normalize::base(nom).as_str() {
            "country" | "pays" => Some(Categorie::Pays),
            "bank" | "banque" => Some(Categorie::Banque),
            "hospital" | "hopital" => Some(Categorie::Hopital),
            _ => None,
        }
    }

    /// « COUNTRY (pays), BANK (banques), HOSPITAL (hôpitaux et cliniques) ».
    pub fn liste() -> String {
        Self::TOUTES
            .iter()
            .map(|c| format!("{} ({})", c.nom(), c.libelle()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Pays, en forme canonique (minuscules, sans accents, traits d'union lus comme
/// des espaces). Les noms français, puis les noms anglais et sigles courants.
///
/// Absents à dessein : « Dominique » et « Maurice », prénoms avant d'être des
/// pays (« île Maurice » y est).
const PAYS: &[&str] = &[
    // Afrique
    "afrique du sud", "algerie", "angola", "benin", "botswana", "burkina faso", "burundi",
    "cameroun", "cap vert", "centrafrique", "republique centrafricaine", "comores", "congo",
    "republique du congo", "republique democratique du congo", "rdc", "cote d'ivoire",
    "djibouti", "egypte", "erythree", "eswatini", "ethiopie", "gabon", "gambie", "ghana",
    "guinee", "guinee bissau", "guinee equatoriale", "kenya", "lesotho", "liberia", "libye",
    "madagascar", "malawi", "mali", "maroc", "ile maurice", "mauritanie", "mozambique",
    "namibie", "niger", "nigeria", "ouganda", "rwanda", "sao tome et principe", "senegal",
    "seychelles", "sierra leone", "somalie", "soudan", "soudan du sud", "tanzanie", "tchad",
    "togo", "tunisie", "zambie", "zimbabwe",
    // Amériques
    "antigua et barbuda", "argentine", "bahamas", "barbade", "belize", "bolivie", "bresil",
    "canada", "chili", "colombie", "costa rica", "cuba", "republique dominicaine", "equateur",
    "etats unis", "etats unis d'amerique", "usa", "guatemala", "guyana", "haiti", "honduras",
    "jamaique", "mexique", "nicaragua", "panama", "paraguay", "perou", "salvador", "suriname",
    "trinite et tobago", "uruguay", "venezuela",
    // Asie
    "afghanistan", "arabie saoudite", "armenie", "azerbaidjan", "bahrein", "bangladesh",
    "bhoutan", "birmanie", "myanmar", "brunei", "cambodge", "chine", "coree", "coree du nord",
    "coree du sud", "emirats arabes unis", "georgie", "inde", "indonesie", "irak", "iran",
    "israel", "japon", "jordanie", "kazakhstan", "kirghizistan", "koweit", "laos", "liban",
    "malaisie", "maldives", "mongolie", "nepal", "oman", "ouzbekistan", "pakistan", "palestine",
    "philippines", "qatar", "singapour", "sri lanka", "syrie", "tadjikistan", "taiwan",
    "thailande", "timor oriental", "turkmenistan", "turquie", "vietnam", "viet nam", "yemen",
    // Europe
    "albanie", "allemagne", "andorre", "angleterre", "autriche", "belgique", "bielorussie",
    "bosnie", "bosnie herzegovine", "bulgarie", "chypre", "croatie", "danemark", "ecosse",
    "espagne", "estonie", "finlande", "france", "grece", "hongrie", "irlande",
    "irlande du nord", "islande", "italie", "kosovo", "lettonie", "liechtenstein", "lituanie",
    "luxembourg", "macedoine", "macedoine du nord", "malte", "moldavie", "monaco",
    "montenegro", "norvege", "pays bas", "pays de galles", "pologne", "portugal",
    "republique tcheque", "tchequie", "roumanie", "royaume uni", "russie", "saint marin",
    "serbie", "slovaquie", "slovenie", "suede", "suisse", "ukraine", "vatican",
    // Océanie
    "australie", "fidji", "kiribati", "iles marshall", "micronesie", "nauru",
    "nouvelle zelande", "palaos", "papouasie nouvelle guinee", "samoa", "iles salomon",
    "tonga", "tuvalu", "vanuatu",
    // Noms anglais et sigles
    "algeria", "argentina", "austria", "belgium", "brazil", "cambodia", "cameroon", "chile",
    "china", "colombia", "croatia", "czech republic", "denmark", "egypt", "england",
    "ethiopia", "finland", "germany", "greece", "hungary", "india", "indonesia", "iraq",
    "ireland", "italy", "ivory coast", "japan", "jordan", "lebanon", "malaysia", "mexico",
    "morocco", "netherlands", "new zealand", "north korea", "norway", "peru", "poland",
    "romania", "russia", "saudi arabia", "scotland", "singapore", "south africa",
    "south korea", "spain", "sweden", "switzerland", "syria", "thailand", "tunisia", "turkey",
    "uae", "uk", "united arab emirates", "united kingdom", "united states",
    "united states of america", "wales",
];

/// Un de ces mots dans le nom, et c'est une banque.
const MOTS_DE_BANQUE: &[&str] = &[
    "banque", "banques", "bank", "banking", "banca", "banco", "credit", "bnp", "paribas", "lcl",
    "hsbc", "cic", "bred", "natixis", "bpce", "boursorama", "boursobank", "fortuneo", "monabanq",
    "revolut", "qonto", "santander", "barclays", "ubs", "citibank", "jpmorgan", "attijariwafa",
    "ecobank", "cbao", "bicis",
];

/// Banques dont le nom ne contient aucun de ces mots, écrites en entier.
const BANQUES: &[&str] = &[
    "societe generale", "caisse d'epargne", "ing", "n26", "goldman sachs", "morgan stanley",
    "wells fargo",
];

/// Un de ces mots dans le nom, et c'est un établissement de soins.
const MOTS_D_HOPITAL: &[&str] = &[
    "hopital", "hopitaux", "hospital", "hospitalier", "hospitaliere", "hospitaliers",
    "hospitalieres", "hospices", "clinique", "cliniques", "polyclinique", "chu", "chr", "chru",
    "aphp", "maternite", "ehpad", "dispensaire",
];

/// Établissements désignés par une expression.
const EXPRESSIONS_D_HOPITAL: &[&str] = &["ap hp", "centre de sante", "maison de sante"];

/// Les mots qui annoncent le nom d'un établissement : « CHU de », « clinique
/// du », « centre hospitalier universitaire de ». Sur une seule ligne. À lire
/// avec les options `i` et `x`.
const ANNONCE: &str = r"
            (?: (?:centre|groupe|groupement|[ée]tablissement|p[ôo]le)[\ \u{a0}\u{202f}]hospitalier
              | h[ôo]pital | hospices | clinique | polyclinique | maternit[ée] | dispensaire
              | chu | chr | chru | ehpad | (?:centre|maison)[\ ]de[\ ]sant[ée] )
            (?: [\ \u{a0}\u{202f}](?:universitaire|r[ée]gional|intercommunal|civils?|priv[ée]e?|public) )*
            [\ \u{a0}\u{202f}]
            (?: de[\ ]la[\ ] | de[\ ]l['\u{2019}] | (?:de|du|des)[\ \u{a0}\u{202f}] | d['\u{2019}] )?
";

/// L'annonce en fin de texte, et le mot qui la précède.
static ETABLISSEMENT_EN_FIN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(
        r"(?ix) (?: (?P<det>\w+) [\ \u{{a0}}\u{{202f}}]+ | \b ) (?P<nom> {ANNONCE} )$"
    ))
    .expect("regex des établissements")
});

/// L'annonce suivie d'un nom propre : jusqu'à quatre mots capitalisés.
static ETABLISSEMENT_NOMME: Lazy<Regex> = Lazy::new(|| {
    let mot = r"(?-i:\p{Lu}) \w* (?: ['\u{2019}\-] \w+ )*";
    Regex::new(&format!(r"(?ix) \b (?: {ANNONCE} ) (?P<propre> {mot} (?: \  {mot} ){{0,3}} )"))
        .expect("regex des établissements nommés")
});

/// Les noms propres qui suivent un mot d'établissement, et leur place : « Lyon »
/// dans « à l'hôpital de Lyon ».
///
/// Le modèle les rate selon la phrase. Mesuré le 24/12/2026 : « Le CHU de
/// Bordeaux l'a reçu » rend la ville, « hospitalisée à l'hôpital de Lyon » ne
/// rend rien, et la ville partait en clair.
pub fn noms_d_etablissement(text: &str) -> Vec<(usize, &str)> {
    ETABLISSEMENT_NOMME
        .captures_iter(text)
        .filter_map(|c| c.name("propre"))
        // « HÔPITAL DE JOUR », en titre, ne nomme personne.
        .filter(|m| !matches!(normalize::base(m.as_str()).as_str(), "jour" | "semaine" | "nuit"))
        .map(|m| (m.start(), m.as_str()))
        .collect()
}

/// Où commence, dans `avant`, l'établissement dont le nom suit immédiatement.
///
/// Le modèle ne rend souvent que la ville : « Bordeaux » dans « CHU de
/// Bordeaux ». « Une clinique de Lyon » n'est pas le nom d'un établissement :
/// la ville y reste une ville.
pub fn debut_d_hopital(avant: &str) -> Option<usize> {
    // Les mots cherchés tiennent en bien moins de cent octets.
    let mut depuis = avant.len().saturating_sub(100);
    while !avant.is_char_boundary(depuis) {
        depuis += 1;
    }
    let trouve = ETABLISSEMENT_EN_FIN.captures(&avant[depuis..])?;
    let quelconque = trouve.name("det").is_some_and(|d| {
        matches!(
            normalize::base(d.as_str()).as_str(),
            "un" | "une" | "autre" | "chaque" | "aucun" | "aucune" | "quelle" | "quel"
        )
    });
    trouve.name("nom").filter(|_| !quelconque).map(|nom| depuis + nom.start())
}

/// Forme sous laquelle une valeur est comparée aux listes : celle de
/// [`normalize::base`], les traits d'union lus comme des espaces, l'apostrophe
/// typographique ramenée à la droite, et l'article de tête retiré.
fn canonique(value: &str) -> String {
    let base = normalize::base(&value.replace(['-', '\u{2010}', '\u{2011}'], " "))
        .replace('\u{2019}', "'");
    for article in ["le ", "la ", "les ", "l'", "the "] {
        if let Some(nu) = base.strip_prefix(article) {
            return nu.to_string();
        }
    }
    base
}

/// La catégorie d'une valeur détectée, s'il y en a une.
///
/// `typ` est le type sous lequel la détection l'a rendue. Une personne n'entre
/// dans aucune catégorie ; un pays n'est cherché que parmi les lieux et les
/// organisations, le modèle hésitant entre les deux.
pub fn de(typ: &str, value: &str) -> Option<Categorie> {
    if !matches!(typ, "LOC" | "ORG") {
        return None;
    }
    let nom = canonique(value);
    if PAYS.contains(&nom.as_str()) {
        return Some(Categorie::Pays);
    }
    let contient = |mots: &[&str]| {
        nom.split(|c: char| !c.is_alphanumeric()).any(|mot| mots.contains(&mot))
    };
    let dit = |expressions: &[&str]| {
        expressions.iter().any(|e| nom == *e || nom.starts_with(&format!("{e} ")))
    };
    if contient(MOTS_D_HOPITAL) || dit(EXPRESSIONS_D_HOPITAL) {
        return Some(Categorie::Hopital);
    }
    if contient(MOTS_DE_BANQUE) || dit(BANQUES) {
        return Some(Categorie::Banque);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn une_valeur_est_rangee_par_son_nom() {
        for (typ, valeur, attendu) in [
            ("LOC", "France", Some(Categorie::Pays)),
            ("LOC", "la Côte d’Ivoire", Some(Categorie::Pays)),
            ("ORG", "États-Unis", Some(Categorie::Pays)),
            ("LOC", "ROYAUME-UNI", Some(Categorie::Pays)),
            ("LOC", "United Kingdom", Some(Categorie::Pays)),
            ("ORG", "Banque Populaire", Some(Categorie::Banque)),
            ("ORG", "BNP Paribas", Some(Categorie::Banque)),
            ("ORG", "Crédit Agricole", Some(Categorie::Banque)),
            ("ORG", "Société Générale", Some(Categorie::Banque)),
            ("ORG", "Caisse d'Épargne Rhône Alpes", Some(Categorie::Banque)),
            ("LOC", "Hôpital Édouard Herriot", Some(Categorie::Hopital)),
            ("ORG", "CHU de Bordeaux", Some(Categorie::Hopital)),
            ("ORG", "Clinique Pasteur", Some(Categorie::Hopital)),
            ("ORG", "AP-HP", Some(Categorie::Hopital)),
            // Ni l'un ni l'autre : la valeur reste masquée d'office.
            ("LOC", "Lyon", None),
            ("ORG", "Atelier Morel", None),
            ("ORG", "Société Morel", None),
            ("LOC", "Francheville", None),
            ("ORG", "Banquet du Port", None),
        ] {
            assert_eq!(de(typ, valeur), attendu, "{typ} « {valeur} »");
        }
    }

    #[test]
    fn un_hopital_se_reconnait_a_ce_qui_precede_la_ville() {
        for (avant, attendu) in [
            ("Le CHU de ", Some("CHU de ")),
            ("chu ", Some("chu ")),
            ("Suivie à l'hôpital d'", Some("hôpital d'")),
            ("le centre hospitalier universitaire de ", Some("centre hospitalier universitaire de ")),
            ("Été : la clinique du ", Some("clinique du ")),
            ("Opérée dans une clinique de ", None),
            ("La mairie de ", None),
            ("La clinique à ", None),
            ("Clinique\n", None),
            ("Le brochu de ", None),
        ] {
            assert_eq!(debut_d_hopital(avant).map(|i| &avant[i..]), attendu, "{avant:?}");
        }
        // Loin dans un texte accentué, la fenêtre tombe au milieu d'une lettre.
        let long = format!("{}le CHU de ", "é".repeat(200));
        assert_eq!(debut_d_hopital(&long).map(|i| &long[i..]), Some("CHU de "));
    }

    #[test]
    fn le_nom_d_un_etablissement_se_lit_sans_le_modele() {
        for (texte, attendu) in [
            ("Hospitalisée à l'hôpital de Lyon hier.", vec!["Lyon"]),
            ("à l’hôpital d’Évreux", vec!["Évreux"]),
            ("CHU de Clermont-Ferrand, clinique Pasteur", vec!["Clermont-Ferrand", "Pasteur"]),
            ("à l'hôpital Édouard Herriot de Lyon", vec!["Édouard Herriot"]),
            ("CENTRE HOSPITALIER DE VALENCE", vec!["VALENCE"]),
            ("dans une clinique de Lyon", vec!["Lyon"]),
            ("L'hôpital de jour. Il a vu le CHU. Marie aussi.", vec![]),
            ("HÔPITAL DE JOUR", vec![]),
            ("Clinique\nMarie Dupont", vec![]),
            ("Le brochu Lyon", vec![]),
        ] {
            let lus: Vec<&str> = noms_d_etablissement(texte).into_iter().map(|(_, n)| n).collect();
            assert_eq!(lus, attendu, "{texte}");
        }
    }

    /// Un prénom qui est aussi un nom de pays reste une personne.
    #[test]
    fn une_personne_n_entre_dans_aucune_categorie() {
        for valeur in ["France", "France Gall", "Irlande", "Clinique Pasteur"] {
            assert_eq!(de("PERSON", valeur), None, "{valeur}");
        }
        for typ in ["ADDRESS", "EMAIL", "PHONE", "IBAN", "CARD", "NIR"] {
            assert_eq!(de(typ, "France"), None, "{typ}");
        }
    }

    #[test]
    fn les_noms_se_lisent_en_francais_comme_en_anglais() {
        assert_eq!(Categorie::lire("country"), Some(Categorie::Pays));
        assert_eq!(Categorie::lire("Pays"), Some(Categorie::Pays));
        assert_eq!(Categorie::lire("BANQUE"), Some(Categorie::Banque));
        assert_eq!(Categorie::lire("Hôpital"), Some(Categorie::Hopital));
        assert_eq!(Categorie::lire("LOC"), None);
        assert_eq!(
            Categorie::liste(),
            "COUNTRY (pays), BANK (banques), HOSPITAL (hôpitaux et cliniques)"
        );
    }
}
