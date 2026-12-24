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
