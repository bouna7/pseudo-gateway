//! Ce que la détection automatique (NER) ne doit jamais jetonner.
//!
//! # Pourquoi ce module existe
//!
//! Le modèle chargé dans Presidio est français (`fr_core_news_lg`), et il lit
//! aussi les documents anglais. Sur une facture anglaise, un mot capitalisé
//! qu'il ne connaît pas devient une entité : constaté le 07/12/2026, « Subtotal »
//! sortait en `[LOC]`, « VAT » et « TX » en `[ORG]`, et le pronom « I » d'une
//! transcription en `[PERSON]`.
//!
//! Deux dégâts, tous deux visibles par l'utilisateur :
//!
//! - le modèle de langage ne lit plus la facture (« [LOC_2] 24.79 [LOC_3] » ne
//!   dit plus ce qui est un sous-total ni dans quelle devise) ;
//! - un pronom devenu `[PERSON_4]` est repris par le modèle comme le nom de
//!   l'orateur — « [PERSON_4] présente… » — et la restitution affiche
//!   « I présente ».
//!
//! Aucun de ces mots n'est une donnée personnelle : les laisser en clair ne
//! coûte rien à la confidentialité et rend le document lisible.
//!
//! # Ce qui n'est PAS filtré ici
//!
//! Les termes fournis par l'appelant (`custom_terms`) et les détecteurs à format
//! strict (e-mail, IBAN, carte, téléphone, adresse) : l'appelant sait ce qu'il
//! veut masquer, et une regex ne prend pas « Subtotal » pour un lieu.

use crate::normalize;
use once_cell::sync::Lazy;
use std::collections::HashSet;

/// Pronoms, articles, prépositions et formules de politesse (français et
/// anglais), en forme canonique (minuscules, sans accents).
const MOTS_OUTILS: &[&str] = &[
    // français
    "je", "tu", "il", "elle", "on", "nous", "vous", "ils", "elles", "moi", "toi", "lui", "eux",
    "leur", "leurs", "me", "te", "se", "ce", "cet", "cette", "ces", "ca", "cela", "ceci", "mon",
    "ma", "mes", "ton", "ta", "tes", "son", "sa", "ses", "notre", "nos", "votre", "vos", "le",
    "la", "les", "un", "une", "des", "du", "de", "au", "aux", "et", "ou", "mais", "donc", "ni",
    "car", "que", "qui", "quoi", "dont", "en", "dans", "sur", "sous", "par", "pour", "avec",
    "sans", "chez", "vers", "entre", "contre", "selon", "avant", "apres", "depuis", "puis",
    "soit", "ainsi", "oui", "non", "bonjour", "bonsoir", "salut", "merci", "cordialement",
    "madame", "monsieur", "mademoiselle", "mme", "mlle", "mr", "mrs", "ms",
    // Titres et clôture d'un acte : « Signature / Fait à Lyon, le… » sortait
    // en « [PERSON_3] à [LOC_1] » (constaté en production le 18/12/2026).
    "fait", "signature", "signatures", "objet", "duree", "accord", "confidentialite",
    // anglais
    "you", "he", "she", "it", "we", "they", "him", "her", "us", "them", "my", "your", "his",
    "its", "our", "their", "mine", "yours", "this", "that", "these", "those", "the", "an", "and",
    "or", "but", "of", "to", "in", "at", "by", "for", "from", "with", "without", "as", "is",
    "are", "was", "were", "be", "yes", "no", "hello", "hi", "dear", "thanks", "thank", "regards",
    "sincerely", "sir", "madam",
];

/// Vocabulaire de facture et de comptabilité qui n'est jamais un nom de
/// personne. « Total » en fait partie : sur une facture, c'est le mot, pas le
/// groupe pétrolier — le nom d'une société cotée n'est pas une donnée
/// personnelle, on assume de ne plus le masquer quand il est écrit seul.
const COMPTABLES: &[&str] = &[
    // anglais
    "subtotal", "sub", "total", "totals", "vat", "tax", "taxes", "gst", "hst", "pst", "invoice",
    "invoices", "amount", "amounts", "quantity", "qty", "unit", "units", "description",
    "discount", "balance", "due", "paid", "unpaid", "payment", "payments", "payable", "receipt",
    "net", "gross", "credit", "debit", "fee", "fees", "charge", "charges", "item", "items",
    "billing", "billed", "shipping", "order", "purchase", "po", "sku", "ref", "reference",
    "number", "date", "period", "terms", "currency", "vendor", "customer", "supplier", "client",
    "service", "services", "product", "products", "summary", "details", "notes", "memo",
    "remittance", "account", "statement", "estimate", "quote", "proforma", "incl", "excl",
    "including", "excluding",
    // français
    "soustotal", "tva", "ht", "ttc", "facture", "factures", "montant", "montants", "quantite",
    "qte", "prix", "unitaire", "designation", "libelle", "remise", "solde", "paye", "payee",
    "paiement", "reglement", "recu", "avoir", "acompte", "echeance", "taxe", "frais", "article",
    "articles", "commande", "devis", "livraison", "numero", "periode", "conditions",
    "fournisseur", "prestation", "prestations", "produit", "produits", "recapitulatif", "detail",
    "brut", "rib", "bic", "swift", "iban", "siret", "siren", "ape", "naf", "rcs", "capital",
    // noms de devises sans homonyme courant parmi les noms de personnes
    "euro", "euros", "dollar", "dollars", "yen", "yuan", "dirham", "dirhams", "dinar", "dinars",
    "cfa", "fcfa", "cent", "cents", "centime", "centimes",
];

/// Formes juridiques. Seule, une forme juridique ne nomme personne : sur
/// « Brightwood Inc. », le modèle français ne retenait que « Inc » — le nom de
/// la société restait en clair et son suffixe devenait `[ORG_20]` (constaté le
/// 07/12/2026). « Brightwood Inc » détecté d'un seul tenant reste masqué :
/// « brightwood » n'est dans aucune liste.
///
/// Écrite après un nom, elle signale au contraire une société que le modèle
/// peut ignorer tout à fait : voir `ner::societes`.
const FORMES_JURIDIQUES: &[&str] = &[
    "inc", "llc", "ltd", "corp", "co", "plc", "llp", "gmbh", "sas", "sasu", "sarl", "eurl",
    "sci", "snc", "srl", "bv", "ag", "sa", "selarl", "selas", "scp", "scop", "gie",
];

/// Mots génériques d'une raison sociale : ils décrivent une activité, ils ne
/// nomment personne. Sur « Brightwood Consulting. », le modèle français ne
/// retenait que « Consulting » — le nom restait en clair, sa seconde moitié
/// devenait `[ORG_20]` (constaté le 07/12/2026).
///
/// Double usage, avec [`FORMES_JURIDIQUES`] :
/// - seul, un tel mot n'est pas une organisation : il est écarté ;
/// - précédé d'un nom propre, il le complète : la détection recule sur ce nom
///   (voir `ner::completer_raison_sociale`) et masque l'ensemble.
const MOTS_DE_RAISON_SOCIALE: &[&str] = &[
    // anglais
    "consulting", "group", "holding", "holdings", "hosting", "solutions", "studio", "studios",
    "labs", "technologies", "technology", "tech", "software", "systems", "partners",
    "associates", "agency", "company", "industries", "international", "media", "digital",
    "logistics", "ventures", "enterprises", "global", "worldwide", "network", "networks",
    "cloud", "design", "finance", "communications", "engineering", "institute", "foundation",
    "services", "service",
    // français
    "conseil", "conseils", "groupe", "systemes", "associes", "agence", "compagnie", "societe",
    "cabinet", "etablissements", "ets", "entreprise", "entreprises", "immobilier",
    "transport", "transports", "communication", "ingenierie", "institut", "fondation",
    "association",
];

/// Sigles techniques et de gestion qu'un document d'entreprise répète sans
/// qu'ils désignent une organisation. Le modèle français prend volontiers un
/// mot tout en capitales pour une entité (« CDI » en personne, mesuré le
/// 31/10/2026) ; masquer « VPS » dans une facture, c'est rendre la ligne
/// introuvable pour qui demande « combien coûte le VPS ? ».
const SIGLES: &[&str] = &[
    "vps", "vpn", "ssl", "tls", "dns", "api", "pdf", "csv", "url", "http", "https", "ftp",
    "ssh", "saas", "crm", "erp", "cdi", "cdd", "rh", "hr", "seo", "kpi", "faq", "rgpd", "gdpr",
    "sms", "qr", "usb", "cpu", "ssd", "id", "ia", "ai", "kb", "mb", "gb", "tb", "ko", "mo",
    "go",
];

/// Mots de facture qui sont AUSSI des noms de famille ou des prénoms (« Price »,
/// « Sales », « Bill », « Mark »…).
///
/// Écartés seulement quand le modèle les a pris pour un lieu ou une
/// organisation. S'il y a vu une personne, on masque : laisser passer un vrai
/// « M. Price » coûterait plus cher que de masquer un en-tête de colonne.
const COMPTABLES_AUSSI_DES_NOMS: &[&str] = &[
    "price", "prices", "sale", "sales", "bill", "bills", "grant", "page", "cash", "rate", "rates",
    "mark", "bank", "banks", "banque", "sterling", "franc", "francs", "rand", "penny", "pound",
    "pounds", "livre", "livres", "real", "won", "day", "days",
];

/// Codes de devise ISO 4217. Comparés TELS QU'ÉCRITS, en capitales : « RON »
/// est le leu roumain, « Ron » un prénom.
const DEVISES_ISO: &[&str] = &[
    "EUR", "USD", "GBP", "CHF", "CAD", "AUD", "NZD", "JPY", "CNY", "HKD", "SGD", "INR", "BRL",
    "MXN", "ZAR", "SEK", "NOK", "DKK", "PLN", "CZK", "HUF", "RON", "BGN", "TRY", "RUB", "UAH",
    "ILS", "AED", "SAR", "QAR", "KWD", "EGP", "MAD", "DZD", "TND", "XOF", "XAF", "NGN", "GHS",
    "KES", "KRW", "THB", "IDR", "MYR", "PHP", "VND", "ARS", "CLP", "COP", "PEN",
];

/// Codes postaux des États américains et des provinces canadiennes, tels qu'une
/// adresse les écrit (« Austin, TX 78701 »). Comparés en capitales, pour la
/// même raison que les devises : « AL » est l'Alabama, « Al » un prénom.
const ETATS: &[&str] = &[
    // États-Unis
    "AL", "AK", "AZ", "AR", "CA", "CO", "CT", "DE", "FL", "GA", "HI", "ID", "IL", "IN", "IA",
    "KS", "KY", "LA", "ME", "MD", "MA", "MI", "MN", "MS", "MO", "MT", "NE", "NV", "NH", "NJ",
    "NM", "NY", "NC", "ND", "OH", "OK", "OR", "PA", "RI", "SC", "SD", "TN", "TX", "UT", "VT",
    "VA", "WA", "WV", "WI", "WY", "DC",
    // Canada
    "ON", "QC", "BC", "AB", "MB", "SK", "NS", "NB", "NL", "PE", "YT", "NT", "NU",
];

/// Civilités et titres qui précèdent un nom, en forme canonique, point final
/// retiré (« Mme. », « Dr. »).
///
/// Le modèle les rattache au nom une fois sur deux : dans un même courrier,
/// « Madame Clara Lemoine » sortait d'un bloc en `PERSON` quand « Maître » et
/// « Monsieur » restaient hors de l'entité (constaté le 13/12/2026). Voir
/// [`sans_civilite`].
const CIVILITES: &[&str] = &[
    "madame", "monsieur", "mademoiselle", "mme", "mlle", "mr", "mrs", "ms", "miss", "maitre",
    "me", "docteur", "dr", "professeur", "pr", "prof", "sir", "madam",
];

/// Expressions figées dont le second mot, capitalisé, est pris pour un nom :
/// (mot qui précède, mot écarté), en forme canonique.
///
/// « Vitale » est aussi un nom de famille : il n'est écarté que derrière
/// « carte ». Mesuré le 18/12/2026 : « Voici sa carte Vitale. » rendait
/// « Vitale » en `PERSON` à 0.85, et la réponse du modèle parlait de « carte
/// [PERSON_8] ». « Marco Vitale », lui, reste masqué.
///
/// Le modèle rend aussi l'expression entière : « carte Vitale à jour. » sortait
/// en `LOCATION` d'un seul tenant (mesuré le même jour). Elle est écartée aussi.
const EXPRESSIONS_FIGEES: &[(&str, &str)] = &[("carte", "vitale")];

/// Dit si `value` est une expression figée qui ne nomme personne (« carte
/// Vitale »), écrite en entier ou réduite à son second mot que précède le
/// premier dans le texte.
pub fn est_dans_une_expression_figee(precedent: Option<&str>, value: &str) -> bool {
    let valeur = normalize::base(value.trim_matches(|c: char| !c.is_alphanumeric()));
    let precedent = precedent.map(normalize::base);
    EXPRESSIONS_FIGEES.iter().any(|(avant, ecarte)| {
        valeur == format!("{avant} {ecarte}")
            || (precedent.as_deref() == Some(*avant) && valeur == *ecarte)
    })
}

/// Étiquettes de champ, titres de rubrique et formules qu'un formulaire, un CV
/// ou un courrier répète, en forme canonique. Comparées à la valeur ENTIÈRE, et
/// non mot à mot : « Poste » seul est une étiquette, « La Banque Postale » reste
/// une organisation.
///
/// Le modèle français en prend une bonne part pour des noms dès qu'elles
/// ouvrent une ligne (relevé sur 120 étiquettes le 19/12/2026) : « Téléphone :
/// [PHONE_1] » devenait « [ORG_2] : [PHONE_1] », et le modèle de langage ne
/// savait plus ce qu'il lisait.
///
/// Absents à dessein, parce qu'ils nomment aussi des personnes : « Patient »,
/// « Loyer », « Bien », « Marchand ».
const ETIQUETTES: &[&str] = &[
    // coordonnées et état civil
    "nom", "prenom", "prenoms", "nom de famille", "nom d'usage", "nom de naissance", "adresse",
    "adresse postale", "code", "code postal", "ville", "pays", "telephone", "telephone fixe", "tel",
    "portable", "mobile", "fixe", "fax", "courriel", "e-mail", "email", "mail", "site", "site web",
    "coordonnees", "coordonnees bancaires", "contact", "contacts", "siege", "siege social",
    "centre", "nationalite", "nationalite francaise", "ne", "nee", "naissance",
    "date de naissance", "lieu de naissance", "age", "sexe", "situation", "situation familiale",
    "celibataire", "mariee", "identite", "identifiant", "securite sociale",
    "numero de securite sociale",
    // rôles
    "profession", "poste", "fonction", "employeur", "salarie", "salariee", "salaire",
    "collaborateur", "collaboratrice", "responsable", "directeur", "directrice", "gerant",
    "gerante", "representant", "represente", "representee", "locataire", "bailleur",
    "proprietaire", "vendeur", "acheteur", "acquereur", "prestataire", "emprunteur", "assure",
    "assuree", "destinataire", "expediteur", "emetteur", "titulaire", "beneficiaire",
    // rubriques
    "dossier", "contrat", "convention", "annexe", "preambule", "resume", "competences",
    "experience", "experiences", "formation", "formations", "langues", "loisirs", "profil",
    "diplomes", "statut", "statuts", "regle", "reglee", "motif", "observations", "remarques",
    "commentaire", "commentaires", "attestation", "certificat", "mandat", "bail",
    "depot de garantie", "destination", "responsabilite",
    // contrat de travail : relevé le 23/12/2026, « Rémunération » sortait en
    // `[ORG_7]` à chaque ligne d'un contrat indexé.
    "remuneration", "remuneration brute", "remuneration brute mensuelle", "remuneration nette",
    "duree hebdomadaire", "duree du travail", "temps de travail", "horaires", "periode d'essai",
    "type de contrat", "date de debut", "date d'embauche", "date de fin", "lieu de travail",
    "convention collective", "convention collective applicable", "poste et fonctions",
    "poste occupe", "qualification", "classification", "coefficient", "preavis", "conges",
    "conges payes", "avantages", "prime", "primes", "mutuelle", "prevoyance",
    // formules
    "chere", "chers", "cheres", "cher client", "chere cliente", "bien cordialement",
];

/// Noms de métier, en forme canonique. Aucun n'est une organisation, et aucun
/// n'est ici un nom de famille courant : « Boulanger », « Marchand », « Berger »
/// ou « Médecin » n'y figurent pas, parce qu'ils nomment aussi des personnes.
///
/// Le modèle français les prend pour des noms dès qu'ils portent une capitale :
/// « engagé en qualité de Développeur web confirmé » devenait « en qualité de
/// `[ORG_5]` confirmé » (relevé en production le 23/12/2026), et un métier
/// écrit seul sous le nom, en tête de CV, sortait en `[PERSON]` (22/12/2026).
/// Comme pour le vocabulaire de facture, une valeur n'est écartée que si
/// **tous** ses mots le sont : « Chef de projet » tombe, « Manager One SAS »
/// reste masqué.
const METIERS: &[&str] = &[
    "developpeur", "developpeuse", "ingenieur", "ingenieure", "technicien", "technicienne",
    "comptable", "consultant", "consultante", "analyste", "architecte", "gestionnaire",
    "assistant", "assistante", "stagiaire", "alternant", "alternante", "apprenti", "apprentie",
    "commercial", "commerciale", "informaticien", "informaticienne", "infirmier", "infirmiere",
    "secretaire", "juriste", "graphiste", "designer", "redacteur", "redactrice", "formateur",
    "formatrice", "manager", "chef", "projet", "projets", "equipe", "charge", "chargee",
    "mission", "conseiller", "conseillere", "administrateur", "administratrice", "cadre",
    "employe", "employee", "ouvrier", "ouvriere", "agent", "adjoint", "adjointe", "chauffeur",
    "livreur", "serveur", "serveuse", "vendeuse", "caissier", "caissiere", "magasinier",
    "operateur", "operatrice", "animateur", "animatrice", "educateur", "educatrice",
    "enseignant", "enseignante", "etudiant", "etudiante",
];

/// Ce qui précise un métier : « Développeur web », « Comptable senior ». Écarté
/// partout sauf dans un nom de personne, où « Junior » est aussi un prénom.
const PRECISIONS_DE_METIER: &[&str] = &[
    "web", "junior", "senior", "confirme", "confirmee", "debutant", "debutante", "frontend",
    "backend", "fullstack", "logiciel", "informatique",
];

/// Dit si `value` est, en entier, une étiquette ou un titre de rubrique.
///
/// L'article élidé ne change rien : « L'employeur » est l'étiquette
/// « employeur ». Seul celui-là est retiré — « La Poste » n'est pas « poste ».
fn est_une_etiquette(value: &str) -> bool {
    let valeur = normalize::base(value.trim_matches(|c: char| !c.is_alphanumeric()));
    let valeur = valeur.replace('\u{2019}', "'");
    ETIQUETTE.contains(valeur.as_str())
        || valeur.strip_prefix("l'").is_some_and(|nue| ETIQUETTE.contains(nue))
}

/// Retire l'étiquette de champ placée devant une valeur : « Convention
/// collective applicable Syntec » rend « Syntec ».
///
/// # Pourquoi
///
/// Un tableau extrait d'un PDF met l'étiquette et la valeur sur une même
/// ligne, sans rien entre elles. Le modèle rend alors les deux d'un bloc, et
/// l'étiquette disparaissait dans le jeton : le modèle de langage lisait
/// « `[ORG_6]` (IDCC 1486) » sans savoir de quoi il s'agissait (relevé en
/// production le 23/12/2026).
///
/// Seules les étiquettes d'au moins deux mots sont retirées. Une étiquette d'un
/// mot ouvre trop de vrais noms : « Centre Pompidou », « Pays Basque »,
/// « Contact Energy ».
pub fn sans_etiquette_en_tete(value: &str) -> &str {
    let debuts: Vec<usize> = value
        .split_whitespace()
        .map(|mot| mot.as_ptr() as usize - value.as_ptr() as usize)
        .collect();
    for n in (2..debuts.len().min(5)).rev() {
        if est_une_etiquette(value[..debuts[n]].trim_end()) {
            return &value[debuts[n]..];
        }
    }
    value
}

/// « Cher client » n'est pas le département du Cher : le mot n'est un lieu que
/// derrière un article (« dans le Cher », « le département du Cher »).
pub fn est_une_formule_d_appel(precedent: Option<&str>, value: &str) -> bool {
    normalize::base(value) == "cher"
        && !precedent.is_some_and(|p| matches!(normalize::base(p).as_str(), "le" | "du" | "au"))
}

fn ensemble(listes: &[&[&'static str]]) -> HashSet<&'static str> {
    listes.iter().flat_map(|l| l.iter().copied()).collect()
}

static OUTILS: Lazy<HashSet<&'static str>> = Lazy::new(|| ensemble(&[MOTS_OUTILS]));
static FACTURE: Lazy<HashSet<&'static str>> =
    Lazy::new(|| ensemble(&[COMPTABLES, FORMES_JURIDIQUES, SIGLES]));
static FACTURE_OU_NOM: Lazy<HashSet<&'static str>> =
    Lazy::new(|| ensemble(&[COMPTABLES_AUSSI_DES_NOMS]));
static RAISON_SOCIALE: Lazy<HashSet<&'static str>> =
    Lazy::new(|| ensemble(&[FORMES_JURIDIQUES, MOTS_DE_RAISON_SOCIALE]));
static ETIQUETTE: Lazy<HashSet<&'static str>> = Lazy::new(|| ensemble(&[ETIQUETTES]));
static FORMES: Lazy<HashSet<&'static str>> = Lazy::new(|| ensemble(&[FORMES_JURIDIQUES]));
static CODES: Lazy<HashSet<&'static str>> = Lazy::new(|| ensemble(&[DEVISES_ISO, ETATS]));
static TITRES: Lazy<HashSet<&'static str>> = Lazy::new(|| ensemble(&[CIVILITES]));
static METIER: Lazy<HashSet<&'static str>> = Lazy::new(|| ensemble(&[METIERS]));
static PRECISION_DE_METIER: Lazy<HashSet<&'static str>> =
    Lazy::new(|| ensemble(&[PRECISIONS_DE_METIER]));

/// Dit si un mot, pris seul, ne peut pas être une donnée à masquer.
fn mot_ecarte(typ: &str, mot: &str) -> bool {
    // Un code s'écrit en capitales : on le compare avant tout repliage.
    if CODES.contains(mot) {
        return true;
    }
    let canonique = normalize::base(mot);
    let canonique = canonique.as_str();
    OUTILS.contains(canonique)
        || FACTURE.contains(canonique)
        || METIER.contains(canonique)
        || (typ != "PERSON" && PRECISION_DE_METIER.contains(canonique))
        // « Docteur » ou « Maître » rendu seul en PERSON ne nomme personne.
        || (typ == "PERSON" && TITRES.contains(canonique))
        || (typ != "PERSON"
            && (FACTURE_OU_NOM.contains(canonique) || RAISON_SOCIALE.contains(canonique)))
}

/// Les mots d'une valeur qui comptent : au moins deux lettres.
fn mots(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(|c: char| !c.is_alphanumeric())
        .filter(|mot| mot.chars().filter(|c| c.is_alphabetic()).count() >= 2)
}

/// Dit si un mot est un terme générique de raison sociale ou une forme
/// juridique (« Consulting », « Group », « Inc », « SAS »).
pub fn est_mot_de_raison_sociale(mot: &str) -> bool {
    RAISON_SOCIALE.contains(normalize::base(mot).as_str())
}

/// Dit si une valeur n'est faite QUE de tels mots : c'est le signe que le
/// modèle a retenu le suffixe d'une société et manqué son nom.
pub fn est_un_suffixe_de_societe(value: &str) -> bool {
    let mut vus = 0;
    for mot in mots(value) {
        if !est_mot_de_raison_sociale(mot) {
            return false;
        }
        vus += 1;
    }
    vus > 0
}

/// Dit si `mot` est une forme juridique écrite comme telle dans un texte :
/// « SAS », « SARL », « Inc », « GmbH ». Une forme de deux lettres doit être
/// en capitales — « sa », « co » sont d'abord des mots ordinaires.
pub fn est_une_forme_juridique_ecrite(mot: &str) -> bool {
    if !FORMES.contains(normalize::base(mot).as_str()) {
        return false;
    }
    let capitales = mot.chars().all(|c| !c.is_lowercase());
    let initiale = mot.chars().next().is_some_and(char::is_uppercase);
    capitales || (initiale && mot.chars().count() >= 3)
}

/// Retire la forme juridique qui termine le nom d'une organisation :
/// « Atelier Morel SAS » rend « Atelier Morel », « Acme, Inc. » rend « Acme ».
/// Une valeur faite de la seule forme est rendue telle quelle.
///
/// # Pourquoi
///
/// Comme pour les civilités ([`sans_civilite`]) : deux valeurs ne partagent un
/// jeton que si elles s'écrivent pareil. Un acte écrit « Atelier Morel SAS »
/// en tête et « Atelier Morel » ensuite ; la question de l'utilisateur, plus
/// souvent encore, omet la forme. La forme juridique ne désigne personne :
/// elle reste en clair, et le modèle lit « [ORG_2] SAS ».
pub fn sans_forme_juridique(value: &str) -> &str {
    let v = value.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    let Some((avant, dernier)) = v.rsplit_once(char::is_whitespace) else {
        return value;
    };
    if !FORMES.contains(normalize::base(dernier).as_str()) {
        return value;
    }
    let avant = avant.trim_end_matches(|c: char| c == ',' || c.is_whitespace());
    if avant.is_empty() { value } else { avant }
}

/// Retire la forme juridique placée en tête, et les mots de liaison qui la
/// suivent : « SARL Dupont » rend « Dupont », « SAS de Lyon » rend « Lyon »,
/// « SARL du centre » ne laisse rien. `None` si la valeur ne commence pas par
/// une forme juridique suivie d'autre chose.
///
/// Les formes de deux lettres sont ignorées : dans un titre en capitales,
/// « SA FILLE » n'est pas une société.
pub fn sans_forme_en_tete(value: &str) -> Option<&str> {
    let (premier, suite) = value.trim_start().split_once(char::is_whitespace)?;
    if premier.chars().count() < 3 || !est_une_forme_juridique_ecrite(premier) {
        return None;
    }
    let mut reste = suite.trim_start();
    while reste.chars().next().is_some_and(char::is_lowercase) {
        reste = reste.split_once(char::is_whitespace).map_or("", |(_, r)| r.trim_start());
    }
    Some(reste)
}

/// Retire « Société » en tête d'un nom : « Société Atelier Morel » et « Atelier
/// Morel » sont la même, et partagent leur jeton. Il doit rester au moins
/// `mots_min` mots — « Société Générale » est un nom entier.
pub fn sans_mot_societe(value: &str, mots_min: usize) -> &str {
    match value.split_once(char::is_whitespace) {
        Some((premier, reste))
            if normalize::base(premier) == "societe"
                && reste.split_whitespace().count() >= mots_min =>
        {
            reste.trim_start()
        }
        _ => value,
    }
}

/// Dit si un mot est une civilité ou un titre. « M. » n'est reconnu qu'avec son
/// point : un « M » isolé est une initiale, pas « Monsieur ».
fn est_une_civilite(mot: &str) -> bool {
    let sans_point = mot.trim_end_matches('.');
    if sans_point.eq_ignore_ascii_case("m") {
        return mot.ends_with('.');
    }
    TITRES.contains(normalize::base(sans_point).as_str())
}

/// Retire la ou les civilités en tête d'un nom de personne : « Madame Clara
/// Lemoine » rend « Clara Lemoine », « Dr. Sophie Bernard » rend « Sophie
/// Bernard ». Le retrait s'arrête au premier mot qui n'est pas un titre :
/// « Monsieur le Docteur Bernard » rend « le Docteur Bernard ».
///
/// # Pourquoi
///
/// Deux valeurs ne partagent un jeton que si elles s'écrivent pareil. Tant que
/// la civilité restait dans la valeur, « Madame Clara Lemoine » (le courrier)
/// et « Clara Lemoine » (la question de l'utilisateur) recevaient deux jetons
/// différents : la question portait `[PERSON_15]`, le document `[PERSON_8]`, et
/// le modèle répondait, à raison, que la personne demandée n'apparaissait nulle
/// part. Constaté le 13/12/2026 avec trois fournisseurs sur le même corpus.
///
/// La civilité n'est pas une donnée personnelle : elle reste en clair, et le
/// modèle y gagne de lire « Madame [PERSON_3] » plutôt qu'un jeton nu.
///
/// Une valeur faite uniquement de civilités est rendue telle quelle : c'est
/// [`est_faux_positif`] qui l'écarte.
pub fn sans_civilite(value: &str) -> &str {
    let mut reste = value.trim_start();
    loop {
        let Some((premier, suite)) = reste.split_once(char::is_whitespace) else {
            return reste;
        };
        let suite = suite.trim_start();
        if suite.is_empty() || !est_une_civilite(premier) {
            return reste;
        }
        reste = suite;
    }
}

const MOIS: &[&str] = &[
    "janvier", "fevrier", "mars", "avril", "mai", "juin", "juillet", "aout", "septembre",
    "octobre", "novembre", "decembre",
];

/// Dit si `value` n'est faite que de nombres et d'un mois : « 18 décembre
/// 2026 », « 1er mai ». Le nombre est exigé : « Avril » seul peut être un
/// prénom, et « Mars » une société.
fn est_une_date(value: &str) -> bool {
    let (mut nombre, mut mois) = (false, false);
    for mot in value.split(|c: char| !c.is_alphanumeric()).filter(|m| !m.is_empty()) {
        if mot.chars().all(|c| c.is_ascii_digit()) || mot == "1er" {
            nombre = true;
        } else if MOIS.contains(&normalize::base(mot).as_str()) {
            mois = true;
        } else {
            return false;
        }
    }
    nombre && mois
}

/// Dit si une entité rendue par le NER est un faux positif connu, à ne pas
/// jetonner.
///
/// Une valeur est écartée quand **tous** ses mots le sont : « Total TTC » et
/// « Unit Price » tombent, « Total Energies » et « Texas Instruments » restent
/// masqués. Les chiffres et les lettres isolées ne comptent pas comme des
/// mots (« N/A », « Invoice 2026 »).
///
/// Une valeur de moins de deux lettres est toujours écartée : un nom, un lieu
/// ou une organisation ne tiennent pas en une lettre, alors que « I » — le
/// pronom anglais — est précisément ce que le modèle français prend pour une
/// personne.
///
/// Une date (« 18 décembre 2026 ») n'est jamais un nom.
pub fn est_faux_positif(typ: &str, value: &str) -> bool {
    if value.chars().filter(|c| c.is_alphabetic()).count() < 2 || est_une_date(value)
        || est_une_etiquette(value)
    {
        return true;
    }
    mots(value).all(|mot| mot_ecarte(typ, mot))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Le cas du 13/12/2026 : la même personne sous deux jetons, selon que le
    /// document écrivait sa civilité ou non.
    #[test]
    fn la_civilite_ne_fait_pas_partie_du_nom() {
        for (ecrit, attendu) in [
            ("Madame Clara Lemoine", "Clara Lemoine"),
            ("Docteur Sophie Bernard", "Sophie Bernard"),
            ("Madame Lemoine", "Lemoine"),
            ("Mme. Dupont", "Dupont"),
            ("M. Antoine Lemoine", "Antoine Lemoine"),
            ("Dr. Sophie Bernard", "Sophie Bernard"),
            ("Maître Hélène Vauclair", "Hélène Vauclair"),
            ("MADAME CLARA LEMOINE", "CLARA LEMOINE"),
            ("Monsieur le Docteur Bernard", "le Docteur Bernard"),
            ("Mr and Mrs Smith", "and Mrs Smith"),
            // Rien à retirer : la valeur est rendue intacte.
            ("Clara Lemoine", "Clara Lemoine"),
            ("Marie Dupont", "Marie Dupont"),
        ] {
            assert_eq!(sans_civilite(ecrit), attendu, "« {ecrit} »");
        }
    }

    /// « M » sans point est une initiale : « M Pokora » garde la sienne.
    #[test]
    fn une_initiale_n_est_pas_une_civilite() {
        assert_eq!(sans_civilite("M Pokora"), "M Pokora");
        assert_eq!(sans_civilite("M. Pokora"), "Pokora");
    }

    /// Un titre rendu seul ne nomme personne, et ne doit pas non plus être
    /// vidé par le retrait : il reste entier, puis il est écarté.
    #[test]
    fn un_titre_seul_n_est_pas_une_personne() {
        for titre in ["Madame", "Docteur", "Maître", "Dr.", "Monsieur"] {
            assert_eq!(sans_civilite(titre), titre);
            assert!(est_faux_positif("PERSON", titre), "« {titre} »");
        }
        // Mais « Maître » reste masquable ailleurs que sur une personne :
        // seul le type PERSON est concerné.
        assert!(!est_faux_positif("ORG", "Maître Coq"));
        assert!(!est_faux_positif("PERSON", "Docteur Bernard"));
    }

    /// Les trois faux positifs relevés sur une facture anglaise le 07/12/2026,
    /// sous le type que le modèle leur avait donné.
    #[test]
    fn le_vocabulaire_d_une_facture_n_est_pas_une_entite() {
        for (typ, valeur) in [
            ("LOC", "Subtotal"),
            ("ORG", "VAT"),
            ("ORG", "TX"),
            ("LOC", "Sub-total"),
            ("ORG", "Total TTC"),
            ("ORG", "Unit Price"),
            ("LOC", "Invoice Date"),
            ("ORG", "TVA"),
            ("LOC", "Sous-total HT"),
            ("ORG", "N/A"),
        ] {
            assert!(est_faux_positif(typ, valeur), "{typ} « {valeur} » devait être écarté");
        }
    }

    /// Une devise n'est ni un lieu ni une organisation. Tant que « EUR » était
    /// jetonné, sa restitution dépendait du jeton que le modèle de langage
    /// choisissait de recopier — d'où un « Europe » lu à la place de « EUR ».
    #[test]
    fn une_devise_n_est_pas_un_lieu() {
        for valeur in ["EUR", "USD", "GBP", "CHF", "XOF", "euros", "Dollars", "€", "$"] {
            assert!(est_faux_positif("LOC", valeur), "« {valeur} »");
            assert!(est_faux_positif("ORG", valeur), "« {valeur} »");
        }
    }

    /// Le pronom d'une transcription n'est pas l'orateur.
    #[test]
    fn un_pronom_n_est_pas_une_personne() {
        for valeur in ["I", "Il", "il", "IL", "Elle", "Je", "He", "She", "We", "Nous", "Vous"] {
            assert!(est_faux_positif("PERSON", valeur), "« {valeur} »");
        }
    }

    #[test]
    fn un_code_d_etat_n_est_pas_une_organisation() {
        for valeur in ["TX", "CA", "NY", "FL", "DC", "QC"] {
            assert!(est_faux_positif("ORG", valeur), "« {valeur} »");
        }
    }

    /// « Brightwood Inc. » : le modèle ne retenait que « Inc ».
    #[test]
    fn une_forme_juridique_seule_n_est_pas_une_organisation() {
        for valeur in ["Inc", "LLC", "Ltd", "SAS", "SARL", "GmbH"] {
            assert!(est_faux_positif("ORG", valeur), "« {valeur} »");
        }
        // Le nom entier, lui, reste une organisation à masquer.
        assert!(!est_faux_positif("ORG", "Brightwood Inc"));
        assert!(!est_faux_positif("ORG", "Miller & Sons LLC"));
    }

    /// « Consulting » seul n'est pas une organisation ; « Brightwood
    /// Consulting » en est une.
    #[test]
    fn un_mot_generique_de_raison_sociale_seul_n_est_pas_une_organisation() {
        for valeur in ["Consulting", "Group", "Conseil", "Solutions", "Digital Consulting"] {
            assert!(est_faux_positif("ORG", valeur), "« {valeur} »");
            assert!(est_un_suffixe_de_societe(valeur), "« {valeur} » est un suffixe");
        }
        assert!(!est_faux_positif("ORG", "Brightwood Consulting"));
        assert!(!est_un_suffixe_de_societe("Brightwood Consulting"));
        assert!(!est_un_suffixe_de_societe("VAT"));
        assert!(!est_un_suffixe_de_societe("€"));
    }

    #[test]
    fn une_date_n_est_pas_un_nom() {
        for valeur in ["18 décembre 2026", "1er mai", "3 AOÛT 2026"] {
            assert!(est_faux_positif("ORG", valeur), "« {valeur} »");
        }
        for valeur in ["Avril", "Mars", "Avril Dupont 2", "12 Martin"] {
            assert!(!est_faux_positif("PERSON", valeur), "« {valeur} »");
        }
    }

    /// Relevé du 19/12/2026 : l'étiquette entière est écartée, jamais le nom
    /// qui en contient les mots.
    #[test]
    fn une_etiquette_de_formulaire_n_est_pas_un_nom() {
        for valeur in ["Coordonnées", "Téléphone", "Courriel", "Siège", "Nom d’usage", "Code postal"] {
            assert!(
                est_faux_positif("LOC", valeur) && est_faux_positif("PERSON", valeur),
                "« {valeur} »"
            );
        }
        for (typ, valeur) in [
            ("ORG", "La Banque Postale"),
            ("ORG", "Centre Pompidou"),
            ("PERSON", "Marie"),
            ("PERSON", "Patient"),
            ("PERSON", "Loyer"),
        ] {
            assert!(!est_faux_positif(typ, valeur), "« {valeur} »");
        }
        assert!(est_une_formule_d_appel(None, "Cher"));
        assert!(!est_une_formule_d_appel(Some("le"), "Cher"));
    }

    /// Un sigle technique n'est ni une organisation ni — adouci en « Cdi » par
    /// la seconde passe — une personne.
    #[test]
    fn un_sigle_technique_n_est_pas_une_entite() {
        for valeur in ["VPS", "API", "PDF", "CDI", "RGPD", "SaaS"] {
            assert!(est_faux_positif("ORG", valeur), "ORG « {valeur} »");
            assert!(est_faux_positif("PERSON", valeur), "PERSON « {valeur} »");
        }
        // Un sigle qui EST le nom d'une organisation n'est pas dans la liste.
        for valeur in ["SNCF", "IBM", "OVH"] {
            assert!(!est_faux_positif("ORG", valeur), "« {valeur} » devait rester masqué");
        }
    }

    /// Le garde-fou : rien de ce qui est une vraie donnée ne doit passer.
    #[test]
    fn une_vraie_donnee_reste_masquee() {
        for (typ, valeur) in [
            ("PERSON", "Jean Martin"),
            ("PERSON", "MAMADOU SOUMARE"),
            ("LOC", "Lyon"),
            ("LOC", "Austin"),
            ("LOC", "Europe"),
            ("ORG", "Total Energies"),
            ("ORG", "Texas Instruments"),
            ("ORG", "Bank of America"),
            ("ORG", "Acme Hosting"),
            // Deux lettres qui ne sont pas un code d'État.
            ("ORG", "HP"),
        ] {
            assert!(!est_faux_positif(typ, valeur), "{typ} « {valeur} » devait rester masqué");
        }
    }

    /// « Price », « Sales », « Bill » sont des en-têtes de colonne ET des noms.
    /// Lieu ou organisation : on écarte. Personne : on masque.
    #[test]
    fn un_mot_de_facture_qui_est_aussi_un_nom_reste_masque_s_il_designe_une_personne() {
        for valeur in ["Price", "Sales", "Bill", "Mark"] {
            assert!(est_faux_positif("ORG", valeur), "ORG « {valeur} »");
            assert!(!est_faux_positif("PERSON", valeur), "PERSON « {valeur} »");
        }
        assert!(!est_faux_positif("PERSON", "Bill Price"));
    }

    /// Un code ne se reconnaît qu'en capitales : « Ron » et « Al » sont des
    /// prénoms, « RON » et « AL » une devise et un État.
    #[test]
    fn un_code_ne_se_lit_qu_en_capitales() {
        assert!(est_faux_positif("ORG", "RON"));
        assert!(!est_faux_positif("PERSON", "Ron"));
        assert!(est_faux_positif("ORG", "AL"));
        assert!(!est_faux_positif("PERSON", "Al"));
    }

    /// Une liste qui contiendrait une majuscule ou un accent ne serait jamais
    /// atteinte : la comparaison porte sur la forme canonique.
    #[test]
    fn les_listes_de_mots_sont_en_forme_canonique() {
        for mot in MOTS_OUTILS
            .iter()
            .chain(COMPTABLES)
            .chain(FORMES_JURIDIQUES)
            .chain(MOTS_DE_RAISON_SOCIALE)
            .chain(SIGLES)
            .chain(COMPTABLES_AUSSI_DES_NOMS)
        {
            assert_eq!(normalize::base(mot), *mot, "« {mot} » n'est pas en forme canonique");
        }
        for code in DEVISES_ISO.iter().chain(ETATS) {
            assert!(
                code.chars().all(|c| c.is_ascii_uppercase()),
                "« {code} » doit être en capitales"
            );
        }
    }

    /// Relevé en production le 23/12/2026 sur un contrat de travail.
    #[test]
    fn un_metier_ou_une_rubrique_de_contrat_ne_nomment_personne() {
        for (typ, valeur) in [
            ("ORG", "Développeur web"),
            ("ORG", "Rémunération"),
            ("ORG", "Chef de projet"),
            ("ORG", "Période d'essai"),
            ("PERSON", "Développeuse"),
            ("PERSON", "Comptable"),
            ("PERSON", "L'employeur"),
            ("ORG", "L’employeur"),
        ] {
            assert!(est_faux_positif(typ, valeur), "{typ} « {valeur} »");
        }
        // Un nom propre à côté du métier, et la valeur reste à masquer.
        for (typ, valeur) in [
            ("ORG", "Manager One"),
            ("ORG", "Web Summit"),
            ("PERSON", "Junior"),
            ("PERSON", "Camille Comptable"),
            ("ORG", "La Poste"),
            ("ORG", "L'Occitane"),
        ] {
            assert!(!est_faux_positif(typ, valeur), "{typ} « {valeur} »");
        }
    }

    #[test]
    fn l_etiquette_de_plusieurs_mots_est_retiree_devant_la_valeur() {
        for (ecrit, attendu) in [
            ("Convention collective applicable Syntec", "Syntec"),
            ("Lieu de travail Bordeaux", "Bordeaux"),
            ("Siège social Atelier Morel", "Atelier Morel"),
            ("Date de naissance", "Date de naissance"),
            // Une étiquette d'un mot ouvre trop de vrais noms.
            ("Centre Pompidou", "Centre Pompidou"),
            ("Pays Basque", "Pays Basque"),
            ("Contact Energy", "Contact Energy"),
            ("Atelier Morel", "Atelier Morel"),
        ] {
            assert_eq!(sans_etiquette_en_tete(ecrit), attendu, "« {ecrit} »");
        }
    }
}
