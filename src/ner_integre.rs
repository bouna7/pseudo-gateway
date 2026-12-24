//! Détecteur de noms intégré au binaire (option `ner-integre`, 24/12/2026).
//!
//! Remplace l'appel à Presidio par un modèle exécuté dans le processus : un
//! client qui installe le programme seul, sans Docker ni Python, garde ainsi la
//! détection des personnes, des lieux et des organisations.
//!
//! - Modèle : `cmarkea/distilcamembert-base-ner` (licence MIT), exporté en ONNX.
//!   270 Mo : il reste un fichier à côté du binaire, jamais compilé dedans.
//!   `pseudo-gateway telecharger-modele` le pose et vérifie son empreinte.
//! - Moteur : `tract` (Rust pur, aucune bibliothèque système à lier).
//! - Découpage en jetons : crate `tokenizers`. Le vocabulaire (2,4 Mo) est dans
//!   le binaire : voir `modele-ner/LISEZMOI.md`.
//!
//! Réglages :
//!   NER_MOTEUR=integre   active ce détecteur (défaut : Presidio)
//!   NER_MODELE_DIR       dossier contenant `model.onnx`
//!                        (défaut : `modele-ner` à côté du binaire)
//!   NER_SEUIL            confiance minimale d'une entité (défaut 0.5)
//!   NER_FILS             cœurs employés pour un long texte (défaut : tous)
//!   NER_MODELE_URL       autre adresse de téléchargement du même fichier
//!
//! Le détecteur rend les mêmes entités que Presidio (`PERSON`, `LOCATION`,
//! `ORGANIZATION`, positions en caractères) : tout ce qui suit dans `ner.rs`
//! — rognage, exclusions, noms de famille — s'applique à l'identique.

use crate::ner::{Echec, PresidioEntity};
use once_cell::sync::OnceCell;
use std::path::PathBuf;
use std::sync::Arc;
use tract_onnx::prelude::*;

/// Étiquettes du modèle, dans l'ordre de son `config.json` (`id2label`).
/// `None` : rien à masquer (« O » et « MISC » — nationalités, œuvres, marques).
const ETIQUETTES: [Option<&str>; 5] = [
    None,
    Some("LOCATION"),
    Some("PERSON"),
    None,
    Some("ORGANIZATION"),
];
const PERSONNE: usize = 2;
const DIVERS: usize = 3;
/// Un mot classé « divers » est tenu pour une personne dès que le modèle lui
/// donne cette part de chances d'en être une. Mesuré le 24/12/2026 : dans
/// « Est-ce que Léa a envoyé le contrat ? », le prénom sort en divers à 0.75
/// et en personne à 0.23, et partait donc en clair ; « Python », « carte
/// Vitale » ou « Plan de Formation », divers eux aussi, restent sous 0.01.
const DOUTE_PERSONNE: f32 = 0.2;

/// Le modèle lit au plus 512 jetons, marques de début et de fin comprises. Un
/// texte plus long est lu par fenêtres qui se recouvrent ; dans la zone
/// commune, chaque jeton garde l'avis de la fenêtre où il a le plus de contexte.
const FENETRE: usize = 384;
const RECOUVREMENT: usize = 64;

struct Modele {
    plan: Arc<TypedRunnableModel>,
    tokenizer: tokenizers::Tokenizer,
    /// Jetons de début et de fin de séquence (`<s>`, `</s>`).
    debut: i64,
    fin: i64,
}

static MODELE: OnceCell<Result<Modele, String>> = OnceCell::new();

/// Dossier du modèle : `NER_MODELE_DIR`, sinon `modele-ner` à côté du binaire.
pub fn dossier() -> PathBuf {
    if let Ok(d) = std::env::var("NER_MODELE_DIR") {
        if !d.trim().is_empty() {
            return PathBuf::from(d.trim());
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("modele-ner")))
        .unwrap_or_else(|| PathBuf::from("modele-ner"))
}

fn seuil() -> f32 {
    std::env::var("NER_SEUIL")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0.5)
}

/// Cœurs employés pour un long texte : `NER_FILS`, sinon tous ceux de la machine.
fn fils() -> usize {
    std::env::var("NER_FILS")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
}

/// Temps laissé au modèle pour lire un texte : `NER_DELAI_S`, sinon dix
/// secondes de moins que `REQUEST_TIMEOUT_SECS` (30 par défaut, donc 20).
///
/// Le modèle lit environ mille jetons par seconde et par cœur : un gros
/// document dépasse le délai d'une requête (mesuré le 24/12/2026, voir
/// `essais/detection/longs_documents.py`). Sans cette limite, l'appelant
/// recevait une coupure muette pendant que le calcul continuait pour rien.
fn delai() -> std::time::Duration {
    let lire = |nom: &str| std::env::var(nom).ok().and_then(|s| s.trim().parse::<u64>().ok());
    let secondes = lire("NER_DELAI_S")
        .filter(|s| *s > 0)
        .unwrap_or_else(|| lire("REQUEST_TIMEOUT_SECS").unwrap_or(30).saturating_sub(10).max(5));
    std::time::Duration::from_secs(secondes)
}

/// Le vocabulaire du modèle, régénéré depuis son dépôt d'origine (licence MIT)
/// par `modele-ner/generer_vocabulaire.py`. Dans le binaire : un fichier de
/// moins à poser, et aucun moyen de l'apparier au mauvais modèle.
const VOCABULAIRE: &str = include_str!("../modele-ner/tokenizer.json");

fn charger() -> Result<Modele, String> {
    let dossier = dossier();
    let depuis = std::time::Instant::now();
    let chemin = dossier.join("model.onnx");
    if !chemin.is_file() {
        return Err(format!(
            "modèle de détection des noms absent : {} n'existe pas. Lancer \
             « pseudo-gateway telecharger-modele », ou poser le fichier dans ce \
             dossier (réglage NER_MODELE_DIR)",
            chemin.display()
        ));
    }
    let plan = tract_onnx::onnx()
        .model_for_path(&chemin)
        .and_then(|m| m.into_optimized())
        .and_then(|m| m.into_runnable())
        .map_err(|e| {
            format!(
                "modèle de détection des noms illisible ({}), fichier abîmé ou incomplet : \
                 relancer « pseudo-gateway telecharger-modele ». Détail : {e}",
                chemin.display()
            )
        })?;
    let tokenizer = VOCABULAIRE
        .parse::<tokenizers::Tokenizer>()
        .map_err(|e| format!("vocabulaire du modèle illisible : {e}"))?;
    let id = |jeton: &str| {
        tokenizer
            .token_to_id(jeton)
            .map(i64::from)
            .ok_or_else(|| format!("le tokenizer ne connaît pas « {jeton} »"))
    };
    let (debut, fin) = (id("<s>")?, id("</s>")?);
    tracing::info!(
        dossier = %dossier.display(),
        ms = depuis.elapsed().as_millis() as u64,
        "modèle NER intégré chargé"
    );
    Ok(Modele {
        plan,
        tokenizer,
        debut,
        fin,
    })
}

fn modele() -> Result<&'static Modele, String> {
    MODELE.get_or_init(charger).as_ref().map_err(Clone::clone)
}

/// Où prendre `model.onnx` : le dépôt du modèle, à une révision figée. Le
/// fichier ne peut donc pas changer sous nos pieds, et son empreinte est
/// vérifiée quoi qu'il arrive — y compris quand `NER_MODELE_URL` désigne une
/// copie hébergée ailleurs.
const MODELE_URL: &str = "https://huggingface.co/cmarkea/distilcamembert-base-ner/resolve/\
                          e539d952f70088b450c300c28ba455da87f2dc4b/model.onnx";
const MODELE_SHA256: &str = "666ce15c968ca49874d2449aa9b83164dbb1126090d012dda7c35b2ef3672e1d";
const MODELE_OCTETS: u64 = 270_089_674;

/// Empreinte SHA-256 d'un fichier, lu par morceaux.
fn empreinte(chemin: &std::path::Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut fichier = std::fs::File::open(chemin)?;
    let mut calcul = Sha256::new();
    let mut tampon = vec![0u8; 1 << 20];
    loop {
        let lus = fichier.read(&mut tampon)?;
        if lus == 0 {
            return Ok(hex::encode(calcul.finalize()));
        }
        calcul.update(&tampon[..lus]);
    }
}

/// `pseudo-gateway telecharger-modele` : pose `model.onnx` dans [`dossier`],
/// vérifie son empreinte, puis le charge et lui fait lire le texte témoin.
///
/// Un fichier déjà présent et intact n'est pas retéléchargé : la commande sert
/// aussi à vérifier un modèle copié à la main (poste sans accès à Internet).
/// Le téléchargement s'écrit dans un fichier provisoire, renommé seulement une
/// fois l'empreinte vérifiée : une coupure ne laisse jamais un `model.onnx`
/// tronqué que la passerelle tenterait de charger.
pub async fn telecharger() -> Result<(), String> {
    use futures_util::StreamExt;
    use sha2::{Digest, Sha256};
    use std::io::Write;

    let dossier = dossier();
    let chemin = dossier.join("model.onnx");
    let lisible = |e: std::io::Error, quoi: &std::path::Path| format!("{} : {e}", quoi.display());
    if chemin.is_file() {
        println!("Modèle déjà présent : {}", chemin.display());
        println!("Vérification de son empreinte…");
        if empreinte(&chemin).map_err(|e| lisible(e, &chemin))? == MODELE_SHA256 {
            println!("Empreinte correcte.");
            return verifier().await;
        }
        println!("Empreinte incorrecte : fichier abîmé ou autre modèle. Nouveau téléchargement.");
    }
    std::fs::create_dir_all(&dossier).map_err(|e| lisible(e, &dossier))?;
    let url = std::env::var("NER_MODELE_URL")
        .ok()
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| MODELE_URL.to_string());
    println!("Téléchargement du modèle ({} Mo)", MODELE_OCTETS / 1_000_000);
    println!("  depuis {url}");
    println!("  vers   {}", chemin.display());
    let client = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| format!("client HTTP : {e}"))?;
    let reponse = client
        .get(&url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("téléchargement impossible : {e}"))?;
    let provisoire = dossier.join("model.onnx.partiel");
    let mut fichier = std::fs::File::create(&provisoire).map_err(|e| lisible(e, &provisoire))?;
    let mut calcul = Sha256::new();
    let (mut recus, mut palier) = (0u64, 0u64);
    let mut flux = reponse.bytes_stream();
    while let Some(morceau) = flux.next().await {
        let morceau = morceau.map_err(|e| format!("téléchargement interrompu : {e}"))?;
        fichier.write_all(&morceau).map_err(|e| lisible(e, &provisoire))?;
        calcul.update(&morceau);
        recus += morceau.len() as u64;
        if recus * 10 / MODELE_OCTETS > palier {
            palier = recus * 10 / MODELE_OCTETS;
            println!("  {} %", (palier * 10).min(100));
        }
    }
    fichier.flush().map_err(|e| lisible(e, &provisoire))?;
    drop(fichier);
    let obtenue = hex::encode(calcul.finalize());
    if obtenue != MODELE_SHA256 {
        let _ = std::fs::remove_file(&provisoire);
        return Err(format!(
            "empreinte incorrecte ({recus} octets reçus, {MODELE_OCTETS} attendus) : le fichier \
             a été écarté. Attendue {MODELE_SHA256}, obtenue {obtenue}"
        ));
    }
    std::fs::rename(&provisoire, &chemin).map_err(|e| lisible(e, &chemin))?;
    println!("Empreinte correcte.");
    verifier().await
}

/// Charge le modèle et lui fait lire le texte témoin.
async fn verifier() -> Result<(), String> {
    let entites = analyser(crate::ner::TEMOIN).await.map_err(|e| e.to_string())?;
    let a = |typ: &str| entites.iter().any(|e| e.entity_type == typ);
    if !a("PERSON") || !a("LOCATION") {
        return Err("le modèle se charge mais ne reconnaît pas le texte témoin".to_string());
    }
    println!("Le modèle détecte les noms : prêt. Réglage à poser : NER_MOTEUR=integre");
    Ok(())
}

/// Les entités de `text`, au format de Presidio. Le calcul occupe un cœur
/// pendant quelques dizaines de millisecondes : il part sur un fil dédié pour
/// ne pas figer les autres requêtes.
pub async fn analyser(text: &str) -> Result<Vec<PresidioEntity>, Echec> {
    let texte = text.to_string();
    tokio::task::spawn_blocking(move || modele().map_err(Echec::Indisponible)?.analyser(&texte))
        .await
        .map_err(|e| Echec::Indisponible(format!("le détecteur intégré s'est arrêté : {e}")))?
}

impl Modele {
    fn analyser(&self, texte: &str) -> Result<Vec<PresidioEntity>, Echec> {
        let depuis = std::time::Instant::now();
        let delai = delai();
        let lu = self
            .tokenizer
            .encode_char_offsets(texte, false)
            .map_err(|e| Echec::Indisponible(format!("découpage en jetons : {e}")))?;
        let ids = lu.get_ids();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut fenetres: Vec<(usize, usize)> = Vec::new();
        let mut depart = 0;
        loop {
            let bout = (depart + FENETRE).min(ids.len());
            fenetres.push((depart, bout));
            if bout == ids.len() {
                break;
            }
            depart += FENETRE - RECOUVREMENT;
        }
        // Un long document fait des dizaines de fenêtres, d'environ 0,4 s
        // chacune : elles sont réparties sur les cœurs de la machine. Mesuré le
        // 24/12/2026 sur 44 000 caractères : 14 s sur un cœur.
        let fils = fils().min(fenetres.len());
        let rendus: Vec<(usize, Result<Vec<[f32; 5]>, String>)> = std::thread::scope(|s| {
            let fenetres = &fenetres;
            let lots: Vec<_> = (0..fils)
                .map(|f| {
                    s.spawn(move || {
                        (f..fenetres.len())
                            .step_by(fils)
                            // Délai passé : on s'arrête là, le texte sera refusé.
                            .take_while(|_| depuis.elapsed() < delai)
                            .map(|i| (i, self.fenetre(&ids[fenetres[i].0..fenetres[i].1])))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            lots.into_iter().flat_map(|l| l.join().unwrap_or_default()).collect()
        });
        if rendus.len() != fenetres.len() && depuis.elapsed() >= delai {
            let caracteres = texte.chars().count();
            // Ce qui a tenu dans le délai, avec un quart de marge, au millier près.
            let conseil = (caracteres * rendus.len() / fenetres.len() * 3 / 4 / 1000).max(1) * 1000;
            return Err(Echec::TropLong(format!(
                "texte trop long pour le détecteur de noms intégré : {} % de ses {caracteres} \
                 caractères lus en {} s, rien n'a été transmis. Envoyer le texte en morceaux \
                 d'au plus {conseil} caractères, ou relever NER_DELAI_S et REQUEST_TIMEOUT_SECS",
                rendus.len() * 100 / fenetres.len(),
                delai.as_secs()
            )));
        }
        if rendus.len() != fenetres.len() {
            return Err(Echec::Indisponible("un fil du détecteur intégré s'est arrêté".to_string()));
        }
        let mut probas: Vec<[f32; 5]> = vec![[0.0; 5]; ids.len()];
        for (i, rendu) in rendus {
            let (depart, bout) = fenetres[i];
            let rendu = rendu.map_err(Echec::Indisponible)?;
            // Bords de la zone gardée : la moitié du recouvrement de chaque côté.
            let de = if i == 0 { depart } else { depart + RECOUVREMENT / 2 };
            let a = if i + 1 == fenetres.len() { bout } else { bout - RECOUVREMENT / 2 };
            probas[de..a].copy_from_slice(&rendu[de - depart..a - depart]);
        }
        let chars: Vec<char> = texte.chars().collect();
        // « ▁ » seul marque une espace devant un mot que le vocabulaire ne
        // connaît pas d'un bloc (« ▁ » + « 69 » + « 003 ») : il n'a pas de
        // lettre à lui, et sa position est celle du mot qui le suit.
        let positions: Vec<(usize, usize)> = lu
            .get_offsets()
            .iter()
            .zip(lu.get_tokens())
            .map(|(&p, jeton)| if jeton == "\u{2581}" { (0, 0) } else { p })
            .collect();
        let entites = regrouper(&chars, &positions, &probas, seuil());
        // Des nombres seulement : jamais le texte ni une valeur trouvée.
        tracing::debug!(
            jetons = ids.len(),
            fenetres = fenetres.len(),
            fils,
            entites = entites.len(),
            ms = depuis.elapsed().as_millis() as u64,
            "texte lu par le modèle intégré"
        );
        Ok(entites)
    }

    /// Probabilité de chaque étiquette pour chaque jeton d'une fenêtre.
    fn fenetre(&self, ids: &[u32]) -> Result<Vec<[f32; 5]>, String> {
        let mut entree: Vec<i64> = Vec::with_capacity(ids.len() + 2);
        entree.push(self.debut);
        entree.extend(ids.iter().map(|&i| i64::from(i)));
        entree.push(self.fin);
        let n = entree.len();
        let erreur = |e: TractError| format!("exécution du modèle NER : {e}");
        let jetons = tract_ndarray::Array2::from_shape_vec((1, n), entree)
            .map_err(|e| format!("forme de l'entrée : {e}"))?;
        let masque = tract_ndarray::Array2::<i64>::ones((1, n));
        let sortie = self
            .plan
            .run(tvec!(Tensor::from(jetons).into(), Tensor::from(masque).into()))
            .map_err(erreur)?;
        let scores = sortie[0].to_plain_array_view::<f32>().map_err(erreur)?;
        if scores.shape() != [1, n, ETIQUETTES.len()] {
            return Err(format!("sortie inattendue du modèle NER : {:?}", scores.shape()));
        }
        // On saute la marque de début ; celle de fin n'est jamais lue.
        Ok((1..n - 1)
            .map(|i| {
                let mut p = [0.0f32; 5];
                let max = (0..5).map(|k| scores[[0, i, k]]).fold(f32::MIN, f32::max);
                let mut somme = 0.0;
                for (k, v) in p.iter_mut().enumerate() {
                    *v = (scores[[0, i, k]] - max).exp();
                    somme += *v;
                }
                p.map(|v| v / somme)
            })
            .collect())
    }
}

/// Un mot du texte et l'avis du modèle sur lui : la moyenne des jetons qui le
/// composent. Le modèle découpe « Roussel » en « Rousse » + « l » et peut les
/// étiqueter différemment ; un mot n'a pourtant qu'une nature.
struct Mot {
    debut: usize,
    fin: usize,
    somme: [f32; 5],
    jetons: f32,
}

impl Mot {
    /// Étiquette la plus probable, et sa probabilité.
    fn avis(&self) -> (usize, f32) {
        let mut meilleur = 0;
        for k in 1..5 {
            if self.somme[k] > self.somme[meilleur] {
                meilleur = k;
            }
        }
        if meilleur == DIVERS && self.somme[PERSONNE] / self.jetons >= DOUTE_PERSONNE {
            meilleur = PERSONNE;
        }
        (meilleur, self.somme[meilleur] / self.jetons)
    }
}

/// Assemble les jetons en mots, puis les mots voisins de même nature en
/// entités. `positions` : début et fin de chaque jeton, en caractères.
fn regrouper(
    chars: &[char],
    positions: &[(usize, usize)],
    probas: &[[f32; 5]],
    seuil: f32,
) -> Vec<PresidioEntity> {
    let mut mots: Vec<Mot> = Vec::new();
    for (&(d, f), p) in positions.iter().zip(probas) {
        let (mut d, f) = (d.min(chars.len()), f.min(chars.len()));
        // Le jeton d'un début de mot emporte l'espace qui le précède.
        while d < f && chars[d].is_whitespace() {
            d += 1;
        }
        if d >= f {
            continue;
        }
        // Même mot : collé au jeton précédent, lettre contre lettre. Une
        // virgule collée à « Lyon » n'en fait pas partie.
        let colle = mots.last().is_some_and(|m| {
            m.fin == d && chars[d].is_alphanumeric() && chars[d - 1].is_alphanumeric()
        });
        match mots.last_mut() {
            Some(m) if colle => {
                m.fin = f;
                m.jetons += 1.0;
                for k in 0..5 {
                    m.somme[k] += p[k];
                }
            }
            _ => mots.push(Mot {
                debut: d,
                fin: f,
                somme: *p,
                jetons: 1.0,
            }),
        }
    }

    let mut entites = Vec::new();
    let mut i = 0;
    while i < mots.len() {
        let (nature, _) = mots[i].avis();
        let premier = i;
        let mut confiance = 0.0;
        while i < mots.len() && mots[i].avis().0 == nature {
            confiance += mots[i].avis().1;
            i += 1;
        }
        let Some(typ) = ETIQUETTES[nature] else { continue };
        // Un prénom repêché par `DOUTE_PERSONNE` passe le seuil malgré lui.
        let score = (confiance / (i - premier) as f32).max(if nature == PERSONNE { seuil } else { 0.0 });
        // Les bords ne gardent que des lettres et des chiffres : ni guillemet
        // ouvrant, ni point final.
        let (mut debut, mut fin) = (mots[premier].debut, mots[i - 1].fin);
        while debut < fin && !chars[debut].is_alphanumeric() {
            debut += 1;
        }
        while fin > debut && !chars[fin - 1].is_alphanumeric() {
            fin -= 1;
        }
        if debut < fin && score >= seuil {
            entites.push(PresidioEntity {
                entity_type: typ.to_string(),
                start: debut,
                end: fin,
                score,
            });
        }
    }
    entites
}

#[cfg(test)]
mod tests {
    use super::*;

    const O: [f32; 5] = [0.96, 0.01, 0.01, 0.01, 0.01];
    const LIEU: [f32; 5] = [0.02, 0.95, 0.01, 0.01, 0.01];
    const PERSONNE: [f32; 5] = [0.02, 0.01, 0.95, 0.01, 0.01];
    const SOCIETE: [f32; 5] = [0.02, 0.01, 0.01, 0.01, 0.95];

    /// Découpe `texte` aux morceaux donnés, dans l'ordre, et rend ce que
    /// `regrouper` en tire sous forme lisible.
    fn lu(texte: &str, morceaux: &[(&str, [f32; 5])]) -> Vec<(String, String)> {
        let chars: Vec<char> = texte.chars().collect();
        let mut curseur = 0;
        let mut positions = Vec::new();
        for (m, _) in morceaux {
            let octet = texte[curseur..].find(m).expect("morceau présent") + curseur;
            let debut = texte[..octet].chars().count();
            // Comme le tokenizer : l'espace qui précède appartient au jeton.
            let avec_espace = if debut > 0 && chars[debut - 1] == ' ' { debut - 1 } else { debut };
            positions.push((avec_espace, debut + m.chars().count()));
            curseur = octet + m.len();
        }
        let probas: Vec<[f32; 5]> = morceaux.iter().map(|(_, p)| *p).collect();
        regrouper(&chars, &positions, &probas, 0.5)
            .into_iter()
            .map(|e| (e.entity_type, chars[e.start..e.end].iter().collect()))
            .collect()
    }

    fn paire(t: &str, v: &str) -> (String, String) {
        (t.to_string(), v.to_string())
    }

    #[test]
    fn les_jetons_d_un_nom_forment_une_seule_entite() {
        assert_eq!(
            lu(
                "Camille Roussel habite à Lyon.",
                &[
                    ("Camille", PERSONNE),
                    ("Rousse", PERSONNE),
                    ("l", PERSONNE),
                    ("habite", O),
                    ("à", O),
                    ("Lyon", LIEU),
                    (".", O),
                ]
            ),
            [paire("PERSON", "Camille Roussel"), paire("LOCATION", "Lyon")]
        );
    }

    /// Un mot coupé en deux jetons d'avis contraires garde l'avis le plus fort,
    /// au lieu de finir à moitié masqué.
    #[test]
    fn un_mot_n_a_qu_une_nature() {
        let faible_lieu = [0.30, 0.55, 0.05, 0.05, 0.05];
        assert_eq!(
            lu("vu roussel hier", &[("vu", O), ("rousse", PERSONNE), ("l", faible_lieu), ("hier", O)]),
            [paire("PERSON", "roussel")]
        );
    }

    #[test]
    fn la_ponctuation_ne_colle_ni_ne_reste_au_bord() {
        assert_eq!(
            lu(
                "(Atelier Morel), Bordeaux",
                &[
                    ("(", SOCIETE),
                    ("Atelier", SOCIETE),
                    ("Mor", SOCIETE),
                    ("el", SOCIETE),
                    (")", SOCIETE),
                    (",", O),
                    ("Bordeaux", LIEU),
                ]
            ),
            [paire("ORGANIZATION", "Atelier Morel"), paire("LOCATION", "Bordeaux")]
        );
    }

    /// Mesuré sur le modèle : « Léa », seul dans une question, sort en divers.
    #[test]
    fn un_prenom_classe_divers_reste_une_personne() {
        let prenom = [0.00, 0.01, 0.23, 0.75, 0.01];
        let logiciel = [0.00, 0.00, 0.00, 1.00, 0.00];
        assert_eq!(
            lu("Est-ce que Léa utilise Python ?", &[("Est-ce que", O), ("Léa", prenom), ("utilise", O), ("Python", logiciel), ("?", O)]),
            [paire("PERSON", "Léa")]
        );
    }

    #[test]
    fn une_entite_peu_sure_ou_hors_categorie_n_est_pas_rendue() {
        let divers = [0.02, 0.01, 0.01, 0.95, 0.01];
        let hesitant = [0.40, 0.42, 0.06, 0.06, 0.06];
        assert!(lu("le Louvre ouvre", &[("le", O), ("Louvre", divers), ("ouvre", O)]).is_empty());
        assert!(lu("au bureau hier", &[("au", O), ("bureau", hesitant), ("hier", O)]).is_empty());
    }
}
