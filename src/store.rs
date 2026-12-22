//! Persistance du coffre, derrière un trait pour pouvoir changer de backend.
//!
//! Le store ne voit JAMAIS le clair : il ne manipule que des octets déjà chiffrés
//! (`blob`) et des **index aveugles** (`bi` = HMAC de la valeur, cf. [`crate::keys`]).
//!
//! Trois données par tenant :
//!   - index aveugle  -> jeton          (déduplication : même valeur => même jeton)
//!   - jeton          -> blob chiffré    (restitution)
//!   - (type)         -> compteur        (numérotation des jetons)
//!
//! Phase 1 : implémentation `InMemoryVaultStore` (dev/tests). Phase 2 : `RedisVaultStore`.

use crate::error::VaultError;
use async_trait::async_trait;
use redis::aio::ConnectionManager;
use redis::{AsyncCommands, Script};
use std::collections::HashMap;
use std::sync::Mutex;

/// Contrat de persistance du coffre. Toutes les méthodes sont scopées par `tenant`.
#[async_trait]
pub trait VaultStore: Send + Sync {
    /// Jeton déjà associé à cet index aveugle, ou `None` si la valeur est nouvelle.
    async fn token_for_index(&self, tenant: &str, bi: &str) -> Result<Option<String>, VaultError>;

    /// Réserve le prochain numéro de ce type et rend le nom du jeton, `TYPE_N`.
    ///
    /// Le jeton n'existe pas encore : il faut connaître son nom **avant** de
    /// chiffrer la valeur, qui lui est liée (voir `keys::Keyring::encrypt`).
    /// Un nom réservé puis jamais enregistré laisse un trou dans la
    /// numérotation, sans autre conséquence.
    async fn reserve_token(&self, tenant: &str, typ: &str) -> Result<String, VaultError>;

    /// Enregistre `token` et son blob pour `bi` **si `bi` n'a pas encore de
    /// jeton**, de façon atomique (gère la course concurrente). Renvoie le jeton
    /// effectif — celui-ci, ou l'existant si un autre appel l'a créé entre-temps
    /// (auquel cas rien n'est écrit, et `token` reste inutilisé).
    async fn commit_token(
        &self,
        tenant: &str,
        bi: &str,
        token: &str,
        blob: &[u8],
    ) -> Result<String, VaultError>;

    /// Blob chiffré associé à un jeton, ou `None` si inconnu (pour ce tenant).
    async fn blob_for_token(&self, tenant: &str, token: &str)
        -> Result<Option<Vec<u8>>, VaultError>;

    /// Des jetons de ce type ont-ils déjà été attribués dans cet espace ?
    ///
    /// Sert à la restitution : « [Source 1] » ou « UTF_8 » ont la forme d'un
    /// jeton mal recopié, mais ne méritent un signalement que si `SOURCE` ou
    /// `UTF` sont des types de cet espace. Lit le compteur du type, jamais une
    /// valeur.
    async fn type_connu(&self, tenant: &str, typ: &str) -> Result<bool, VaultError>;

    /// Remplace le blob de `token` par `nouveau`, **seulement s'il vaut encore
    /// `ancien`**. Renvoie `false` sans rien écrire dans le cas contraire, ou si
    /// le jeton n'existe pas.
    ///
    /// Sert au rechiffrement d'une valeur déjà stockée : la comparaison garantit
    /// qu'on ne remplace que ce qu'on a lu, même si deux passages tournent en
    /// même temps. Jamais de création, jamais de suppression.
    async fn replace_blob(
        &self,
        tenant: &str,
        token: &str,
        ancien: &[u8],
        nouveau: &[u8],
    ) -> Result<bool, VaultError>;

    /// Fait pointer un index aveugle de PLUS vers un jeton existant.
    ///
    /// Sert à rattacher la forme canonique d'une valeur au jeton qu'elle avait
    /// déjà sous son ancien index (écriture brute). Purement additif : aucun
    /// jeton n'est créé, aucun index existant n'est écrasé par un autre jeton.
    async fn alias_index(&self, tenant: &str, bi: &str, token: &str) -> Result<(), VaultError>;

    /// Tous les couples (jeton, blob chiffré) d'un tenant.
    ///
    /// Uniquement pour la ré-indexation administrative : le store ne sait
    /// toujours pas lire le clair, c'est l'appelant qui déchiffre avec la clé.
    async fn tokens(&self, tenant: &str) -> Result<Vec<(String, Vec<u8>)>, VaultError>;

    /// Espaces de jetons dont le nom commence par `prefix`, chacun avec son
    /// nombre de jetons.
    ///
    /// Le nom d'un sous-espace ne se déduit d'aucun réglage : il est choisi par
    /// l'appelant au moment du masquage (`tenant_id`), et rien ne le conserve
    /// ailleurs. Sans cette énumération, le seul moyen de le retrouver était de
    /// le lire dans les journaux — d'où des restitutions lancées sur le mauvais
    /// espace, qui rendent le jeton intact sans dire pourquoi.
    async fn espaces(&self, prefix: &str) -> Result<Vec<(String, usize)>, VaultError>;

    /// Sonde de disponibilité du backend (utilisée par `GET /health`).
    /// Par défaut : toujours disponible (cas du store en mémoire).
    async fn ping(&self) -> Result<(), VaultError> {
        Ok(())
    }
}

/// Coffre en mémoire (perdu au redémarrage) — pour le développement et les tests.
/// Toute la cohérence est garantie sous un unique `Mutex` (aucun `await` n'est tenu
/// pendant qu'il est verrouillé).
#[derive(Default)]
pub struct InMemoryVaultStore {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    /// (tenant, blind_index) -> jeton
    index: HashMap<(String, String), String>,
    /// (tenant, jeton) -> blob chiffré
    tokens: HashMap<(String, String), Vec<u8>>,
    /// (tenant, type) -> dernier numéro attribué
    counters: HashMap<(String, String), u32>,
}

impl InMemoryVaultStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl VaultStore for InMemoryVaultStore {
    async fn token_for_index(&self, tenant: &str, bi: &str) -> Result<Option<String>, VaultError> {
        let guard = self.inner.lock().map_err(|_| VaultError::Poisoned)?;
        Ok(guard.index.get(&(tenant.to_owned(), bi.to_owned())).cloned())
    }

    async fn reserve_token(&self, tenant: &str, typ: &str) -> Result<String, VaultError> {
        let mut guard = self.inner.lock().map_err(|_| VaultError::Poisoned)?;
        let c = guard
            .counters
            .entry((tenant.to_owned(), typ.to_owned()))
            .or_insert(0);
        *c += 1;
        Ok(format!("{typ}_{c}"))
    }

    async fn commit_token(
        &self,
        tenant: &str,
        bi: &str,
        token: &str,
        blob: &[u8],
    ) -> Result<String, VaultError> {
        let mut guard = self.inner.lock().map_err(|_| VaultError::Poisoned)?;
        let index_key = (tenant.to_owned(), bi.to_owned());
        // Re-vérification sous verrou : si un autre appel a créé le jeton entre le
        // `token_for_index` et ici, on renvoie le sien (pas de doublon).
        if let Some(existing) = guard.index.get(&index_key) {
            return Ok(existing.clone());
        }
        guard
            .tokens
            .insert((tenant.to_owned(), token.to_owned()), blob.to_vec());
        guard.index.insert(index_key, token.to_owned());
        Ok(token.to_owned())
    }

    async fn blob_for_token(
        &self,
        tenant: &str,
        token: &str,
    ) -> Result<Option<Vec<u8>>, VaultError> {
        let guard = self.inner.lock().map_err(|_| VaultError::Poisoned)?;
        Ok(guard
            .tokens
            .get(&(tenant.to_owned(), token.to_owned()))
            .cloned())
    }

    async fn type_connu(&self, tenant: &str, typ: &str) -> Result<bool, VaultError> {
        let guard = self.inner.lock().map_err(|_| VaultError::Poisoned)?;
        Ok(guard
            .counters
            .contains_key(&(tenant.to_owned(), typ.to_owned())))
    }

    async fn replace_blob(
        &self,
        tenant: &str,
        token: &str,
        ancien: &[u8],
        nouveau: &[u8],
    ) -> Result<bool, VaultError> {
        let mut guard = self.inner.lock().map_err(|_| VaultError::Poisoned)?;
        match guard.tokens.get_mut(&(tenant.to_owned(), token.to_owned())) {
            Some(blob) if blob.as_slice() == ancien => {
                *blob = nouveau.to_vec();
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn alias_index(&self, tenant: &str, bi: &str, token: &str) -> Result<(), VaultError> {
        let mut guard = self.inner.lock().map_err(|_| VaultError::Poisoned)?;
        guard
            .index
            .entry((tenant.to_owned(), bi.to_owned()))
            .or_insert_with(|| token.to_owned());
        Ok(())
    }

    async fn tokens(&self, tenant: &str) -> Result<Vec<(String, Vec<u8>)>, VaultError> {
        let guard = self.inner.lock().map_err(|_| VaultError::Poisoned)?;
        Ok(guard
            .tokens
            .iter()
            .filter(|((t, _), _)| t == tenant)
            .map(|((_, tok), blob)| (tok.clone(), blob.clone()))
            .collect())
    }

    async fn espaces(&self, prefix: &str) -> Result<Vec<(String, usize)>, VaultError> {
        let guard = self.inner.lock().map_err(|_| VaultError::Poisoned)?;
        let mut comptes: HashMap<&str, usize> = HashMap::new();
        for (tenant, _) in guard.tokens.keys() {
            if tenant.starts_with(prefix) {
                *comptes.entry(tenant.as_str()).or_insert(0) += 1;
            }
        }
        Ok(trier(comptes))
    }
}

/// Espaces classés par nom : un ordre stable rend la liste lisible dans la
/// console et le test reproductible.
fn trier(comptes: HashMap<&str, usize>) -> Vec<(String, usize)> {
    let mut out: Vec<(String, usize)> = comptes
        .into_iter()
        .map(|(t, n)| (t.to_string(), n))
        .collect();
    out.sort_unstable();
    out
}

/// Création atomique d'un jeton, côté serveur Redis (évite toute course entre
/// deux requêtes concurrentes sur la même valeur).
///
///   KEYS[1] = clé index aveugle (…:bi:<bi>)   KEYS[2] = clé du jeton (…:tok:<jeton>)
///   ARGV[1] = jeton réservé   ARGV[2] = blob chiffré
///
/// Si l'index existe déjà → renvoie le jeton existant (rien n'est écrit).
/// Sinon → écrit index + blob, renvoie le jeton réservé.
///
/// Le numéro n'est plus tiré ici : il est réservé avant (INCR du compteur),
/// parce que le blob est chiffré pour le nom de son jeton.
const COMMIT_TOKEN_LUA: &str = r#"
local existing = redis.call('GET', KEYS[1])
if existing then
  return existing
end
redis.call('SET', KEYS[1], ARGV[1])
redis.call('SET', KEYS[2], ARGV[2])
return ARGV[1]
"#;

/// Remplace un blob s'il n'a pas changé depuis sa lecture (voir
/// `VaultStore::replace_blob`).
///
///   KEYS[1] = clé du jeton   ARGV[1] = blob attendu   ARGV[2] = nouveau blob
const REPLACE_BLOB_LUA: &str = r#"
if redis.call('GET', KEYS[1]) == ARGV[1] then
  redis.call('SET', KEYS[1], ARGV[2])
  return 1
end
return 0
"#;

/// Coffre persistant adossé à Redis. Le jeton créé survit aux redémarrages du
/// service (et de Redis si la persistance AOF/RDB est activée — cf. docker-compose).
///
/// Toutes les clés d'un tenant partagent un *hash tag* `{<tenant>}` → elles tombent
/// dans le même slot, ce qui rend le script Lua multi-clés valide même en Redis Cluster.
pub struct RedisVaultStore {
    conn: ConnectionManager,
    commit: Script,
    replace: Script,
}

impl RedisVaultStore {
    /// Ouvre la connexion (pool multiplexé auto-reconnectant) vers `url`.
    pub async fn connect(url: &str) -> Result<Self, VaultError> {
        let client = redis::Client::open(url).map_err(|e| VaultError::Store(e.to_string()))?;
        let conn = ConnectionManager::new(client)
            .await
            .map_err(|e| VaultError::Store(e.to_string()))?;
        Ok(Self {
            conn,
            commit: Script::new(COMMIT_TOKEN_LUA),
            replace: Script::new(REPLACE_BLOB_LUA),
        })
    }

    /// Préfixe namespacé par tenant, avec hash tag Redis Cluster : `pg:{<tenant>}`.
    fn ns(tenant: &str) -> String {
        format!("pg:{{{tenant}}}")
    }

    /// Clés correspondant à `pattern`.
    ///
    /// SCAN plutôt que KEYS : KEYS bloque Redis le temps du parcours, ce qui
    /// suspend toutes les pseudonymisations en cours. Curseur explicite plutôt
    /// que l'itérateur de la bibliothèque : l'API du curseur est stable d'une
    /// version de `redis` à l'autre.
    async fn scan(&self, pattern: &str) -> Result<Vec<String>, VaultError> {
        let mut conn = self.conn.clone();
        let mut keys: Vec<String> = Vec::new();
        let mut cursor: u64 = 0;
        loop {
            let (next, batch): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(pattern)
                .arg("COUNT")
                .arg(500)
                .query_async(&mut conn)
                .await
                .map_err(|e| VaultError::Store(e.to_string()))?;
            keys.extend(batch);
            if next == 0 {
                break;
            }
            cursor = next;
        }
        Ok(keys)
    }
}

#[async_trait]
impl VaultStore for RedisVaultStore {
    async fn token_for_index(&self, tenant: &str, bi: &str) -> Result<Option<String>, VaultError> {
        let key = format!("{}:bi:{}", Self::ns(tenant), bi);
        let mut conn = self.conn.clone();
        let token: Option<String> = conn
            .get(key)
            .await
            .map_err(|e| VaultError::Store(e.to_string()))?;
        Ok(token)
    }

    async fn reserve_token(&self, tenant: &str, typ: &str) -> Result<String, VaultError> {
        let mut conn = self.conn.clone();
        let n: u64 = conn
            .incr(format!("{}:cnt:{typ}", Self::ns(tenant)), 1)
            .await
            .map_err(|e| VaultError::Store(e.to_string()))?;
        Ok(format!("{typ}_{n}"))
    }

    async fn commit_token(
        &self,
        tenant: &str,
        bi: &str,
        token: &str,
        blob: &[u8],
    ) -> Result<String, VaultError> {
        let ns = Self::ns(tenant);
        let mut conn = self.conn.clone();
        let effectif: String = self
            .commit
            .key(format!("{ns}:bi:{bi}"))
            .key(format!("{ns}:tok:{token}"))
            .arg(token)
            .arg(blob)
            .invoke_async(&mut conn)
            .await
            .map_err(|e| VaultError::Store(e.to_string()))?;
        Ok(effectif)
    }

    async fn blob_for_token(
        &self,
        tenant: &str,
        token: &str,
    ) -> Result<Option<Vec<u8>>, VaultError> {
        let key = format!("{}:tok:{}", Self::ns(tenant), token);
        let mut conn = self.conn.clone();
        let blob: Option<Vec<u8>> = conn
            .get(key)
            .await
            .map_err(|e| VaultError::Store(e.to_string()))?;
        Ok(blob)
    }

    async fn type_connu(&self, tenant: &str, typ: &str) -> Result<bool, VaultError> {
        let mut conn = self.conn.clone();
        conn.exists(format!("{}:cnt:{typ}", Self::ns(tenant)))
            .await
            .map_err(|e| VaultError::Store(e.to_string()))
    }

    async fn replace_blob(
        &self,
        tenant: &str,
        token: &str,
        ancien: &[u8],
        nouveau: &[u8],
    ) -> Result<bool, VaultError> {
        let mut conn = self.conn.clone();
        let remplace: u8 = self
            .replace
            .key(format!("{}:tok:{}", Self::ns(tenant), token))
            .arg(ancien)
            .arg(nouveau)
            .invoke_async(&mut conn)
            .await
            .map_err(|e| VaultError::Store(e.to_string()))?;
        Ok(remplace == 1)
    }

    async fn alias_index(&self, tenant: &str, bi: &str, token: &str) -> Result<(), VaultError> {
        let key = format!("{}:bi:{}", Self::ns(tenant), bi);
        let mut conn = self.conn.clone();
        // NX : si cet index pointe déjà quelque part, on ne le détourne pas.
        // Deux valeurs distinctes qui tomberaient sur la même forme canonique
        // garderaient ainsi chacune le jeton qu'elles ont toujours eu.
        let _: bool = redis::cmd("SET")
            .arg(&key)
            .arg(token)
            .arg("NX")
            .query_async(&mut conn)
            .await
            .map_err(|e| VaultError::Store(e.to_string()))?;
        Ok(())
    }

    async fn tokens(&self, tenant: &str) -> Result<Vec<(String, Vec<u8>)>, VaultError> {
        let prefix = format!("{}:tok:", Self::ns(tenant));
        let keys = self.scan(&format!("{prefix}*")).await?;
        let mut conn = self.conn.clone();

        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            let blob: Option<Vec<u8>> = conn
                .get(&key)
                .await
                .map_err(|e| VaultError::Store(e.to_string()))?;
            if let Some(blob) = blob {
                out.push((key[prefix.len()..].to_string(), blob));
            }
        }
        Ok(out)
    }

    async fn espaces(&self, prefix: &str) -> Result<Vec<(String, usize)>, VaultError> {
        // Le nom d'un espace ne contient que [A-Za-z0-9._-] et le « : » qui
        // sépare le compte du sous-espace (cf. accounts::validate_sub_tenant) :
        // aucun caractère de motif Redis à échapper ici.
        let keys = self.scan(&format!("pg:{{{prefix}*}}:tok:*")).await?;
        let mut comptes: HashMap<&str, usize> = HashMap::new();
        for key in &keys {
            // `pg:{<espace>}:tok:<jeton>` — un nom d'espace ne peut pas
            // contenir « } », donc la première accolade fermante le termine.
            let Some(reste) = key.strip_prefix("pg:{") else {
                continue;
            };
            let Some((espace, _)) = reste.split_once("}:tok:") else {
                continue;
            };
            if espace.starts_with(prefix) {
                *comptes.entry(espace).or_insert(0) += 1;
            }
        }
        Ok(trier(comptes))
    }

    async fn ping(&self) -> Result<(), VaultError> {
        let mut conn = self.conn.clone();
        let _: String = redis::cmd("PING")
            .query_async(&mut conn)
            .await
            .map_err(|e| VaultError::Store(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round-trip Redis — nécessite un Redis joignable.
    /// Lancer : `REDIS_URL=redis://127.0.0.1:6379 cargo test -- --ignored`
    #[tokio::test]
    #[ignore = "nécessite un Redis (cf. docker-compose) ; lancer avec --ignored"]
    async fn redis_round_trip() {
        let url = std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());
        let store = RedisVaultStore::connect(&url).await.expect("connexion Redis");

        // Un index neuf à chaque lancement : le test ne dépend pas du précédent.
        let bi = &format!("bi_test_{}", crate::accounts::random_hex(6));
        let reserve = store.reserve_token("tenantA", "EMAIL").await.expect("réservation");
        let tok = store
            .commit_token("tenantA", bi, &reserve, b"secret@x.fr")
            .await
            .expect("enregistrement");
        assert_eq!(tok, reserve);
        // Idempotence : même index → même jeton, et le second nom reste inutilisé.
        let autre = store.reserve_token("tenantA", "EMAIL").await.expect("réservation");
        assert_ne!(autre, reserve);
        let tok2 = store
            .commit_token("tenantA", bi, &autre, b"autre")
            .await
            .expect("enregistrement idempotent");
        assert_eq!(tok, tok2);
        assert_eq!(store.blob_for_token("tenantA", &autre).await.unwrap(), None);
        // Le type est connu dès qu'un numéro a été réservé, et lui seul.
        assert!(store.type_connu("tenantA", "EMAIL").await.unwrap());
        assert!(!store.type_connu("tenantA", "JAMAISVU").await.unwrap());
        assert!(!store.type_connu("tenant-vide", "EMAIL").await.unwrap());

        // Remplacement : seulement si le blob est encore celui qu'on a lu.
        assert!(!store.replace_blob("tenantA", &tok, b"pas le bon", b"x").await.unwrap());
        assert!(!store.replace_blob("tenantA", &autre, b"", b"x").await.unwrap());
        assert!(store.replace_blob("tenantA", &tok, b"secret@x.fr", b"\x80binaire\x00").await.unwrap());
        assert_eq!(
            store.blob_for_token("tenantA", &tok).await.unwrap().as_deref(),
            Some(&b"\x80binaire\x00"[..])
        );
        assert!(store.replace_blob("tenantA", &tok, b"\x80binaire\x00", b"secret@x.fr").await.unwrap());
        // Lookup index + blob.
        assert_eq!(store.token_for_index("tenantA", bi).await.unwrap(), Some(tok.clone()));
        assert_eq!(
            store.blob_for_token("tenantA", &tok).await.unwrap().as_deref(),
            Some(&b"secret@x.fr"[..])
        );
    }
}
