//! Couche de chiffrement AES-256-GCM (AEAD).
//!
//! Chaque valeur sensible est chiffrée individuellement avec un nonce de 96 bits
//! généré aléatoirement. Le blob stocké est : nonce(12 octets) || ciphertext.
//! Le nonce ne doit JAMAIS être réutilisé avec la même clé : on en tire un neuf
//! à chaque appel à `encrypt`.
//!
//! Chaque appel reçoit une **donnée associée** (`aad`) : elle n'est ni chiffrée
//! ni stockée, mais le déchiffrement échoue si on ne présente pas exactement la
//! même. C'est elle qui lie une valeur à son jeton (voir `keys::Keyring`).
//! Une donnée associée vide équivaut à ne pas en avoir.

use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Key};

pub struct Cipher {
    inner: Aes256Gcm,
}

impl Cipher {
    pub fn new(key_bytes: &[u8; 32]) -> Self {
        let key = Key::<Aes256Gcm>::from_slice(key_bytes);
        Cipher {
            inner: Aes256Gcm::new(key),
        }
    }

    /// Chiffre `plaintext` et renvoie `nonce(12) || ciphertext`.
    pub fn encrypt(&self, plaintext: &str, aad: &[u8]) -> Vec<u8> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng); // 96 bits, unique
        let ct = self
            .inner
            .encrypt(&nonce, Payload { msg: plaintext.as_bytes(), aad })
            .expect("échec du chiffrement");
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        out
    }

    /// Déchiffre un blob `nonce(12) || ciphertext`. Renvoie `None` si le blob
    /// est trop court, si l'authentification GCM échoue (intégrité compromise)
    /// ou si `aad` n'est pas celle du chiffrement.
    pub fn decrypt(&self, blob: &[u8], aad: &[u8]) -> Option<String> {
        if blob.len() < 12 {
            return None;
        }
        let (n, ct) = blob.split_at(12);
        let nonce = GenericArray::from_slice(n);
        let pt = self.inner.decrypt(nonce, Payload { msg: ct, aad }).ok()?;
        String::from_utf8(pt).ok()
    }
}
