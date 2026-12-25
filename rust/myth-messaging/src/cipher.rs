//! Versioned KEM -> HKDF-SHA256 -> XChaCha20-Poly1305 envelopes.

use std::collections::BTreeMap;

use alloy_primitives::{Bytes, B256};
use alloy_sol_types::SolValue;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate, TryKeyInit},
    MlKem768,
};
use sha2::Sha256;
use sha3::{Digest, Keccak256};

use crate::{member_key_hash, Member};

pub const ML_KEM_768_KIND: &str = "ml-kem-768.std.nist.fips.203";
pub const ML_KEM_768_PUBLIC_BYTES: usize = 1184;
pub const ML_KEM_768_SECRET_BYTES: usize = 2400;

alloy_sol_types::sol! {
    struct KemEnvelope {
        uint8 version;
        bytes32 kindId;
        bytes32 keyHash;
        bytes kemCiphertext;
        bytes nonce;
        bytes ciphertext;
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CipherError {
    #[error("unsupported key kind {0}")]
    UnsupportedKind(B256),
    #[error("invalid public key length {0}; expected {1}")]
    PublicKeyLength(usize, usize),
    #[error("invalid secret key length {0}; expected {1}")]
    SecretKeyLength(usize, usize),
    #[error("ciphertext is addressed to an unknown key {0}")]
    UnknownKey(B256),
    #[error("invalid ciphertext envelope")]
    Envelope,
    #[error("ciphertext authentication failed")]
    Authentication,
    #[error("invalid key derivation")]
    KeyDerivation,
}

/// Maps registry key hashes to locally held ML-KEM secret keys.
#[derive(Default)]
pub struct MlKemCipher {
    secret_keys: BTreeMap<B256, Bytes>,
}

impl MlKemCipher {
    pub fn new(secret_keys: impl IntoIterator<Item = (B256, Bytes)>) -> Self {
        Self {
            secret_keys: secret_keys.into_iter().collect(),
        }
    }

    pub fn insert_secret_key(&mut self, key_hash: B256, secret: Bytes) {
        self.secret_keys.insert(key_hash, secret);
    }

    pub fn kind_id() -> B256 {
        B256::from_slice(&Keccak256::digest(ML_KEM_768_KIND.as_bytes()))
    }

    pub fn seal(&self, member: &Member, plaintext: &[u8]) -> Result<Bytes, CipherError> {
        if member.kind_id != Self::kind_id() {
            return Err(CipherError::UnsupportedKind(member.kind_id));
        }
        if member.pubkey.len() != ML_KEM_768_PUBLIC_BYTES {
            return Err(CipherError::PublicKeyLength(
                member.pubkey.len(),
                ML_KEM_768_PUBLIC_BYTES,
            ));
        }
        let public = ml_kem::EncapsulationKey::<MlKem768>::new_from_slice(member.pubkey.as_ref())
            .map_err(|_| {
            CipherError::PublicKeyLength(member.pubkey.len(), ML_KEM_768_PUBLIC_BYTES)
        })?;
        let (kem_ciphertext, shared_secret) = public.encapsulate();
        let nonce = rand::random::<[u8; 24]>();
        let key_hash = member_key_hash(member);
        let kem_bytes = Bytes::from(kem_ciphertext.to_vec());
        let ciphertext = encrypt(
            shared_secret.as_slice(),
            key_hash,
            kem_bytes.as_ref(),
            &nonce,
            plaintext,
        )?;
        let envelope = KemEnvelope {
            version: 1,
            kindId: member.kind_id,
            keyHash: key_hash,
            kemCiphertext: kem_bytes,
            nonce: Bytes::from(nonce.to_vec()),
            ciphertext: Bytes::from(ciphertext),
        };
        Ok(Bytes::from(envelope.abi_encode()))
    }

    pub fn open(&self, encoded: &[u8]) -> Result<Vec<u8>, CipherError> {
        let envelope = KemEnvelope::abi_decode(encoded).map_err(|_| CipherError::Envelope)?;
        if envelope.version != 1 || envelope.kindId != Self::kind_id() {
            return Err(CipherError::UnsupportedKind(envelope.kindId));
        }
        let secret = self
            .secret_keys
            .get(&envelope.keyHash)
            .ok_or(CipherError::UnknownKey(envelope.keyHash))?;
        if secret.len() != ML_KEM_768_SECRET_BYTES {
            return Err(CipherError::SecretKeyLength(
                secret.len(),
                ML_KEM_768_SECRET_BYTES,
            ));
        }
        let expanded = ml_kem::ExpandedDecapsulationKey::<MlKem768>::try_from(secret.as_ref())
            .map_err(|_| CipherError::SecretKeyLength(secret.len(), ML_KEM_768_SECRET_BYTES))?;
        #[allow(deprecated)]
        let secret = ml_kem::DecapsulationKey::<MlKem768>::from_expanded(&expanded)
            .map_err(|_| CipherError::Envelope)?;
        let shared_secret = secret
            .decapsulate_slice(&envelope.kemCiphertext)
            .map_err(|_| CipherError::Envelope)?;
        if envelope.nonce.len() != 24 {
            return Err(CipherError::Envelope);
        }
        decrypt(
            shared_secret.as_slice(),
            envelope.keyHash,
            envelope.kemCiphertext.as_ref(),
            &envelope.nonce,
            &envelope.ciphertext,
        )
    }
}

fn derive_message_key(
    shared: &[u8],
    key_hash: B256,
    kem_ciphertext: &[u8],
    nonce: &[u8],
) -> Result<[u8; 32], CipherError> {
    let mut salt_input = Vec::from(&b"mythdao.kem-salt.v1"[..]);
    salt_input.extend_from_slice(key_hash.as_slice());
    salt_input.extend_from_slice(kem_ciphertext);
    let salt = Keccak256::digest(salt_input);
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut info = Vec::from(&b"mythdao.xchacha20-poly1305.v1"[..]);
    info.extend_from_slice(nonce);
    let mut key = [0; 32];
    hkdf.expand(&info, &mut key)
        .map_err(|_| CipherError::KeyDerivation)?;
    Ok(key)
}

fn encrypt(
    shared: &[u8],
    key_hash: B256,
    kem: &[u8],
    nonce: &[u8; 24],
    plaintext: &[u8],
) -> Result<Vec<u8>, CipherError> {
    let key = derive_message_key(shared, key_hash, kem, nonce)?;
    XChaCha20Poly1305::new(&key.into())
        .encrypt(&XNonce::from(*nonce), plaintext)
        .map_err(|_| CipherError::Authentication)
}

fn decrypt(
    shared: &[u8],
    key_hash: B256,
    kem: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CipherError> {
    let nonce: &[u8; 24] = nonce.try_into().map_err(|_| CipherError::Envelope)?;
    let key = derive_message_key(shared, key_hash, kem, nonce)?;
    XChaCha20Poly1305::new(&key.into())
        .decrypt(&XNonce::from(*nonce), ciphertext)
        .map_err(|_| CipherError::Authentication)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Address;

    #[test]
    fn opens_the_typescript_envelope_and_rejects_tampering() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../../vectors/native-cipher.json")).unwrap();
        let key_hash: B256 = vector["keyHash"].as_str().unwrap().parse().unwrap();
        let secret = Bytes::from(
            alloy_primitives::hex::decode(vector["secretKey"].as_str().unwrap()).unwrap(),
        );
        let cipher = MlKemCipher::new([(key_hash, secret)]);
        let envelope = alloy_primitives::hex::decode(vector["envelope"].as_str().unwrap()).unwrap();
        let plaintext =
            alloy_primitives::hex::decode(vector["plaintext"].as_str().unwrap()).unwrap();
        assert_eq!(cipher.open(&envelope).unwrap(), plaintext);
        let mut damaged = envelope;
        // Flip the last byte of the AEAD authentication tag, not ABI padding.
        damaged[1471] ^= 1;
        assert!(cipher.open(&damaged).is_err());
    }

    #[test]
    fn seals_and_opens_with_a_real_ml_kem_keypair() {
        use ml_kem::Kem as _;
        let (secret, public) = MlKem768::generate_keypair();
        let member = Member {
            account: Address::from([1; 20]),
            kind_id: MlKemCipher::kind_id(),
            pubkey: Bytes::from(ml_kem::KeyExport::to_bytes(&public).to_vec()),
        };
        #[allow(deprecated)]
        let expanded = ml_kem::ExpandedKeyEncoding::to_expanded_bytes(&secret);
        let cipher = MlKemCipher::new([(member_key_hash(&member), Bytes::from(expanded.to_vec()))]);
        let sealed = cipher.seal(&member, b"native private message").unwrap();
        assert_eq!(cipher.open(&sealed).unwrap(), b"native private message");
    }
}
