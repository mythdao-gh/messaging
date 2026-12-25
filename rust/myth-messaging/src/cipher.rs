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

/// FrodoKEM-1344-SHAKE, matching the TypeScript `frodokem-1344-shake.pub.round4` kind.
pub const FRODO_KEM_1344_KIND: &str = "frodokem-1344-shake.pub.round4";
pub const FRODO_KEM_1344_PUBLIC_BYTES: usize = 21_520;
/// Seed form consumed by the typed API (`s || seedSE || z`, 32 + 16 + 64).
pub const FRODO_KEM_1344_KEY_SEED_BYTES: usize = 112;
/// Expanded form carried by the TypeScript reference WASM (`s || pk || S || b || B/pkH`).
pub const FRODO_KEM_1344_SECRET_BYTES: usize = 43_088;
pub const FRODO_KEM_1344_CIPHERTEXT_BYTES: usize = 21_696;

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

/// Maps registry key hashes to locally held FrodoKEM-1344-SHAKE secret keys.
///
/// Both accepted secret forms reconstruct the same decapsulation key:
/// the 112-byte `s || seedSE || z` generation seed and the 43,088-byte
/// expanded form carried by the TypeScript reference WASM.
#[derive(Default)]
pub struct FrodoKemCipher {
    secret_keys: BTreeMap<B256, Bytes>,
}

impl FrodoKemCipher {
    pub fn new(secret_keys: impl IntoIterator<Item = (B256, Bytes)>) -> Self {
        Self {
            secret_keys: secret_keys.into_iter().collect(),
        }
    }

    pub fn insert_secret_key(&mut self, key_hash: B256, secret: Bytes) {
        self.secret_keys.insert(key_hash, secret);
    }

    pub fn kind_id() -> B256 {
        B256::from_slice(&Keccak256::digest(FRODO_KEM_1344_KIND.as_bytes()))
    }

    pub fn seal(&self, member: &Member, plaintext: &[u8]) -> Result<Bytes, CipherError> {
        if member.kind_id != Self::kind_id() {
            return Err(CipherError::UnsupportedKind(member.kind_id));
        }
        if member.pubkey.len() != FRODO_KEM_1344_PUBLIC_BYTES {
            return Err(CipherError::PublicKeyLength(
                member.pubkey.len(),
                FRODO_KEM_1344_PUBLIC_BYTES,
            ));
        }
        let algorithm = frodo_kem::dynamic::Algorithm::FrodoKem1344Shake;
        let public =
            frodo_kem::dynamic::EncryptionKey::from_bytes(algorithm, member.pubkey.as_ref())
                .map_err(|_| {
                    CipherError::PublicKeyLength(member.pubkey.len(), FRODO_KEM_1344_PUBLIC_BYTES)
                })?;
        let mut rng = getrandom::SysRng;
        let (kem_ciphertext, shared_secret) = public
            .encapsulate_with_rng(&mut getrandom::rand_core::UnwrapErr(&mut rng))
            .map_err(|_| CipherError::Envelope)?;
        let nonce = rand::random::<[u8; 24]>();
        let key_hash = member_key_hash(member);
        let kem_bytes = Bytes::from(kem_ciphertext.value().to_vec());
        let ciphertext = encrypt(
            shared_secret.as_ref(),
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
        let algorithm = frodo_kem::dynamic::Algorithm::FrodoKem1344Shake;
        if envelope.kemCiphertext.len() != FRODO_KEM_1344_CIPHERTEXT_BYTES {
            return Err(CipherError::Envelope);
        }
        if envelope.nonce.len() != 24 {
            return Err(CipherError::Envelope);
        }
        let shared_secret = match secret.len() {
            FRODO_KEM_1344_SECRET_BYTES => {
                let secret =
                    frodo_kem::dynamic::DecryptionKey::from_bytes(algorithm, secret.as_ref())
                        .map_err(|_| {
                            CipherError::SecretKeyLength(secret.len(), FRODO_KEM_1344_SECRET_BYTES)
                        })?;
                let kem_ciphertext = frodo_kem::dynamic::Ciphertext::from_bytes(
                    algorithm,
                    envelope.kemCiphertext.as_ref(),
                )
                .map_err(|_| CipherError::Envelope)?;
                let shared = secret
                    .decapsulate(&kem_ciphertext)
                    .map_err(|_| CipherError::Envelope)?;
                Bytes::from(shared.as_ref().to_vec())
            }
            FRODO_KEM_1344_KEY_SEED_BYTES => {
                use frodo_kem::{Decapsulate as _, KeyInit as _};
                let mut seed = frodo_kem::Seed::<frodo_kem::FrodoKem1344Shake>::default();
                seed.copy_from_slice(secret.as_ref());
                let secret =
                    frodo_kem::DecapsulationKey::<frodo_kem::FrodoKem1344Shake>::new(&seed);
                let mut typed = frodo_kem::Ciphertext::<frodo_kem::FrodoKem1344Shake>::default();
                {
                    use core::ops::DerefMut as _;
                    let bytes: &mut [u8] = typed.deref_mut();
                    bytes.copy_from_slice(envelope.kemCiphertext.as_ref());
                }
                let shared = secret.decapsulate(&typed);
                Bytes::from(shared.to_vec())
            }
            _ => {
                return Err(CipherError::SecretKeyLength(
                    secret.len(),
                    FRODO_KEM_1344_SECRET_BYTES,
                ))
            }
        };
        decrypt(
            shared_secret.as_ref(),
            envelope.keyHash,
            envelope.kemCiphertext.as_ref(),
            &envelope.nonce,
            &envelope.ciphertext,
        )
    }
}

/// Combined cipher over every supported KEM, dispatching by the envelope's
/// authenticated kind. A reader configured with its own secret keys opens
/// mixed ML-KEM/FrodoKEM batches without knowing the kind in advance.
#[derive(Default)]
pub struct KemCipher {
    ml_kem: MlKemCipher,
    frodo_kem: FrodoKemCipher,
}

impl KemCipher {
    pub fn new(secret_keys: impl IntoIterator<Item = (B256, Bytes)>) -> Self {
        Self {
            ml_kem: MlKemCipher::new(secret_keys),
            frodo_kem: FrodoKemCipher::default(),
        }
    }

    pub fn insert_secret_key(&mut self, key_hash: B256, secret: Bytes) {
        self.ml_kem.insert_secret_key(key_hash, secret.clone());
        self.frodo_kem.insert_secret_key(key_hash, secret);
    }

    pub fn seal(&self, member: &Member, plaintext: &[u8]) -> Result<Bytes, CipherError> {
        if member.kind_id == FrodoKemCipher::kind_id() {
            self.frodo_kem.seal(member, plaintext)
        } else {
            self.ml_kem.seal(member, plaintext)
        }
    }

    pub fn open(&self, encoded: &[u8]) -> Result<Vec<u8>, CipherError> {
        // Decode once to read the authenticated kind, then dispatch.
        let envelope = KemEnvelope::abi_decode(encoded).map_err(|_| CipherError::Envelope)?;
        if envelope.version != 1 {
            return Err(CipherError::Envelope);
        }
        if envelope.kindId == FrodoKemCipher::kind_id() {
            self.frodo_kem.open(encoded)
        } else {
            self.ml_kem.open(encoded)
        }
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

    #[test]
    fn opens_the_typescript_frodo_envelope() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../../vectors/native-cipher-frodo.json"))
                .unwrap();
        let key_hash: B256 = vector["keyHash"].as_str().unwrap().parse().unwrap();
        let secret = Bytes::from(
            alloy_primitives::hex::decode(vector["secretKey"].as_str().unwrap()).unwrap(),
        );
        assert_eq!(secret.len(), FRODO_KEM_1344_SECRET_BYTES);
        let cipher = FrodoKemCipher::new([(key_hash, secret)]);
        let envelope = alloy_primitives::hex::decode(vector["envelope"].as_str().unwrap()).unwrap();
        let plaintext =
            alloy_primitives::hex::decode(vector["plaintext"].as_str().unwrap()).unwrap();
        assert_eq!(cipher.open(&envelope).unwrap(), plaintext);
        // Flip a byte inside the AEAD tag. ABI padding must not absorb the flip.
        let mut damaged = envelope.clone();
        damaged[envelope.len() - 32] ^= 1;
        assert!(cipher.open(&damaged).is_err());
        // A corrupted ciphertext byte is likewise rejected.
        let mut truncated = envelope.clone();
        truncated[envelope.len() - 33] ^= 1;
        assert!(cipher.open(&truncated).is_err());
    }

    #[test]
    fn seals_and_opens_with_a_real_frodo_keypair() {
        use frodo_kem::{Kem as _, KeyExport as _};
        let algorithm = frodo_kem::dynamic::Algorithm::FrodoKem1344Shake;
        // Seed-form persistence: a fresh typed key, stored as its 112-byte seed.
        let mut seed_rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
        let (seed_dk, seed_ek) =
            frodo_kem::FrodoKem1344Shake::generate_keypair_from_rng(&mut seed_rng);
        let seed = seed_dk.to_bytes();
        assert_eq!(seed.len(), FRODO_KEM_1344_KEY_SEED_BYTES);
        let seed_member = Member {
            account: Address::from([2; 20]),
            kind_id: FrodoKemCipher::kind_id(),
            pubkey: Bytes::from(seed_ek.to_bytes().to_vec()),
        };
        let seed_cipher =
            FrodoKemCipher::new([(member_key_hash(&seed_member), Bytes::from(seed.to_vec()))]);
        let sealed = seed_cipher
            .seal(&seed_member, b"frodo private message")
            .unwrap();
        assert_eq!(seed_cipher.open(&sealed).unwrap(), b"frodo private message");

        // The expanded 43,088-byte form carried by TypeScript also opens,
        // against a second key held in the dynamic expanded layout.
        let mut expanded_rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
        let (secret, public) = algorithm.generate_keypair_from_rng(&mut expanded_rng);
        let expanded_member = Member {
            account: Address::from([5; 20]),
            kind_id: FrodoKemCipher::kind_id(),
            pubkey: Bytes::from(public.value().to_vec()),
        };
        let expanded_cipher = FrodoKemCipher::new([(
            member_key_hash(&expanded_member),
            Bytes::from(secret.value().to_vec()),
        )]);
        let expanded_sealed = expanded_cipher
            .seal(&expanded_member, b"frodo private message")
            .unwrap();
        assert_eq!(
            expanded_cipher.open(&expanded_sealed).unwrap(),
            b"frodo private message"
        );
        // A seed-form reader cannot open an expanded-form reader's batch.
        assert!(seed_cipher.open(&expanded_sealed).is_err());
    }

    #[test]
    fn combined_cipher_handles_both_kinds() {
        use ml_kem::Kem as _;
        let mut cipher = KemCipher::new([]);
        let (ml_secret, ml_public) = MlKem768::generate_keypair();
        let ml_member = Member {
            account: Address::from([3; 20]),
            kind_id: MlKemCipher::kind_id(),
            pubkey: Bytes::from(ml_kem::KeyExport::to_bytes(&ml_public).to_vec()),
        };
        #[allow(deprecated)]
        let ml_expanded = ml_kem::ExpandedKeyEncoding::to_expanded_bytes(&ml_secret);
        cipher.insert_secret_key(
            member_key_hash(&ml_member),
            Bytes::from(ml_expanded.to_vec()),
        );

        use frodo_kem::KeyExport as _;
        let mut frodo_rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
        let (frodo_dk, frodo_ek) =
            frodo_kem::FrodoKem1344Shake::generate_keypair_from_rng(&mut frodo_rng);
        let frodo_seed = frodo_dk.to_bytes();
        let frodo_member = Member {
            account: Address::from([4; 20]),
            kind_id: FrodoKemCipher::kind_id(),
            pubkey: Bytes::from(frodo_ek.to_bytes().to_vec()),
        };
        cipher.insert_secret_key(
            member_key_hash(&frodo_member),
            Bytes::from(frodo_seed.to_vec()),
        );

        let ml_sealed = cipher.seal(&ml_member, b"to ml").unwrap();
        let frodo_sealed = cipher.seal(&frodo_member, b"to frodo").unwrap();
        assert_eq!(cipher.open(&ml_sealed).unwrap(), b"to ml");
        assert_eq!(cipher.open(&frodo_sealed).unwrap(), b"to frodo");
    }
}
