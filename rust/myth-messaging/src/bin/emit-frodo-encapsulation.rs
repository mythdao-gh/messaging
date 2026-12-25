//! Fixture: encapsulate to a given FrodoKEM public key and emit ciphertext and
//! shared secret for KEM-level cross-language checks.
//! Usage: emit-frodo-encapsulation <pk-hex>

use alloy_primitives::Bytes;
use frodo_kem::dynamic::{Algorithm, EncryptionKey};

fn main() {
    let pk_hex = std::env::args().nth(1).expect("usage: emit-frodo-encapsulation <pk-hex>");
    let pk_bytes = alloy_primitives::hex::decode(pk_hex.trim_start_matches("0x")).unwrap();
    let algorithm = Algorithm::FrodoKem1344Shake;
    let public = EncryptionKey::from_bytes(algorithm, &pk_bytes).unwrap();
    let mut rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
    let (ciphertext, shared) = public.encapsulate_with_rng(&mut rng).unwrap();
    println!(
        "{}",
        serde_json::json!({
            "ciphertext": format!("0x{}", alloy_primitives::hex::encode(ciphertext.value())),
            "sharedSecret": format!("0x{}", alloy_primitives::hex::encode(shared.as_ref())),
        })
    );
}
