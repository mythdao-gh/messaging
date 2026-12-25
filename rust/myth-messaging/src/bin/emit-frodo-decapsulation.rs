//! Fixture: decapsulate a given FrodoKEM ciphertext with a given secret key and
//! print the shared secret. Usage: emit-frodo-decapsulation <sk-hex> <ct-hex>

use frodo_kem::dynamic::{Algorithm, Ciphertext, DecryptionKey};

fn main() {
    let sk_hex = std::env::args()
        .nth(1)
        .expect("usage: emit-frodo-decapsulation <sk-hex> <ct-hex>");
    let ct_hex = std::env::args()
        .nth(2)
        .expect("usage: emit-frodo-decapsulation <sk-hex> <ct-hex>");
    let algorithm = Algorithm::FrodoKem1344Shake;
    let sk_bytes = alloy_primitives::hex::decode(sk_hex.trim_start_matches("0x")).unwrap();
    let ct_bytes = alloy_primitives::hex::decode(ct_hex.trim_start_matches("0x")).unwrap();
    let secret = DecryptionKey::from_bytes(algorithm, &sk_bytes).unwrap();
    let ciphertext = Ciphertext::from_bytes(algorithm, &ct_bytes).unwrap();
    let shared = secret.decapsulate(&ciphertext).unwrap();
    println!(
        "{}",
        serde_json::json!({
            "sharedSecret": format!("0x{}", alloy_primitives::hex::encode(shared.as_ref())),
        })
    );
}
