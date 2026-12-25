//! Fixture: emit a FrodoKEM-1344 envelope and its secret key as JSON for the
//! TypeScript cross-language check.

use alloy_primitives::{Address, Bytes};
use myth_messaging::cipher::{FrodoKemCipher, FRODO_KEM_1344_KIND};
use myth_messaging::{member_key_hash, Member};

fn main() {
    let algorithm = frodo_kem::dynamic::Algorithm::FrodoKem1344Shake;
    let mut rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
    let (dk, ek) = algorithm.generate_keypair_from_rng(&mut rng);
    let member = Member {
        account: Address::from([11; 20]),
        kind_id: FrodoKemCipher::kind_id(),
        pubkey: Bytes::from(ek.value().to_vec()),
    };
    let key_hash = member_key_hash(&member);
    let cipher = FrodoKemCipher::new([(key_hash, Bytes::from(dk.value().to_vec()))]);
    let plaintext = b"rust-to-typescript frodo";
    let envelope = cipher.seal(&member, plaintext).unwrap();
    debug_assert_eq!(&dk.value()[32..32 + ek.value().len()], ek.value());
    println!(
        "{}",
        serde_json::json!({
            "member": {
                "account": format!("{:?}", member.account),
                "pubkey": format!("0x{}", alloy_primitives::hex::encode(member.pubkey)),
            },
            "keyHash": format!("{key_hash:?}"),
            "kindName": FRODO_KEM_1344_KIND,
            "secretKey": format!("0x{}", alloy_primitives::hex::encode(dk.value())),
            "plaintext": format!("0x{}", alloy_primitives::hex::encode(plaintext)),
            "envelope": format!("0x{}", alloy_primitives::hex::encode(envelope)),
        })
    );
}
// probe: check pk embedded in sk
