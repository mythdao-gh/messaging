use alloy_primitives::{hex, Address, Bytes};
use myth_messaging::{cipher::MlKemCipher, member_key_hash, Member};

fn main() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../../../../vectors/native-cipher.json")).unwrap();
    let member = Member {
        account: Address::from([0x11; 20]),
        kind_id: vector["member"]["kindId"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap(),
        pubkey: Bytes::from(hex::decode(vector["member"]["pubkey"].as_str().unwrap()).unwrap()),
    };
    let secret = Bytes::from(hex::decode(vector["secretKey"].as_str().unwrap()).unwrap());
    let cipher = MlKemCipher::new([(member_key_hash(&member), secret)]);
    println!(
        "{}",
        hex::encode(cipher.seal(&member, b"rust to TypeScript").unwrap())
    );
}
