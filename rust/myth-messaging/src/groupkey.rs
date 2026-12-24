use alloy_primitives::B256;
use sha3::{Digest, Keccak256};

/// Derive the sender-shaped group key for one epoch.
pub fn derive_group_key(group_id: B256, epoch: u64, seed: B256) -> B256 {
    let mut input = Vec::with_capacity(21 + 32 + 8 + 32);
    input.extend_from_slice(b"mythdao.group-key.v1");
    input.extend_from_slice(group_id.as_slice());
    input.extend_from_slice(&epoch.to_be_bytes());
    input.extend_from_slice(seed.as_slice());
    B256::from_slice(&Keccak256::digest(input))
}

/// The only group-key value the chain may store.
pub fn group_key_commitment(key: B256) -> B256 {
    let mut input = Vec::with_capacity(32 + 32);
    input.extend_from_slice(b"mythdao.group-key-commitment.v1");
    input.extend_from_slice(key.as_slice());
    B256::from_slice(&Keccak256::digest(input))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_typescript_derivation_and_commitment() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../../vectors/native-cipher.json")).unwrap();
        let group = vector["group"].as_str().unwrap().parse().unwrap();
        let seed = vector["groupSeed"].as_str().unwrap().parse().unwrap();
        let expected: B256 = vector["groupKey"].as_str().unwrap().parse().unwrap();
        let commitment: B256 = vector["groupKeyCommitment"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(derive_group_key(group, 7, seed), expected);
        assert_eq!(group_key_commitment(expected), commitment);
    }

    #[test]
    fn separates_epochs_groups_and_seeds() {
        let group = B256::from([4; 32]);
        let seed = B256::from([5; 32]);
        assert_ne!(
            derive_group_key(group, 0, seed),
            derive_group_key(group, 1, seed)
        );
        assert_ne!(
            derive_group_key(group, 0, seed),
            derive_group_key(B256::ZERO, 0, seed)
        );
        assert_ne!(
            derive_group_key(group, 0, seed),
            derive_group_key(group, 0, B256::ZERO)
        );
    }
}
