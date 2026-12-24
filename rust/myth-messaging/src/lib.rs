//! Native, transport-independent messaging decisions.
//!
//! This is the reference core for both a normal Rust node and the Ziren guest.
//! It deliberately performs no I/O: a proof must attest to exactly the same
//! membership and authorship decisions that an ordinary client makes.

use alloy_primitives::{Address, Bytes, B256};
use alloy_sol_types::SolCall;
use sha3::{Digest, Keccak256};

#[cfg(feature = "crypto")]
pub mod cipher;
pub mod groupkey;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub account: Address,
    pub kind_id: B256,
    pub pubkey: Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedEntry {
    pub message_index: u64,
    pub key_hash: B256,
    pub account: Address,
    pub ciphertext: Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchHeader {
    pub group_id: B256,
    pub epoch: u64,
    pub membership_root: B256,
    pub nonce: u64,
    /// 0 = application message, 1 = group-key control data.
    pub kind: u8,
}

pub fn member_key_hash(member: &Member) -> B256 {
    let mut encoded = Vec::with_capacity(32 + 64 + member.pubkey.len());
    encoded.extend_from_slice(member.kind_id.as_slice());
    encode_bytes(&mut encoded, 64, &member.pubkey);
    keccak(&encoded)
}

/// Root of the sorted leaf array, not a pairwise Merkle tree.
pub fn membership_root(members: &[Member]) -> B256 {
    let mut leaves: Vec<B256> = members
        .iter()
        .map(|member| {
            let mut encoded = Vec::new();
            encoded.extend_from_slice(&[0u8; 12]);
            encoded.extend_from_slice(member.account.as_slice());
            encoded.extend_from_slice(member.kind_id.as_slice());
            encode_bytes(&mut encoded, 96, &member.pubkey);
            keccak(&encoded)
        })
        .collect();
    leaves.sort_unstable();
    let mut encoded = Vec::with_capacity(32 + leaves.len() * 32);
    encoded.extend_from_slice(&[0u8; 31]);
    encoded.push(32);
    encoded.extend_from_slice(&[0u8; 31]);
    encoded.push(leaves.len() as u8);
    for leaf in leaves {
        encoded.extend_from_slice(leaf.as_slice());
    }
    keccak(&encoded)
}

alloy_sol_types::sol! {
    struct AbiEntry {
        uint256 messageIndex;
        bytes32 keyHash;
        address account;
        bytes ciphertext;
    }

    function commitFullBatch(
        uint32 version,
        bytes32 groupId,
        uint64 expectedEpoch,
        bytes32 membershipRoot,
        uint64 nonce,
        uint8 kind,
        AbiEntry[] entries,
        address author,
        bytes32 callerKeyHash
    ) external returns (uint64);
}

pub fn batch_abi_bytes(header: &BatchHeader, entries: &[SealedEntry]) -> Vec<u8> {
    let mut entries = entries.to_vec();
    entries.sort_by(|a, b| {
        a.message_index
            .cmp(&b.message_index)
            .then(a.key_hash.cmp(&b.key_hash))
    });
    let encoded = (
        header.group_id,
        alloy_primitives::U256::from(header.epoch),
        header.membership_root,
        alloy_primitives::U256::from(header.nonce),
        alloy_primitives::U256::from(header.kind),
        entries
            .into_iter()
            .map(|entry| AbiEntry {
                messageIndex: alloy_primitives::U256::from(entry.message_index),
                keyHash: entry.key_hash,
                account: entry.account,
                ciphertext: entry.ciphertext,
            })
            .collect::<Vec<_>>(),
    );
    alloy_sol_types::SolValue::abi_encode_params(&encoded)
}

/// Encode the canonical full-batch transaction input, including its selector.
///
/// Unlike the legacy commitment-only call, a receipt containing this calldata is
/// sufficient to reconstruct the batch without a sidecar or shared memory.
pub fn full_batch_calldata(
    header: &BatchHeader,
    entries: &[SealedEntry],
    author: Address,
    caller_key_hash: B256,
) -> Vec<u8> {
    let mut entries = entries.to_vec();
    entries.sort_by(|a, b| {
        a.message_index
            .cmp(&b.message_index)
            .then(a.key_hash.cmp(&b.key_hash))
    });
    commitFullBatchCall {
        version: 1,
        groupId: header.group_id,
        expectedEpoch: header.epoch,
        membershipRoot: header.membership_root,
        nonce: header.nonce,
        kind: header.kind,
        entries: entries
            .into_iter()
            .map(|entry| AbiEntry {
                messageIndex: alloy_primitives::U256::from(entry.message_index),
                keyHash: entry.key_hash,
                account: entry.account,
                ciphertext: entry.ciphertext,
            })
            .collect(),
        author,
        callerKeyHash: caller_key_hash,
    }
    .abi_encode()
}

/// Recover the canonical batch from a versioned full-batch transaction input.
pub fn decode_full_batch_calldata(
    data: &[u8],
) -> Result<(BatchHeader, Vec<SealedEntry>), FullBatchDecodeError> {
    let call = commitFullBatchCall::abi_decode(data).map_err(|_| FullBatchDecodeError::Calldata)?;
    if call.version != 1 {
        return Err(FullBatchDecodeError::Version(call.version));
    }
    if call.kind > 1 {
        return Err(FullBatchDecodeError::Kind(call.kind));
    }
    let entries: Vec<_> = call
        .entries
        .into_iter()
        .map(|entry| {
            let message_index =
                u64::try_from(entry.messageIndex).map_err(|_| FullBatchDecodeError::Calldata)?;
            Ok(SealedEntry {
                message_index,
                key_hash: entry.keyHash,
                account: entry.account,
                ciphertext: entry.ciphertext,
            })
        })
        .collect::<Result<_, FullBatchDecodeError>>()?;
    if !entries.windows(2).all(|pair| {
        (pair[0].message_index, pair[0].key_hash) <= (pair[1].message_index, pair[1].key_hash)
    }) {
        return Err(FullBatchDecodeError::EntryOrder);
    }
    Ok((
        BatchHeader {
            group_id: call.groupId,
            epoch: call.expectedEpoch,
            membership_root: call.membershipRoot,
            nonce: call.nonce,
            kind: call.kind,
        },
        entries,
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FullBatchDecodeError {
    #[error("invalid full-batch calldata")]
    Calldata,
    #[error("unsupported full-batch version {0}")]
    Version(u32),
    #[error("invalid batch kind {0}")]
    Kind(u8),
    #[error("batch entries are not in canonical order")]
    EntryOrder,
}

pub fn batch_commitment(header: &BatchHeader, entries: &[SealedEntry]) -> B256 {
    keccak(&batch_abi_bytes(header, entries))
}

/// The atomic shape and authorship gate used by both transports' on-chain writer.
pub fn batch_is_valid(
    members: &[Member],
    entries: &[SealedEntry],
    sender: &Member,
    message_count: usize,
) -> bool {
    if members.is_empty() || message_count == 0 || sender.account.is_zero() {
        return false;
    }
    if !members
        .iter()
        .any(|m| m.account == sender.account && m.kind_id == sender.kind_id)
    {
        return false;
    }
    if members.iter().any(|m| m.pubkey.is_empty()) {
        return false;
    }
    let mut counts = vec![0usize; message_count];
    for entry in entries {
        let index = entry.message_index as usize;
        if index >= message_count || entry.account.is_zero() {
            return false;
        }
        if !members
            .iter()
            .any(|m| m.account == entry.account && member_key_hash(m) == entry.key_hash)
        {
            return false;
        }
        counts[index] += 1;
    }
    counts.iter().all(|count| *count == members.len())
}

fn encode_bytes(out: &mut Vec<u8>, offset: usize, bytes: &[u8]) {
    push_u64(out, offset as u64);
    push_u64(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
    let padding = (32 - bytes.len() % 32) % 32;
    out.resize(out.len() + padding, 0);
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&[0u8; 24]);
    out.extend_from_slice(&value.to_be_bytes());
}

fn keccak(bytes: &[u8]) -> B256 {
    let mut hasher = Keccak256::new();
    hasher.update(bytes);
    B256::from_slice(&hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(byte: u8) -> Member {
        Member {
            account: Address::from([byte; 20]),
            kind_id: B256::from([byte; 32]),
            pubkey: Bytes::from(vec![byte; 32]),
        }
    }

    #[test]
    fn root_is_order_insensitive_but_commitment_covers_message_index() {
        let a = member(1);
        let b = member(2);
        assert_eq!(
            membership_root(&[a.clone(), b.clone()]),
            membership_root(&[b, a.clone()])
        );
        let header = BatchHeader {
            group_id: B256::ZERO,
            epoch: 0,
            membership_root: membership_root(std::slice::from_ref(&a)),
            nonce: 0,
            kind: 0,
        };
        let entry = SealedEntry {
            message_index: 0,
            key_hash: member_key_hash(&a),
            account: a.account,
            ciphertext: Bytes::from(vec![1, 2, 3]),
        };
        let one = batch_commitment(&header, std::slice::from_ref(&entry));
        let two = batch_commitment(
            &header,
            &[
                entry.clone(),
                SealedEntry {
                    message_index: 1,
                    ..entry
                },
            ],
        );
        assert_ne!(one, two);
    }

    #[test]
    fn typescript_reference_vector_matches_byte_for_byte() {
        assert_eq!(member(1).pubkey.as_ref(), vec![1u8; 32].as_slice());
        // Generated by src/batch.ts using two 32-byte member keys. If this
        // changes, both wire protocol and the ZK public statement change.
        let a = member(1);
        let b = member(2);
        assert_eq!(
            membership_root(&[a.clone(), b.clone()]).to_string(),
            "0x0b523c33858766b4c401a54b543884f3fdc48d61397716f52fa901fb18d79c3b"
        );
        assert_eq!(
            member_key_hash(&a).to_string(),
            "0x4bf45e02c5e2cb1235aa7f48591b4f5ca1f6d176ef3e2d0c8955906c8fe64fa3"
        );
        assert_eq!(
            member_key_hash(&b).to_string(),
            "0x8cef0b2c0d98128e6abd32ca93973b6bbc4f68992d39c332279dff161e3f5244"
        );
        let header = BatchHeader {
            group_id: B256::ZERO,
            epoch: 0,
            membership_root: membership_root(&[a.clone(), b.clone()]),
            nonce: 0,
            kind: 0,
        };
        let entries = [a, b]
            .iter()
            .map(|m| SealedEntry {
                message_index: 0,
                key_hash: member_key_hash(m),
                account: m.account,
                ciphertext: Bytes::from(vec![1, 2, 3]),
            })
            .collect::<Vec<_>>();
        assert_eq!(
            batch_commitment(&header, &entries).to_string(),
            "0x68167a593667aa66094227b6d1f436cd5471bbd35be198d5fa7ccc2ab6304249"
        );
    }

    #[test]
    fn full_batch_calldata_matches_typescript_selector_and_payload() {
        let a = member(1);
        let b = member(2);
        let header = BatchHeader {
            group_id: B256::ZERO,
            epoch: 0,
            membership_root: membership_root(&[a.clone(), b.clone()]),
            nonce: 0,
            kind: 0,
        };
        let entries = [a.clone(), b.clone()]
            .iter()
            .map(|m| SealedEntry {
                message_index: 0,
                key_hash: member_key_hash(m),
                account: m.account,
                ciphertext: Bytes::from(vec![1, 2, 3]),
            })
            .collect::<Vec<_>>();
        let data = full_batch_calldata(&header, &entries, a.account, member_key_hash(&a));
        assert_eq!(alloy_primitives::hex::encode(&data[..4]), "3f9d1a7b");
        let expected = include_str!("../../../vectors/full-batch-calldata.txt").trim();
        assert_eq!(alloy_primitives::hex::encode(&data), &expected[2..]);
    }

    #[test]
    fn invalid_batches_fail_closed() {
        let sender = member(1);
        let peer = member(2);
        let members = vec![sender.clone(), peer.clone()];
        let entry = SealedEntry {
            message_index: 0,
            key_hash: member_key_hash(&sender),
            account: sender.account,
            ciphertext: Bytes::from(vec![1]),
        };
        assert!(!batch_is_valid(
            &members,
            std::slice::from_ref(&entry),
            &sender,
            1
        ));
        assert!(batch_is_valid(
            &members,
            &[
                entry.clone(),
                SealedEntry {
                    key_hash: member_key_hash(&peer),
                    account: peer.account,
                    ..entry
                }
            ],
            &sender,
            1
        ));
        assert!(!batch_is_valid(&members, &[], &member(3), 1));
    }
}
