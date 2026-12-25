//! K-1: prove the exact native batch/authorship decision inside Ziren.

#![no_std]
#![no_main]

zkm_zkvm::entrypoint!(main);

extern crate alloc;
use alloc::vec::Vec;
use myth_messaging::{batch_commitment, batch_is_valid, membership_root, BatchHeader, Member, SealedEntry};
use zkm_zkvm::io::{commit, read};

pub fn main() {
    let members = read_members();
    let entries = read_entries();
    let sender = read_member();
    let group_id = read_fixed::<32>();
    let epoch = read::<u64>();
    let nonce = read::<u64>();
    let kind = read::<u8>();
    let message_count = read::<u64>() as usize;

    let membership_root = membership_root(&members);
    let header = BatchHeader { group_id: group_id.into(), epoch, membership_root, nonce, kind };
    let commitment = batch_commitment(&header, &entries);
    let valid = batch_is_valid(&members, &entries, &sender, message_count);

    commit(&group_id);
    commit(&epoch);
    commit(&membership_root.0);
    commit(&commitment.0);
    commit(&valid);
}

fn read_fixed<const N: usize>() -> [u8; N] {
    // Ziren's serde deserializes fixed arrays as length-prefixed sequences, and
    // the host writes them as byte vectors. Read a Vec and check the length.
    let bytes = read::<Vec<u8>>();
    assert_eq!(bytes.len(), N);
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    out
}

fn read_member() -> Member {
    let account = read_fixed::<20>();
    let kind_id = read_fixed::<32>();
    let key_len = read::<u64>() as usize;
    let mut pubkey = Vec::with_capacity(key_len);
    for _ in 0..key_len { pubkey.push(read::<u8>()); }
    Member { account: account.into(), kind_id: kind_id.into(), pubkey: pubkey.into() }
}

fn read_members() -> Vec<Member> {
    let count = read::<u64>() as usize;
    (0..count).map(|_| read_member()).collect()
}

fn read_entries() -> Vec<SealedEntry> {
    let count = read::<u64>() as usize;
    (0..count).map(|_| SealedEntry {
        message_index: read::<u64>(),
        key_hash: read_fixed::<32>().into(),
        account: read_fixed::<20>().into(),
        ciphertext: read_bytes().into(),
    }).collect()
}

fn read_bytes() -> Vec<u8> {
    let len = read::<u64>() as usize;
    (0..len).map(|_| read::<u8>()).collect()
}
