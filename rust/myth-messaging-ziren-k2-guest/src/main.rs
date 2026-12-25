//! K-2: sender-anonymous membership and batch authorship.
//!
//! The sender account, key material, complete member list and sender index
//! are private. Only the same K-1 public statement is committed.
#![no_std]
#![no_main]
zkm_zkvm::entrypoint!(main);
extern crate alloc;
use alloc::vec::Vec;
use myth_messaging::{batch_commitment, batch_is_valid, membership_root, BatchHeader, Member, SealedEntry};
use zkm_zkvm::io::{commit, read};

pub fn main() {
    let members = read_members();
    let sender_index = read::<u64>() as usize;
    let entries = read_entries();
    let group_id = <[u8; 32]>::try_from(read::<Vec<u8>>()).unwrap();
    let epoch = read::<u64>();
    let nonce = read::<u64>();
    let kind = read::<u8>();
    let message_count = read::<u64>() as usize;

    let root = membership_root(&members);
    let header = BatchHeader { group_id: group_id.into(), epoch, membership_root: root, nonce, kind };
    let commitment = batch_commitment(&header, &entries);
    let valid = sender_index < members.len()
        && batch_is_valid(&members, &entries, &members[sender_index], message_count);
    commit(&group_id);
    commit(&epoch);
    commit(&root.0);
    commit(&commitment.0);
    commit(&valid);
}

fn read_member() -> Member {
    let account = read::<Vec<u8>>();
    let kind_id = read::<Vec<u8>>();
    assert_eq!(account.len(), 20);
    assert_eq!(kind_id.len(), 32);
    let key_len = read::<u64>() as usize;
    let mut pubkey = Vec::with_capacity(key_len);
    for _ in 0..key_len { pubkey.push(read::<u8>()); }
    Member { account: <[u8; 20]>::try_from(account).unwrap().into(), kind_id: <[u8; 32]>::try_from(kind_id).unwrap().into(), pubkey: pubkey.into() }
}
fn read_members() -> Vec<Member> {
    let count = read::<u64>() as usize;
    (0..count).map(|_| read_member()).collect()
}
fn read_entries() -> Vec<SealedEntry> {
    let count = read::<u64>() as usize;
    (0..count).map(|_| SealedEntry {
        message_index: read::<u64>(), key_hash: <[u8; 32]>::try_from(read::<Vec<u8>>()).unwrap().into(),
        account: <[u8; 20]>::try_from(read::<Vec<u8>>()).unwrap().into(), ciphertext: read_bytes().into(),
    }).collect()
}
fn read_bytes() -> Vec<u8> {
    let len = read::<u64>() as usize;
    (0..len).map(|_| read::<u8>()).collect()
}
