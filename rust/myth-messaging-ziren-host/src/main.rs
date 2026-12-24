use myth_messaging::{batch_is_valid, member_key_hash, Member, SealedEntry};
use zkm_sdk::{include_elf, ProverClient, ZKMStdin};

const ELF: &[u8] = include_elf!("myth-messaging-ziren-guest");

fn member(byte: u8) -> Member {
    Member {
        account: [byte; 20].into(),
        kind_id: [byte; 32].into(),
        pubkey: vec![byte; 32].into(),
    }
}

fn write_member(stdin: &mut ZKMStdin, member: &Member) {
    stdin.write(&member.account.0.to_vec());
    stdin.write(&member.kind_id.0.to_vec());
    stdin.write(&(member.pubkey.len() as u64));
    for byte in member.pubkey.iter() { stdin.write(byte); }
}

fn main() {
    let sender = member(1);
    let peer = member(2);
    let members = vec![sender.clone(), peer.clone()];
    let entries: Vec<SealedEntry> = members.iter().map(|m| SealedEntry {
        message_index: 0,
        key_hash: member_key_hash(m),
        account: m.account,
        ciphertext: vec![1, 2, 3].into(),
    }).collect();
    assert!(batch_is_valid(&members, &entries, &sender, 1));

    let mut stdin = ZKMStdin::new();
    stdin.write(&(members.len() as u64));
    for member in &members { write_member(&mut stdin, member); }
    stdin.write(&(entries.len() as u64));
    for entry in &entries {
        stdin.write(&entry.message_index);
        stdin.write(&entry.key_hash.0.to_vec());
        stdin.write(&entry.account.0.to_vec());
        stdin.write(&(entry.ciphertext.len() as u64));
        for byte in entry.ciphertext.iter() { stdin.write(byte); }
    }
    write_member(&mut stdin, &sender);
    stdin.write(&[0u8; 32]); // group id
    stdin.write(&0u64); // epoch
    stdin.write(&0u64); // nonce
    stdin.write(&0u8); // message kind
    stdin.write(&1u64); // one application message

    let client = ProverClient::new();
    let (_public_values, report) = client.execute(ELF, &stdin).run().expect("guest execution");
    println!("K-1 guest executed: {} instructions", report.total_instruction_count());

    if std::env::var_os("ZIREN_PROVE").is_some() {
        let (pk, vk) = client.setup(ELF);
        let proof = client.prove(&pk, stdin).run().expect("K-1 proof");
        client.verify(&proof, &vk).expect("native K-1 verification");
        println!("K-1 proof generated and verified");
    } else {
        println!("Set ZIREN_PROVE=1 to generate and verify a proof (heavy).");
    }
}
