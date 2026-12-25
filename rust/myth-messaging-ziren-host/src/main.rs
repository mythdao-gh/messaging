use myth_messaging::{batch_is_valid, member_key_hash, Member, SealedEntry};
use zkm_sdk::{include_elf, ProverClient, ZKMStdin};

const ELF: &[u8] = include_elf!("myth-messaging-ziren-guest");
const K2_ELF: &[u8] = include_elf!("myth-messaging-ziren-k2-guest");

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
    stdin.write(&[0u8; 32].to_vec()); // group id (Vec: the guest reads length-prefixed)
    stdin.write(&0u64); // epoch
    stdin.write(&0u64); // nonce
    stdin.write(&0u8); // message kind
    stdin.write(&1u64); // one application message

    let client = ProverClient::new();
    if std::env::var_os("ZIREN_K2").is_some() {
        let mut k2_stdin = ZKMStdin::new();
        k2_stdin.write(&(members.len() as u64));
        for member in &members { write_member(&mut k2_stdin, member); }
        k2_stdin.write(&0u64); // sender index is private
        k2_stdin.write(&(entries.len() as u64));
        for entry in &entries {
            k2_stdin.write(&entry.message_index);
            k2_stdin.write(&entry.key_hash.0.to_vec());
            k2_stdin.write(&entry.account.0.to_vec());
            k2_stdin.write(&(entry.ciphertext.len() as u64));
            for byte in entry.ciphertext.iter() { k2_stdin.write(byte); }
        }
        k2_stdin.write(&[0u8; 32].to_vec());
        k2_stdin.write(&0u64);
        k2_stdin.write(&0u64);
        k2_stdin.write(&0u8);
        k2_stdin.write(&1u64);
        let (mut values, report) = client.execute(K2_ELF, &k2_stdin).run().expect("K-2 guest execution");
        let group = values.read::<[u8; 32]>();
        let epoch = values.read::<u64>();
        let root = values.read::<[u8; 32]>();
        let commitment = values.read::<[u8; 32]>();
        let valid = values.read::<bool>();
        assert!(valid, "K-2 rejected the valid witness");
        assert_eq!(epoch, 0);
        assert_eq!(root, myth_messaging::membership_root(&members).0);
        let raw = values.raw();
        assert!(!raw.contains(&hex::encode(sender.account.as_slice())));
        println!("K-2 sender-anonymous guest executed: {} instructions; group {:x?}, commitment {:x?}", report.total_instruction_count(), group, commitment);
        if std::env::var_os("ZIREN_PROVE").is_some() {
            let (pk, vk) = client.setup(K2_ELF);
            let proof = client.prove(&pk, k2_stdin).run().expect("K-2 proof");
            client.verify(&proof, &vk).expect("native K-2 verification");
            println!("K-2 proof generated and verified");
        }
        return;
    }
    let (mut public_values, report) = client.execute(ELF, &stdin).run().expect("guest execution");
    let group = public_values.read::<[u8; 32]>();
    let epoch = public_values.read::<u64>();
    let root = public_values.read::<[u8; 32]>();
    let commitment = public_values.read::<[u8; 32]>();
    let valid = public_values.read::<bool>();
    assert!(valid, "K-1 guest rejected the valid witness");
    assert_eq!(epoch, 0);
    assert_eq!(root, myth_messaging::membership_root(&members).0);
    assert_eq!(commitment, myth_messaging::batch_commitment(
        &myth_messaging::BatchHeader { group_id: [0u8;32].into(), epoch: 0,
            membership_root: myth_messaging::membership_root(&members), nonce: 0, kind: 0 },
        &entries).0);
    let _ = (group, commitment);
    println!("K-1 guest executed: {} instructions; statement valid, roots match", report.total_instruction_count());

    if std::env::var_os("ZIREN_PROVE").is_some() {
        let (pk, vk) = client.setup(ELF);
        let proof = client.prove(&pk, stdin).compressed().run().expect("K-1 compressed proof");
        client.verify(&proof, &vk).expect("native K-1 verification");
        println!("K-1 proof generated and verified");
        if let Some(out) = std::env::var_os("ZIREN_EXPORT_DIR") {
            let out = std::path::PathBuf::from(out);
            std::fs::create_dir_all(&out).expect("export directory");
            proof.save(out.join("proof.bin")).expect("save compressed proof");
            std::fs::write(out.join("public_values.bin"), bincode::serialize(&proof.public_values).expect("serialize public values"))
                .expect("save public values");
            println!("exported compressed proof and public values to {}", out.display());
        }
    } else {
        println!("Set ZIREN_PROVE=1 to generate and verify a proof (heavy).");
    }
}
