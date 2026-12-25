use alloy::{
    network::{EthereumWallet, TransactionBuilder},
    primitives::{Address, Bytes, B256},
    providers::{ext::AnvilApi as _, Provider, ProviderBuilder},
    rpc::types::TransactionRequest,
    signers::local::PrivateKeySigner,
};
use myth_messaging::{
    cipher::MlKemCipher, groupkey::derive_group_key, member_key_hash, BatchHeader, Member,
    SealedEntry,
};
use myth_messaging_ethereum::{
    fetch_receipt_batch,
    rpc::{AlloyReceiptProvider, GroupRegistryClient},
    store::{FileStore, MemoryStore},
    transport::OnChainTransport,
    verify_batch,
};
use serde_json::Value;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_full_batch_recovers_and_opens_from_anvil() {
    if std::env::var_os("ANVIL_TEST").is_none() {
        eprintln!("set ANVIL_TEST=1 after forge build to run the on-chain integration test");
        return;
    }
    let anvil = alloy_node_bindings::Anvil::new().spawn();
    let signer: PrivateKeySigner = anvil.keys()[0].clone().into();
    let wallet = EthereumWallet::from(signer.clone());
    let provider = ProviderBuilder::new()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url());
    let artifact: Value = serde_json::from_str(include_str!(
        "../../../out/GroupRegistry.sol/GroupRegistry.json"
    ))
    .unwrap();
    let bytecode = Bytes::from(
        alloy::primitives::hex::decode(artifact["bytecode"]["object"].as_str().unwrap()).unwrap(),
    );
    let receipt = provider
        .send_transaction(TransactionRequest::default().with_deploy_code(bytecode))
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    let registry = receipt.contract_address.unwrap();

    let client = GroupRegistryClient::new(provider.clone(), registry);
    let group_id = B256::from([7; 32]);
    let members = [
        member(1, signer.address()),
        member(2, Address::from([3; 20])),
    ];
    let member_keys = [1u8, 2u8];
    client
        .create_group(
            group_id,
            &members,
            derive_group_key(group_id, 0, B256::from([4; 32])),
        )
        .await
        .unwrap();
    let cipher = MlKemCipher::new(members.iter().zip(member_keys).map(|(member, key)| {
        (
            member_key_hash(member),
            Bytes::from(alloy::primitives::hex::decode(vector_secret(key)).unwrap()),
        )
    }));
    let plaintext = b"native receipt-only message";
    let entries: Vec<_> = members
        .iter()
        .map(|member| SealedEntry {
            message_index: 0,
            key_hash: member_key_hash(member),
            account: member.account,
            ciphertext: cipher.seal(member, plaintext).unwrap(),
        })
        .collect();
    let batch = myth_messaging_ethereum::WireBatch {
        header: BatchHeader {
            group_id,
            epoch: 0,
            membership_root: myth_messaging::membership_root(&members),
            nonce: 0,
            kind: 0,
        },
        entries,
        transaction_hash: None,
    };
    client
        .commit_full_batch(&batch, members[0].account, member_key_hash(&members[0]))
        .await
        .unwrap();

    // A new read-only client has no shared writer store or posted batch cache.
    let reader = AlloyReceiptProvider::new(provider);
    let recovered = fetch_receipt_batch(&reader, registry, group_id, 0)
        .await
        .unwrap();
    let commitment = client.commitment(group_id, 0).await.unwrap();
    verify_batch(&recovered, commitment).unwrap();
    assert_eq!(
        cipher.open(&recovered.entries[0].ciphertext).unwrap(),
        plaintext
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_transports_exchange_messages_and_rotate_membership() {
    if std::env::var_os("ANVIL_TEST").is_none() {
        return;
    }
    let anvil = alloy_node_bindings::Anvil::new().spawn();
    let signers: Vec<PrivateKeySigner> = anvil
        .keys()
        .iter()
        .take(2)
        .map(|key| key.clone().into())
        .collect();
    let provider = ProviderBuilder::new()
        .wallet(EthereumWallet::from(signers[0].clone()))
        .connect_http(anvil.endpoint_url());
    let artifact: Value = serde_json::from_str(include_str!(
        "../../../out/GroupRegistry.sol/GroupRegistry.json"
    ))
    .unwrap();
    let bytecode = Bytes::from(
        alloy::primitives::hex::decode(artifact["bytecode"]["object"].as_str().unwrap()).unwrap(),
    );
    provider.anvil_set_auto_mine(true).await.unwrap();
    let registry = provider
        .send_transaction(TransactionRequest::default().with_deploy_code(bytecode))
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap()
        .contract_address
        .unwrap();
    let group = B256::from([8; 32]);
    let first_member = member(1, signers[0].address());
    let second_member = member(2, signers[1].address());
    let members = vec![first_member.clone(), second_member.clone()];
    let mut first = OnChainTransport::new(
        GroupRegistryClient::new(provider.clone(), registry),
        MemoryStore::default(),
        first_member,
    );
    first
        .register_secret(
            member_key_hash(&members[0]),
            Bytes::from(alloy::primitives::hex::decode(vector_secret(1)).unwrap()),
        )
        .unwrap();
    first
        .create(group, &members, B256::from([5; 32]))
        .await
        .unwrap();
    first.send(group, b"hello from native Rust").await.unwrap();

    let second_provider = ProviderBuilder::new()
        .wallet(EthereumWallet::from(signers[1].clone()))
        .connect_http(anvil.endpoint_url());
    let mut second = OnChainTransport::new(
        GroupRegistryClient::new(second_provider, registry),
        MemoryStore::default(),
        second_member,
    );
    second
        .register_secret(
            member_key_hash(&members[1]),
            Bytes::from(alloy::primitives::hex::decode(vector_secret(2)).unwrap()),
        )
        .unwrap();
    assert_eq!(
        second.receive(group).await.unwrap(),
        vec![b"hello from native Rust".to_vec()]
    );
    assert!(
        second.collect_group_key(group, 0).await.is_err(),
        "seed is local to the creator"
    );

    first.remove_member(group, &members[1]).await.unwrap();
    assert!(
        second.collect_group_key(group, 1).await.is_err(),
        "removed member has no epoch-one key"
    );
    assert!(second.send(group, b"unauthorized").await.is_err());
    assert_eq!(
        second.describe(group).await.unwrap().members,
        vec![members[0].clone()]
    );

    let directory = tempfile::tempdir().unwrap();
    let state_path = directory.path().join("member.json");
    let store = FileStore::open(&state_path).unwrap();
    let mut persistent = OnChainTransport::new(
        GroupRegistryClient::new(provider.clone(), registry),
        store,
        members[0].clone(),
    );
    persistent
        .register_secret(
            member_key_hash(&members[0]),
            Bytes::from(alloy::primitives::hex::decode(vector_secret(1)).unwrap()),
        )
        .unwrap();
    drop(persistent);
    let mut restored = OnChainTransport::new(
        GroupRegistryClient::new(provider.clone(), registry),
        FileStore::open(&state_path).unwrap(),
        members[0].clone(),
    );
    restored
        .register_secret(
            member_key_hash(&members[0]),
            Bytes::from(alloy::primitives::hex::decode(vector_secret(1)).unwrap()),
        )
        .unwrap();
    restored.send(group, b"after restart").await.unwrap();
    assert_eq!(
        restored.receive(group).await.unwrap(),
        vec![
            b"hello from native Rust".to_vec(),
            b"after restart".to_vec()
        ]
    );
}

fn member(byte: u8, account: Address) -> Member {
    Member {
        account,
        kind_id: MlKemCipher::kind_id(),
        pubkey: Bytes::from(alloy::primitives::hex::decode(vector_key(byte)).unwrap()),
    }
}

fn vector_key(byte: u8) -> &'static str {
    match byte {
        1 => include_str!("vector-a-public.txt"),
        2 => include_str!("vector-b-public.txt"),
        _ => unreachable!(),
    }
}

fn vector_secret(byte: u8) -> &'static str {
    match byte {
        1 => include_str!("vector-a-secret.txt"),
        2 => include_str!("vector-b-secret.txt"),
        _ => unreachable!(),
    }
}
