//! Alloy-backed receipt reads and GroupRegistry transactions.

use alloy::{
    consensus::Transaction as _,
    network::EthereumWallet,
    primitives::{keccak256, Address, Bytes, B256, U256},
    providers::{Provider, ProviderBuilder},
    rpc::types::{BlockNumberOrTag, Filter, TransactionRequest},
    signers::local::PrivateKeySigner,
    sol,
    sol_types::{SolCall, SolValue},
};
use async_trait::async_trait;
use myth_messaging::{full_batch_calldata, groupkey, Member};

use crate::{BatchLog, ReceiptLogProvider, TransportError, WireBatch};

sol! {
    struct MemberRecord {
        address account;
        bytes32 kindId;
        bytes pubkey;
    }
    struct Group {
        bytes32 membershipRoot;
        uint64 epoch;
        uint64 batchCount;
        bytes32 groupKeyCommitment;
        bool exists;
    }
    struct BatchCommit {
        bytes32 groupId;
        bytes32 commitment;
        bytes32 membershipRoot;
        uint64 epoch;
        uint64 nonce;
        address author;
        address writer;
    }
    function createGroup(bytes32 groupId, bytes32 membershipRoot, MemberRecord[] members, bytes32 groupKeyCommitment);
    function setMembership(bytes32 groupId, uint64 expectedEpoch, bytes32 membershipRoot, MemberRecord[] members, bytes32 callerKeyHash, bytes32 newGroupKeyCommitment);
    function rotateGroupKey(bytes32 groupId, uint64 expectedEpoch, bytes32 newGroupKeyCommitment, bytes32 callerKeyHash) returns (uint64);
    function groupOf(bytes32 groupId) view returns (Group);
    function groupKeyOf(bytes32 groupId) view returns (bytes32, uint64);
    function membersOf(bytes32 groupId) view returns (MemberRecord[]);
    function commitOf(bytes32 groupId, uint64 nonce) view returns (BatchCommit);
}

#[derive(Clone)]
pub struct AlloyReceiptProvider<P> {
    provider: P,
}

impl<P> AlloyReceiptProvider<P> {
    pub fn new(provider: P) -> Self {
        Self { provider }
    }

    pub fn into_inner(self) -> P {
        self.provider
    }
}

#[async_trait]
impl<P> ReceiptLogProvider for AlloyReceiptProvider<P>
where
    P: Provider + Send + Sync,
{
    async fn batch_logs(
        &self,
        registry: Address,
        group_id: B256,
        nonce: u64,
    ) -> Result<Vec<BatchLog>, TransportError> {
        let event = keccak256(b"BatchCommitted(bytes32,uint64,uint64,bytes32,address,bytes32)");
        let latest = self
            .provider
            .get_block_number()
            .await
            .map_err(|error| TransportError::Rpc(error.to_string()))?;
        let filter = Filter::new()
            .from_block(BlockNumberOrTag::Number(0))
            .to_block(BlockNumberOrTag::Number(latest))
            .address(registry)
            .event_signature(event)
            .topic1(group_id)
            .topic3(B256::from(U256::from(nonce)));
        let logs = self
            .provider
            .get_logs(&filter)
            .await
            .map_err(|error| TransportError::Rpc(error.to_string()))?;
        Ok(logs
            .into_iter()
            .filter_map(|log| {
                Some(BatchLog {
                    transaction_hash: log.transaction_hash?,
                    block_number: log.block_number,
                    removed: log.removed,
                })
            })
            .collect())
    }

    async fn transaction_input(&self, hash: B256) -> Result<Option<Bytes>, TransportError> {
        let transaction = self
            .provider
            .get_transaction_by_hash(hash)
            .await
            .map_err(|error| TransportError::Rpc(error.to_string()))?;
        Ok(transaction.map(|transaction| transaction.inner.into_inner().input().clone()))
    }
}

pub fn http_provider(url: &str) -> Result<impl Provider, TransportError> {
    let url = url
        .parse()
        .map_err(|error| TransportError::Rpc(format!("invalid RPC URL: {error}")))?;
    Ok(ProviderBuilder::new().connect_http(url))
}

pub fn wallet_provider(
    url: &str,
    signer: PrivateKeySigner,
) -> Result<(impl Provider, EthereumWallet), TransportError> {
    let url = url
        .parse()
        .map_err(|error| TransportError::Rpc(format!("invalid RPC URL: {error}")))?;
    let wallet = EthereumWallet::from(signer);
    Ok((
        ProviderBuilder::new()
            .wallet(wallet.clone())
            .connect_http(url),
        wallet,
    ))
}

/// Thin typed GroupRegistry client. Full batches are the only publication route.
pub struct GroupRegistryClient<P> {
    provider: P,
    registry: Address,
    confirmations: u64,
}

impl<P> GroupRegistryClient<P>
where
    P: Provider,
{
    pub fn new(provider: P, registry: Address) -> Self {
        Self {
            provider,
            registry,
            confirmations: 1,
        }
    }

    pub fn with_confirmations(mut self, confirmations: u64) -> Self {
        self.confirmations = confirmations.max(1);
        self
    }

    pub fn address(&self) -> Address {
        self.registry
    }

    pub fn receipt_provider(&self) -> AlloyReceiptProvider<&P> {
        AlloyReceiptProvider::new(&self.provider)
    }

    pub async fn group(&self, group_id: B256) -> Result<Group, TransportError> {
        let data = groupOfCall { groupId: group_id }.abi_encode();
        let result = self.call(data).await?;
        Group::abi_decode(&result).map_err(|error| TransportError::Rpc(error.to_string()))
    }

    pub async fn members(&self, group_id: B256) -> Result<Vec<Member>, TransportError> {
        let data = membersOfCall { groupId: group_id }.abi_encode();
        let result = self.call(data).await?;
        let records = <Vec<MemberRecord>>::abi_decode(&result)
            .map_err(|error| TransportError::Rpc(error.to_string()))?;
        Ok(records
            .into_iter()
            .map(|record| Member {
                account: record.account,
                kind_id: record.kindId,
                pubkey: record.pubkey,
            })
            .collect())
    }

    /// The send-time registry key view for one account inside one group: the
    /// native registry carries each member's kind and pubkey in the member set,
    /// so the record itself is the current registry key.
    pub async fn members_of_account(
        &self,
        group_id: B256,
        account: Address,
    ) -> Result<Vec<Member>, TransportError> {
        Ok(self
            .members(group_id)
            .await?
            .into_iter()
            .filter(|member| member.account == account)
            .collect())
    }

    pub async fn commitment(&self, group_id: B256, nonce: u64) -> Result<B256, TransportError> {
        let data = commitOfCall {
            groupId: group_id,
            nonce,
        }
        .abi_encode();
        let result = self.call(data).await?;
        let commit = BatchCommit::abi_decode(&result)
            .map_err(|error| TransportError::Rpc(error.to_string()))?;
        Ok(commit.commitment)
    }

    pub async fn group_key(&self, group_id: B256) -> Result<(B256, u64), TransportError> {
        let data = groupKeyOfCall { groupId: group_id }.abi_encode();
        let result = self.call(data).await?;
        <(B256, u64)>::abi_decode(&result).map_err(|error| TransportError::Rpc(error.to_string()))
    }

    async fn call(&self, data: Vec<u8>) -> Result<Bytes, TransportError> {
        let request = TransactionRequest::default()
            .to(self.registry)
            .input(data.into());
        self.provider
            .call(request)
            .await
            .map_err(|error| TransportError::Rpc(error.to_string()))
    }

    pub async fn create_group(
        &self,
        group_id: B256,
        members: &[Member],
        group_key: B256,
    ) -> Result<B256, TransportError> {
        let records = records(members);
        let data = createGroupCall {
            groupId: group_id,
            membershipRoot: myth_messaging::membership_root(members),
            members: records,
            groupKeyCommitment: groupkey::group_key_commitment(group_key),
        }
        .abi_encode();
        self.submit(data).await
    }

    pub async fn set_membership(
        &self,
        group_id: B256,
        expected_epoch: u64,
        members: &[Member],
        caller_key_hash: B256,
        group_key: B256,
    ) -> Result<B256, TransportError> {
        let data = setMembershipCall {
            groupId: group_id,
            expectedEpoch: expected_epoch,
            membershipRoot: myth_messaging::membership_root(members),
            members: records(members),
            callerKeyHash: caller_key_hash,
            newGroupKeyCommitment: groupkey::group_key_commitment(group_key),
        }
        .abi_encode();
        self.submit(data).await
    }

    pub async fn rotate_group_key(
        &self,
        group_id: B256,
        expected_epoch: u64,
        group_key: B256,
        caller_key_hash: B256,
    ) -> Result<B256, TransportError> {
        let data = rotateGroupKeyCall {
            groupId: group_id,
            expectedEpoch: expected_epoch,
            newGroupKeyCommitment: groupkey::group_key_commitment(group_key),
            callerKeyHash: caller_key_hash,
        }
        .abi_encode();
        self.submit(data).await
    }

    pub async fn commit_full_batch(
        &self,
        batch: &WireBatch,
        author: Address,
        caller_key_hash: B256,
    ) -> Result<B256, TransportError> {
        self.submit(full_batch_calldata(
            &batch.header,
            &batch.entries,
            author,
            caller_key_hash,
        ))
        .await
    }

    /// Submit data for a caller-controlled confirmation loop.
    pub async fn submit_pending(
        &self,
        data: Vec<u8>,
    ) -> Result<alloy::providers::PendingTransactionBuilder<alloy::network::Ethereum>, TransportError>
    {
        let request = TransactionRequest::default()
            .to(self.registry)
            .input(data.into());
        self.provider
            .send_transaction(request)
            .await
            .map_err(|error| TransportError::Rpc(error.to_string()))
    }

    async fn submit(&self, data: Vec<u8>) -> Result<B256, TransportError> {
        let pending = self.submit_pending(data).await?;
        let receipt = pending
            .with_required_confirmations(self.confirmations)
            .get_receipt()
            .await
            .map_err(|error| TransportError::Rpc(error.to_string()))?;
        if !receipt.status() {
            return Err(TransportError::Rpc("transaction reverted".to_owned()));
        }
        Ok(receipt.transaction_hash)
    }
}

fn records(members: &[Member]) -> Vec<MemberRecord> {
    let mut members = members.to_vec();
    members.sort_by(|a, b| {
        a.account
            .cmp(&b.account)
            .then(a.kind_id.cmp(&b.kind_id))
            .then(a.pubkey.cmp(&b.pubkey))
    });
    members
        .into_iter()
        .map(|member| MemberRecord {
            account: member.account,
            kindId: member.kind_id,
            pubkey: member.pubkey,
        })
        .collect()
}
