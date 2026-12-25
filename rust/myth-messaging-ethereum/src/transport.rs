//! Native on-chain group messaging with full-batch history and sender-shaped keys.

use std::collections::BTreeMap;

use alloy::primitives::{Address, Bytes, B256};
use myth_messaging::{
    cipher::{FrodoKemCipher, KemCipher},
    groupkey::{derive_group_key, group_key_commitment},
    member_key_hash, BatchHeader, Member, SealedEntry,
};

use crate::{
    fetch_receipt_batch, rpc::GroupRegistryClient, store::MemoryStore, verify_batch,
    TransportError, WireBatch,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupDescriptor {
    pub id: B256,
    pub members: Vec<Member>,
    pub epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupState {
    pub descriptor: GroupDescriptor,
    pub recipient_keys: Vec<(Address, B256)>,
}

/// Storage needed by the native transport. Secret material never goes to the registry.
pub trait MessagingStore {
    fn put_secret(&self, key_hash: B256, secret: Bytes) -> Result<(), TransportError>;
    fn secret(&self, key_hash: B256) -> Option<Bytes>;
    fn put_group_seed(&self, group: B256, epoch: u64, seed: B256) -> Result<(), TransportError>;
    fn group_seed(&self, group: B256, epoch: u64) -> Option<B256>;
    fn put_batch(&self, group: B256, nonce: u64, batch: WireBatch) -> Result<(), TransportError>;
    fn batch(&self, group: B256, nonce: u64) -> Option<WireBatch>;
    fn set_cursor(&self, group: B256, nonce: u64) -> Result<(), TransportError>;
    fn cursor(&self, group: B256) -> u64;
}

impl MessagingStore for crate::store::FileStore {
    fn put_secret(&self, key_hash: B256, secret: Bytes) -> Result<(), TransportError> {
        crate::store::FileStore::put_secret(self, key_hash, secret)
    }
    fn secret(&self, key_hash: B256) -> Option<Bytes> {
        self.secret(key_hash)
    }
    fn put_group_seed(&self, group: B256, epoch: u64, seed: B256) -> Result<(), TransportError> {
        crate::store::FileStore::put_group_seed(self, group, epoch, seed)
    }
    fn group_seed(&self, group: B256, epoch: u64) -> Option<B256> {
        self.group_seed(group, epoch)
    }
    fn put_batch(&self, group: B256, nonce: u64, batch: WireBatch) -> Result<(), TransportError> {
        crate::store::FileStore::put_batch(self, group, nonce, batch)
    }
    fn batch(&self, group: B256, nonce: u64) -> Option<WireBatch> {
        self.batch(group, nonce)
    }
    fn set_cursor(&self, group: B256, nonce: u64) -> Result<(), TransportError> {
        crate::store::FileStore::set_cursor(self, group, nonce)
    }
    fn cursor(&self, group: B256) -> u64 {
        self.cursor(group)
    }
}

impl MessagingStore for MemoryStore {
    fn put_secret(&self, key_hash: B256, secret: Bytes) -> Result<(), TransportError> {
        MemoryStore::put_secret(self, key_hash, secret);
        Ok(())
    }
    fn secret(&self, key_hash: B256) -> Option<Bytes> {
        self.secret(key_hash)
    }
    fn put_group_seed(&self, group: B256, epoch: u64, seed: B256) -> Result<(), TransportError> {
        MemoryStore::put_group_seed(self, group, epoch, seed);
        Ok(())
    }
    fn group_seed(&self, group: B256, epoch: u64) -> Option<B256> {
        self.group_seed(group, epoch)
    }
    fn put_batch(&self, group: B256, nonce: u64, batch: WireBatch) -> Result<(), TransportError> {
        MemoryStore::put_batch(self, group, nonce, batch);
        Ok(())
    }
    fn batch(&self, group: B256, nonce: u64) -> Option<WireBatch> {
        self.batch(group, nonce)
    }
    fn set_cursor(&self, group: B256, nonce: u64) -> Result<(), TransportError> {
        MemoryStore::set_cursor(self, group, nonce);
        Ok(())
    }
    fn cursor(&self, group: B256) -> u64 {
        self.cursor(group)
    }
}

pub struct OnChainTransport<P, S> {
    registry: GroupRegistryClient<P>,
    store: S,
    me: Member,
    cipher: KemCipher,
    keys: Option<std::sync::Arc<dyn KeyRegistryReader>>,
}

/// Resolves a member account to its current registry key material at send time
/// (plan §3.2a). The member set stores key *hashes*; a key may be revoked or
/// superseded since the set was written, so senders re-read the registry and
/// refuse the batch when any member's key is unusable.
#[async_trait::async_trait]
pub trait KeyRegistryReader: Send + Sync {
    /// The member's current keys inside `group`, newest-first. Empty when none.
    async fn recipient_keys(
        &self,
        group: B256,
        account: Address,
    ) -> Result<Vec<Member>, TransportError>;
}

#[async_trait::async_trait]
impl<P: alloy::providers::Provider> KeyRegistryReader for GroupRegistryClient<P> {
    async fn recipient_keys(
        &self,
        group: B256,
        account: Address,
    ) -> Result<Vec<Member>, TransportError> {
        // The native GroupRegistry stores each member's kind and pubkey directly,
        // so the member record IS the newest registry key view.
        self.members_of_account(group, account).await
    }
}

impl<P: alloy::providers::Provider, S: MessagingStore> OnChainTransport<P, S> {
    pub fn new(registry: GroupRegistryClient<P>, store: S, me: Member) -> Self {
        let cipher = KemCipher::new([]);
        Self {
            registry,
            store,
            me,
            cipher,
            keys: None,
        }
    }

    pub fn with_cipher(mut self, cipher: KemCipher) -> Self {
        self.cipher = cipher;
        self
    }

    /// Resolve recipient keys through `reader` at send time. Without a reader,
    /// the transport falls back to the member set's captured key material.
    pub fn with_key_registry(mut self, reader: std::sync::Arc<dyn KeyRegistryReader>) -> Self {
        self.keys = Some(reader);
        self
    }

    /// The registry used for send-time key resolution, if any.
    pub fn key_registry(&self) -> Option<&std::sync::Arc<dyn KeyRegistryReader>> {
        self.keys.as_ref()
    }

    pub fn me(&self) -> &Member {
        &self.me
    }

    pub fn register_secret(&mut self, key_hash: B256, secret: Bytes) -> Result<(), TransportError> {
        self.store.put_secret(key_hash, secret.clone())?;
        self.cipher.insert_secret_key(key_hash, secret);
        Ok(())
    }

    pub async fn create(
        &self,
        group: B256,
        members: &[Member],
        seed: B256,
    ) -> Result<GroupState, TransportError> {
        let key = derive_group_key(group, 0, seed);
        self.store.put_group_seed(group, 0, seed)?;
        self.registry.create_group(group, members, key).await?;
        Ok(state(group, members.to_vec(), 0))
    }

    pub async fn add_member(
        &self,
        group: B256,
        member: &Member,
    ) -> Result<GroupState, TransportError> {
        let mut members = self.registry.members(group).await?;
        if !members
            .iter()
            .any(|current| current.account == member.account && current.kind_id == member.kind_id)
        {
            members.push(member.clone());
        }
        self.set_membership(group, members).await
    }

    pub async fn remove_member(
        &self,
        group: B256,
        member: &Member,
    ) -> Result<GroupState, TransportError> {
        let members = self.registry.members(group).await?;
        let remaining: Vec<_> = members
            .iter()
            .filter(|current| {
                current.account != member.account || current.kind_id != member.kind_id
            })
            .cloned()
            .collect();
        if remaining.len() == members.len() {
            return Err(TransportError::NotMember(member.account));
        }
        self.set_membership(group, remaining).await
    }

    async fn set_membership(
        &self,
        group: B256,
        members: Vec<Member>,
    ) -> Result<GroupState, TransportError> {
        let current = self.registry.group(group).await?;
        let next_epoch = current
            .epoch
            .checked_add(1)
            .ok_or(TransportError::EpochOverflow)?;
        let seed = B256::from(rand::random::<[u8; 32]>());
        let key = derive_group_key(group, next_epoch, seed);
        self.store.put_group_seed(group, next_epoch, seed)?;
        self.registry
            .set_membership(
                group,
                current.epoch,
                &members,
                member_key_hash(&self.me),
                key,
            )
            .await?;
        self.seal_batch(group, next_epoch, 1, &[key.as_slice().to_vec()])
            .await?;
        Ok(state(group, members, next_epoch))
    }

    pub async fn rotate_group_key(&self, group: B256) -> Result<GroupState, TransportError> {
        let current = self.registry.group(group).await?;
        let next_epoch = current
            .epoch
            .checked_add(1)
            .ok_or(TransportError::EpochOverflow)?;
        let seed = B256::from(rand::random::<[u8; 32]>());
        let key = derive_group_key(group, next_epoch, seed);
        self.store.put_group_seed(group, next_epoch, seed)?;
        self.registry
            .rotate_group_key(group, current.epoch, key, member_key_hash(&self.me))
            .await?;
        self.seal_batch(group, next_epoch, 1, &[key.as_slice().to_vec()])
            .await?;
        self.describe(group)
            .await
            .map(|descriptor| state(group, descriptor.members, next_epoch))
    }

    pub async fn collect_group_key(&self, group: B256, epoch: u64) -> Result<B256, TransportError> {
        if let Some(seed) = self.store.group_seed(group, epoch) {
            return Ok(derive_group_key(group, epoch, seed));
        }
        let current = self.registry.group(group).await?;
        for nonce in 0..current.batchCount {
            let batch = self.fetch(group, nonce).await?;
            if batch.header.epoch != epoch || batch.header.kind != 1 {
                continue;
            }
            for entry in &batch.entries {
                if entry.key_hash != member_key_hash(&self.me) {
                    continue;
                }
                if let Ok(plaintext) = self.cipher.open(&entry.ciphertext) {
                    if plaintext.len() == 32 {
                        let key = B256::from_slice(&plaintext);
                        let (_, chain_epoch) = self.registry.group_key(group).await?;
                        if chain_epoch == epoch
                            && group_key_commitment(key) == current.groupKeyCommitment
                        {
                            return Ok(key);
                        }
                    }
                }
            }
        }
        Err(TransportError::MissingGroupKey { group, epoch })
    }

    pub async fn send(&self, group: B256, plaintext: &[u8]) -> Result<B256, TransportError> {
        self.send_batch(group, &[plaintext.to_vec()]).await
    }

    pub async fn send_batch(
        &self,
        group: B256,
        plaintexts: &[Vec<u8>],
    ) -> Result<B256, TransportError> {
        if plaintexts.is_empty() {
            return Err(TransportError::EmptyBatch);
        }
        let epoch = self.registry.group(group).await?.epoch;
        self.seal_batch(group, epoch, 0, plaintexts).await
    }

    async fn seal_batch(
        &self,
        group: B256,
        epoch: u64,
        kind: u8,
        plaintexts: &[Vec<u8>],
    ) -> Result<B256, TransportError> {
        let members = self.registry.members(group).await?;
        if !members
            .iter()
            .any(|member| member.account == self.me.account && member.kind_id == self.me.kind_id)
        {
            return Err(TransportError::NotMember(self.me.account));
        }
        // Re-read every recipient key at send time (plan §3.2a): the member set
        // may hold stale or revoked material. Fails closed, listing every bad
        // member, instead of sealing to fewer recipients than the set claims.
        let members = match &self.keys {
            Some(reader) => resolve_recipients(group, &members, reader.as_ref()).await?,
            None => {
                for member in &members {
                    if !validate_member_key(member) {
                        return Err(TransportError::InvalidMemberKey(member.account));
                    }
                }
                members
            }
        };
        let current = self.registry.group(group).await?;
        let header = BatchHeader {
            group_id: group,
            epoch,
            membership_root: current.membershipRoot,
            nonce: current.batchCount,
            kind,
        };
        let mut entries = Vec::with_capacity(members.len() * plaintexts.len());
        for (message_index, plaintext) in plaintexts.iter().enumerate() {
            for member in &members {
                entries.push(SealedEntry {
                    message_index: message_index as u64,
                    key_hash: member_key_hash(member),
                    account: member.account,
                    ciphertext: self
                        .cipher
                        .seal(member, plaintext)
                        .map_err(|error| TransportError::Cipher(error.to_string()))?,
                });
            }
        }
        if !myth_messaging::batch_is_valid(&members, &entries, &self.me, plaintexts.len()) {
            return Err(TransportError::InvalidBatch);
        }
        let batch = WireBatch {
            header,
            entries,
            transaction_hash: None,
        };
        self.registry
            .commit_full_batch(&batch, self.me.account, member_key_hash(&self.me))
            .await?;
        let commitment = myth_messaging::batch_commitment(&batch.header, &batch.entries);
        self.store.put_batch(group, batch.header.nonce, batch)?;
        Ok(commitment)
    }

    pub async fn receive(&self, group: B256) -> Result<Vec<Vec<u8>>, TransportError> {
        let current = self.registry.group(group).await?;
        let from = self.store.cursor(group);
        let mut messages = Vec::new();
        for nonce in from..current.batchCount {
            let batch = self.fetch(group, nonce).await?;
            if batch.header.kind != 0 {
                continue;
            }
            let mut by_message: BTreeMap<u64, Vec<&SealedEntry>> = BTreeMap::new();
            for entry in &batch.entries {
                by_message
                    .entry(entry.message_index)
                    .or_default()
                    .push(entry);
            }
            for entries in by_message.values() {
                for entry in entries {
                    if entry.key_hash == member_key_hash(&self.me) {
                        messages.push(
                            self.cipher
                                .open(&entry.ciphertext)
                                .map_err(|error| TransportError::Cipher(error.to_string()))?,
                        );
                    }
                }
            }
            self.store.set_cursor(group, nonce + 1)?;
        }
        Ok(messages)
    }

    pub async fn describe(&self, group: B256) -> Result<GroupDescriptor, TransportError> {
        let current = self.registry.group(group).await?;
        Ok(GroupDescriptor {
            id: group,
            members: self.registry.members(group).await?,
            epoch: current.epoch,
        })
    }

    async fn fetch(&self, group: B256, nonce: u64) -> Result<WireBatch, TransportError> {
        let mut canonical = None;
        for attempt in 0..20 {
            match fetch_receipt_batch(
                &self.registry.receipt_provider(),
                self.registry_address(),
                group,
                nonce,
            )
            .await
            {
                Ok(batch) => {
                    canonical = Some(batch);
                    break;
                }
                Err(TransportError::MissingBatch { .. }) if attempt < 19 => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Err(error) => return Err(error),
            }
        }
        let canonical = match canonical {
            Some(batch) => batch,
            None => {
                return Err(TransportError::MissingBatch {
                    group_id: group,
                    nonce,
                })
            }
        };
        let cached = self.store.batch(group, nonce);
        let batch = match cached {
            Some(batch) if batch.transaction_hash == canonical.transaction_hash => batch,
            _ => canonical,
        };
        let commitment = self.registry.commitment(group, nonce).await?;
        verify_batch(&batch, commitment)?;
        self.store.put_batch(group, nonce, batch.clone())?;
        Ok(batch)
    }

    fn registry_address(&self) -> Address {
        self.registry.address()
    }
}

fn state(group: B256, members: Vec<Member>, epoch: u64) -> GroupState {
    let recipient_keys = members
        .iter()
        .map(|member| (member.account, member_key_hash(member)))
        .collect();
    GroupState {
        descriptor: GroupDescriptor {
            id: group,
            members,
            epoch,
        },
        recipient_keys,
    }
}

/// Validate a member key against its kind. Kinds with a standard length are
/// checked strictly; unknown kinds are accepted at any non-zero length because
/// the registry is permissionless (plan §3.2a).
pub fn validate_member_key(member: &Member) -> bool {
    if member.pubkey.is_empty() {
        return false;
    }
    let expected = if member.kind_id == myth_messaging::cipher::MlKemCipher::kind_id() {
        Some(myth_messaging::cipher::ML_KEM_768_PUBLIC_BYTES)
    } else if member.kind_id == FrodoKemCipher::kind_id() {
        Some(myth_messaging::cipher::FRODO_KEM_1344_PUBLIC_BYTES)
    } else {
        None
    };
    match expected {
        Some(expected) => member.pubkey.len() == expected,
        None => true,
    }
}

/// Resolve the recipient set at send time. For each member account, the reader
/// supplies its current registry keys, newest-first; the first unrevoked key of
/// the expected kind wins. Fails with every failure listed rather than the
/// first, so a caller sees the whole broken recipient set at once.
async fn resolve_recipients(
    group: B256,
    members: &[Member],
    reader: &dyn KeyRegistryReader,
) -> Result<Vec<Member>, TransportError> {
    let mut failures = Vec::new();
    let mut resolved = Vec::with_capacity(members.len());
    for member in members {
        let keys = match reader.recipient_keys(group, member.account).await {
            Ok(keys) => keys,
            Err(error) => {
                failures.push(format!("{}: registry read failed: {error}", member.account));
                continue;
            }
        };
        let current = keys
            .iter()
            .find(|key| key.kind_id == member.kind_id && validate_member_key(key));
        match current {
            Some(current) => {
                if member_key_hash(current) != member_key_hash(member) {
                    failures.push(format!(
                        "{}: registry key does not match the member set",
                        member.account
                    ));
                    continue;
                }
                resolved.push(current.clone());
            }
            None => failures.push(format!(
                "{}: no active registry key of the expected kind",
                member.account
            )),
        }
    }
    if failures.is_empty() {
        Ok(resolved)
    } else {
        Err(TransportError::RecipientResolution(failures.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::Address;
    use myth_messaging::cipher::MlKemCipher;

    struct StubReader {
        keys: BTreeMap<Address, Vec<Member>>,
    }

    #[async_trait::async_trait]
    impl KeyRegistryReader for StubReader {
        async fn recipient_keys(
            &self,
            _group: B256,
            account: Address,
        ) -> Result<Vec<Member>, TransportError> {
            Ok(self.keys.get(&account).cloned().unwrap_or_default())
        }
    }

    fn member(account_byte: u8, pubkey_len: usize) -> Member {
        Member {
            account: Address::from([account_byte; 20]),
            kind_id: MlKemCipher::kind_id(),
            pubkey: Bytes::from(vec![7u8; pubkey_len]),
        }
    }

    #[test]
    fn validates_known_and_unknown_kinds() {
        assert!(validate_member_key(&member(1, 1184)));
        assert!(!validate_member_key(&member(1, 1183)));
        assert!(!validate_member_key(&member(1, 0)));
        // FrodoKEM-1344 has its own standard length.
        let frodo = Member {
            kind_id: FrodoKemCipher::kind_id(),
            ..member(2, 21_520)
        };
        assert!(validate_member_key(&frodo));
        let frodo_short = Member {
            kind_id: FrodoKemCipher::kind_id(),
            ..member(2, 21_519)
        };
        assert!(!validate_member_key(&frodo_short));
        // Unknown kinds are unconstrained at any non-zero length.
        let unknown = Member {
            kind_id: B256::from([9; 32]),
            ..member(3, 33)
        };
        assert!(validate_member_key(&unknown));
    }

    #[tokio::test]
    async fn resolves_current_keys_and_fails_closed_on_revocation() {
        let good = member(1, 1184);
        let stale = member(2, 1184);
        let members = vec![good.clone(), stale.clone()];
        // Member 2's registry has no key of the expected kind: revoked or absent.
        let reader = StubReader {
            keys: BTreeMap::from([(good.account, vec![good.clone()])]),
        };
        let error = resolve_recipients(B256::ZERO, &members, &reader)
            .await
            .unwrap_err();
        let TransportError::RecipientResolution(message) = error else {
            panic!("expected RecipientResolution");
        };
        assert!(message.contains("no active registry key"));
        assert!(!message.contains("registry read failed"));

        // All present: resolution succeeds and preserves the member set.
        let reader = StubReader {
            keys: BTreeMap::from([
                (good.account, vec![good.clone()]),
                (stale.account, vec![stale.clone()]),
            ]),
        };
        let resolved = resolve_recipients(B256::ZERO, &members, &reader)
            .await
            .unwrap();
        assert_eq!(resolved.len(), 2);
    }

    #[tokio::test]
    async fn registry_read_failure_fails_the_whole_batch() {
        struct Broken;
        #[async_trait::async_trait]
        impl KeyRegistryReader for Broken {
            async fn recipient_keys(
                &self,
                _: B256,
                _: Address,
            ) -> Result<Vec<Member>, TransportError> {
                Err(TransportError::Rpc("boom".to_owned()))
            }
        }
        let members = vec![member(1, 1184)];
        let error = resolve_recipients(B256::ZERO, &members, &Broken)
            .await
            .unwrap_err();
        assert!(matches!(error, TransportError::RecipientResolution(_)));
    }
}
