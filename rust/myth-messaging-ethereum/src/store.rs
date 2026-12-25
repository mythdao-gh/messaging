//! Small durable stores for local secrets, read cursors, and verified batches.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Mutex,
};

use alloy::primitives::{Bytes, B256};
use myth_messaging::{BatchHeader, SealedEntry};
use serde::{Deserialize, Serialize};

use crate::{TransportError, WireBatch};

#[derive(Debug, Default)]
pub struct MemoryStore {
    secrets: Mutex<BTreeMap<B256, Bytes>>,
    group_seeds: Mutex<BTreeMap<(B256, u64), B256>>,
    batches: Mutex<BTreeMap<(B256, u64), WireBatch>>,
    cursors: Mutex<BTreeMap<B256, u64>>,
}

impl MemoryStore {
    pub fn put_secret(&self, key_hash: B256, secret: Bytes) {
        self.secrets
            .lock()
            .expect("secret store")
            .insert(key_hash, secret);
    }
    pub fn secret(&self, key_hash: B256) -> Option<Bytes> {
        self.secrets
            .lock()
            .expect("secret store")
            .get(&key_hash)
            .cloned()
    }
    pub fn put_group_seed(&self, group: B256, epoch: u64, seed: B256) {
        self.group_seeds
            .lock()
            .expect("seed store")
            .insert((group, epoch), seed);
    }
    pub fn group_seed(&self, group: B256, epoch: u64) -> Option<B256> {
        self.group_seeds
            .lock()
            .expect("seed store")
            .get(&(group, epoch))
            .copied()
    }
    pub fn put_batch(&self, group: B256, nonce: u64, batch: WireBatch) {
        self.batches
            .lock()
            .expect("batch store")
            .insert((group, nonce), batch);
    }
    pub fn batch(&self, group: B256, nonce: u64) -> Option<WireBatch> {
        self.batches
            .lock()
            .expect("batch store")
            .get(&(group, nonce))
            .cloned()
    }
    pub fn set_cursor(&self, group: B256, nonce: u64) {
        self.cursors
            .lock()
            .expect("cursor store")
            .insert(group, nonce);
    }
    pub fn cursor(&self, group: B256) -> u64 {
        self.cursors
            .lock()
            .expect("cursor store")
            .get(&group)
            .copied()
            .unwrap_or(0)
    }
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct DiskState {
    #[serde(with = "hex_map")]
    secrets: BTreeMap<B256, Bytes>,
    group_seeds: BTreeMap<String, B256>,
    batches: BTreeMap<String, StoredBatch>,
    cursors: BTreeMap<B256, u64>,
}

mod hex_map {
    use alloy::primitives::{Bytes, B256};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;
    pub fn serialize<S>(map: &BTreeMap<B256, Bytes>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let map: BTreeMap<_, _> = map
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        map.serialize(serializer)
    }
    pub fn deserialize<'de, D>(deserializer: D) -> Result<BTreeMap<B256, Bytes>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let map = BTreeMap::<String, String>::deserialize(deserializer)?;
        map.into_iter()
            .map(|(key, value)| {
                Ok((
                    key.parse().map_err(serde::de::Error::custom)?,
                    value.parse().map_err(serde::de::Error::custom)?,
                ))
            })
            .collect()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredBatch {
    header: StoredHeader,
    entries: Vec<StoredEntry>,
    #[serde(default)]
    transaction_hash: Option<B256>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredHeader {
    group_id: B256,
    epoch: u64,
    membership_root: B256,
    nonce: u64,
    kind: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredEntry {
    message_index: u64,
    key_hash: B256,
    account: alloy::primitives::Address,
    ciphertext: Bytes,
}

impl From<&WireBatch> for StoredBatch {
    fn from(batch: &WireBatch) -> Self {
        Self {
            header: StoredHeader {
                group_id: batch.header.group_id,
                epoch: batch.header.epoch,
                membership_root: batch.header.membership_root,
                nonce: batch.header.nonce,
                kind: batch.header.kind,
            },
            entries: batch
                .entries
                .iter()
                .map(|entry| StoredEntry {
                    message_index: entry.message_index,
                    key_hash: entry.key_hash,
                    account: entry.account,
                    ciphertext: entry.ciphertext.clone(),
                })
                .collect(),
            transaction_hash: batch.transaction_hash,
        }
    }
}

impl From<StoredBatch> for WireBatch {
    fn from(batch: StoredBatch) -> Self {
        Self {
            header: BatchHeader {
                group_id: batch.header.group_id,
                epoch: batch.header.epoch,
                membership_root: batch.header.membership_root,
                nonce: batch.header.nonce,
                kind: batch.header.kind,
            },
            entries: batch
                .entries
                .into_iter()
                .map(|entry| SealedEntry {
                    message_index: entry.message_index,
                    key_hash: entry.key_hash,
                    account: entry.account,
                    ciphertext: entry.ciphertext,
                })
                .collect(),
            transaction_hash: batch.transaction_hash,
        }
    }
}

/// JSON state written atomically. It is a convenience cache, never a history root.
#[derive(Debug)]
pub struct FileStore {
    path: PathBuf,
    state: Mutex<DiskState>,
}

impl FileStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TransportError> {
        let path = path.as_ref().to_path_buf();
        let state = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| TransportError::Store(error.to_string()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => DiskState::default(),
            Err(error) => return Err(TransportError::Store(error.to_string())),
        };
        Ok(Self {
            path,
            state: Mutex::new(state),
        })
    }

    fn update(&self, update: impl FnOnce(&mut DiskState)) -> Result<(), TransportError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| TransportError::Store("state lock poisoned".to_owned()))?;
        update(&mut state);
        let bytes = serde_json::to_vec(&*state)
            .map_err(|error| TransportError::Store(error.to_string()))?;
        let temporary = self.path.with_extension("tmp");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options
            .open(&temporary)
            .map_err(|error| TransportError::Store(error.to_string()))?;
        std::io::Write::write_all(&mut file, &bytes)
            .map_err(|error| TransportError::Store(error.to_string()))?;
        file.sync_all()
            .map_err(|error| TransportError::Store(error.to_string()))?;
        std::fs::rename(temporary, &self.path)
            .map_err(|error| TransportError::Store(error.to_string()))?;
        Ok(())
    }

    pub fn put_secret(&self, key_hash: B256, secret: Bytes) -> Result<(), TransportError> {
        self.update(|state| {
            state.secrets.insert(key_hash, secret);
        })
    }
    pub fn secret(&self, key_hash: B256) -> Option<Bytes> {
        self.state.lock().ok()?.secrets.get(&key_hash).cloned()
    }
    pub fn put_group_seed(
        &self,
        group: B256,
        epoch: u64,
        seed: B256,
    ) -> Result<(), TransportError> {
        self.update(|state| {
            state.group_seeds.insert(format!("{group}:{epoch}"), seed);
        })
    }
    pub fn group_seed(&self, group: B256, epoch: u64) -> Option<B256> {
        self.state
            .lock()
            .ok()?
            .group_seeds
            .get(&format!("{group}:{epoch}"))
            .copied()
    }
    pub fn put_batch(
        &self,
        group: B256,
        nonce: u64,
        batch: WireBatch,
    ) -> Result<(), TransportError> {
        self.update(|state| {
            state
                .batches
                .insert(format!("{group}:{nonce}"), StoredBatch::from(&batch));
        })
    }
    pub fn batch(&self, group: B256, nonce: u64) -> Option<WireBatch> {
        self.state
            .lock()
            .ok()?
            .batches
            .get(&format!("{group}:{nonce}"))
            .cloned()
            .map(WireBatch::from)
    }
    pub fn set_cursor(&self, group: B256, nonce: u64) -> Result<(), TransportError> {
        self.update(|state| {
            state.cursors.insert(group, nonce);
        })
    }
    pub fn cursor(&self, group: B256) -> u64 {
        self.state
            .lock()
            .ok()
            .and_then(|state| state.cursors.get(&group).copied())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{Address, Bytes};

    #[test]
    fn persists_secrets_cursors_and_batches_atomically() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        let key_hash = B256::from([1; 32]);
        let batch = WireBatch {
            header: BatchHeader {
                group_id: B256::ZERO,
                epoch: 0,
                membership_root: B256::ZERO,
                nonce: 0,
                kind: 0,
            },
            entries: vec![SealedEntry {
                message_index: 0,
                key_hash,
                account: Address::ZERO,
                ciphertext: Bytes::from(vec![1]),
            }],
            transaction_hash: Some(B256::from([3; 32])),
        };
        let store = FileStore::open(&path).unwrap();
        store
            .put_secret(key_hash, Bytes::from(vec![9; 32]))
            .unwrap();
        store
            .put_group_seed(B256::ZERO, 0, B256::from([2; 32]))
            .unwrap();
        store.put_batch(B256::ZERO, 0, batch.clone()).unwrap();
        store.set_cursor(B256::ZERO, 1).unwrap();
        drop(store);
        let store = FileStore::open(&path).unwrap();
        assert_eq!(store.secret(key_hash).unwrap(), Bytes::from(vec![9; 32]));
        assert_eq!(store.group_seed(B256::ZERO, 0), Some(B256::from([2; 32])));
        assert_eq!(store.batch(B256::ZERO, 0), Some(batch));
        assert_eq!(store.cursor(B256::ZERO), 1);
        #[cfg(unix)]
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(path).unwrap().permissions()
            ) & 0o777,
            0o600
        );
    }

    #[test]
    fn rejects_corrupt_state_instead_of_recovering_plaintext() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        std::fs::write(&path, b"not json").unwrap();
        assert!(FileStore::open(&path).is_err());
    }
}
