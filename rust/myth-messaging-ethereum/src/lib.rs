//! Ethereum registry transport and independent full-batch receipt recovery.

use alloy::primitives::{Address, Bytes, B256};
use async_trait::async_trait;
use myth_messaging::{batch_commitment, decode_full_batch_calldata, BatchHeader, SealedEntry};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireBatch {
    pub header: BatchHeader,
    pub entries: Vec<SealedEntry>,
    /// Transaction that carried this batch in the canonical log at fetch time.
    pub transaction_hash: Option<B256>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchLog {
    pub transaction_hash: B256,
    pub block_number: Option<u64>,
    pub removed: bool,
}

#[async_trait]
pub trait ReceiptLogProvider: Send + Sync {
    async fn batch_logs(
        &self,
        registry: Address,
        group_id: B256,
        nonce: u64,
    ) -> Result<Vec<BatchLog>, TransportError>;
    async fn transaction_input(&self, hash: B256) -> Result<Option<Bytes>, TransportError>;
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    #[error("Ethereum RPC failed: {0}")]
    Rpc(String),
    #[error("no recoverable full-batch calldata for {group_id} nonce {nonce}")]
    MissingBatch { group_id: B256, nonce: u64 },
    #[error("batch {0} does not match its on-chain commitment")]
    Commitment(u64),
    #[error("full-batch calldata is invalid")]
    InvalidBatch,
    #[error("local messaging store failed: {0}")]
    Store(String),
    #[error("group epoch overflow")]
    EpochOverflow,
    #[error("{0} is not a group member")]
    NotMember(Address),
    #[error("member {0} has invalid key material")]
    InvalidMemberKey(Address),
    #[error("cannot seal: recipient keys unusable: {0}")]
    RecipientResolution(String),
    #[error("cannot send an empty batch")]
    EmptyBatch,
    #[error("no group key available for {group} epoch {epoch}")]
    MissingGroupKey { group: B256, epoch: u64 },
    #[error("cipher operation failed: {0}")]
    Cipher(String),
    #[error("batch {0} was replaced before finality")]
    Reorg(u64),
}

/// Find a full batch using only canonical logs and transaction input.
pub async fn fetch_receipt_batch(
    provider: &impl ReceiptLogProvider,
    registry: Address,
    group_id: B256,
    nonce: u64,
) -> Result<WireBatch, TransportError> {
    for log in provider.batch_logs(registry, group_id, nonce).await? {
        if log.removed {
            continue;
        }
        let Some(input) = provider.transaction_input(log.transaction_hash).await? else {
            continue;
        };
        let Ok((header, entries)) = decode_full_batch_calldata(&input) else {
            continue;
        };
        if header.group_id == group_id && header.nonce == nonce {
            return Ok(WireBatch {
                header,
                entries,
                transaction_hash: Some(log.transaction_hash),
            });
        }
    }
    Err(TransportError::MissingBatch { group_id, nonce })
}

/// Reject receipt data that does not match the registry's stored commitment.
pub fn verify_batch(batch: &WireBatch, commitment: B256) -> Result<(), TransportError> {
    if batch_commitment(&batch.header, &batch.entries) != commitment {
        return Err(TransportError::Commitment(batch.header.nonce));
    }
    Ok(())
}

pub mod rpc;
pub mod store;
pub mod transport;

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{hex, Address};
    use myth_messaging::decode_full_batch_calldata;

    struct Fixture {
        input: Bytes,
    }

    #[async_trait]
    impl ReceiptLogProvider for Fixture {
        async fn batch_logs(
            &self,
            _: Address,
            _: B256,
            _: u64,
        ) -> Result<Vec<BatchLog>, TransportError> {
            Ok(vec![BatchLog {
                transaction_hash: B256::from([1; 32]),
                block_number: Some(1),
                removed: false,
            }])
        }
        async fn transaction_input(&self, _: B256) -> Result<Option<Bytes>, TransportError> {
            Ok(Some(self.input.clone()))
        }
    }

    #[tokio::test]
    async fn recovers_the_published_vector_from_a_receipt() {
        let input = Bytes::from(
            hex::decode(include_str!("../../../vectors/full-batch-calldata.txt").trim()).unwrap(),
        );
        let batch = fetch_receipt_batch(&Fixture { input }, Address::ZERO, B256::ZERO, 0)
            .await
            .unwrap();
        assert_eq!(batch.entries.len(), 2);
        verify_batch(
            &batch,
            "0x68167a593667aa66094227b6d1f436cd5471bbd35be198d5fa7ccc2ab6304249"
                .parse()
                .unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn rejects_a_commitment_mismatch() {
        let input =
            hex::decode(include_str!("../../../vectors/full-batch-calldata.txt").trim()).unwrap();
        let (header, entries) = decode_full_batch_calldata(&input).unwrap();
        let batch = WireBatch {
            header,
            entries,
            transaction_hash: None,
        };
        assert_eq!(
            verify_batch(&batch, B256::ZERO),
            Err(TransportError::Commitment(0))
        );
    }
}
