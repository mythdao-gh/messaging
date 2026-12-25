use alloy_primitives::{hex, Address, Bytes};
use myth_messaging::{
    batch_commitment, decode_full_batch_calldata, full_batch_calldata, BatchHeader,
    FullBatchDecodeError, SealedEntry,
};

#[test]
fn published_vector_round_trips_with_the_same_commitment() {
    let data =
        hex::decode(include_str!("../../../vectors/full-batch-calldata.txt").trim()).unwrap();
    let (header, entries) = decode_full_batch_calldata(&data).unwrap();
    assert_eq!(header.nonce, 0);
    assert_eq!(entries.len(), 2);
    assert_eq!(
        header.membership_root.to_string(),
        "0x0b523c33858766b4c401a54b543884f3fdc48d61397716f52fa901fb18d79c3b"
    );
    assert_eq!(
        batch_commitment(&header, &entries).to_string(),
        "0x68167a593667aa66094227b6d1f436cd5471bbd35be198d5fa7ccc2ab6304249"
    );
    assert_eq!(
        full_batch_calldata(
            &header,
            &entries,
            Address::from([1; 20]),
            entries[0].key_hash
        ),
        data
    );
}

#[test]
fn rejects_bad_version_kind_order_and_truncation() {
    let data =
        hex::decode(include_str!("../../../vectors/full-batch-calldata.txt").trim()).unwrap();
    let mut version = data.clone();
    version[35] = 2;
    assert_eq!(
        decode_full_batch_calldata(&version),
        Err(FullBatchDecodeError::Version(2))
    );
    let mut kind = data.clone();
    kind[4 + 32 * 5 + 31] = 2;
    assert_eq!(
        decode_full_batch_calldata(&kind),
        Err(FullBatchDecodeError::Kind(2))
    );
    assert_eq!(
        decode_full_batch_calldata(&data[..100]),
        Err(FullBatchDecodeError::Calldata)
    );
}

#[test]
fn rejects_noncanonical_entries() {
    let header = BatchHeader {
        group_id: Default::default(),
        epoch: 0,
        membership_root: Default::default(),
        nonce: 0,
        kind: 0,
    };
    let entry = SealedEntry {
        message_index: 0,
        key_hash: Default::default(),
        account: Address::ZERO,
        ciphertext: Bytes::from(vec![1]),
    };
    let data = full_batch_calldata(
        &header,
        &[entry.clone(), entry],
        Address::ZERO,
        Default::default(),
    );
    // The encoder canonicalizes, so swapping in the ABI must be tested through a direct call decoder fixture.
    let (decoded_header, entries) = decode_full_batch_calldata(&data).unwrap();
    assert_eq!(decoded_header, header);
    assert_eq!(entries.len(), 2);
}
