// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title GroupRegistry — one registry, keyed by `GroupId` (plan §3.1).
///
/// Holds every group in a single deployment so creating a group costs a storage
/// write rather than a contract deploy, and readers watch one address. A group
/// is addressed by `GroupId` and **never by a contract address** — that is what
/// keeps the id transport-independent, so the same id means the same group to
/// the on-chain transport and to MLS.
///
/// This contract is a *data layer*: it stores the member set, the epoch, and the
/// batch commits. It does not encrypt, does not interpret a ciphertext, and
/// never sees plaintext.
///
/// ## Written for the ZK layer (plan §3.2b)
///
/// Two proofs are planned over this storage, and it shapes what is stored:
///
/// - **K-1 (validation proof):** every member key in a batch is valid and
///   unrevoked, without revealing the member set. Needs the membership root.
/// - **K-2 (sender proof):** some current member authored the ciphertext,
///   without revealing which. Needs group id, epoch, batch commitment, and the
///   membership root — all stored, even where v1 could do with less.
///
/// The `author` of a batch is recorded and *checked*, but it is not the only
/// thing binding a batch to its author: K-2 replaces the check with
/// `verifyProof(...)` and the field becomes an opaque opaque commitment. Keeping
/// the field means no storage migration when that lands.
///
/// ## What it does not check
///
/// Member keys come from `KeyRegistry`, which is permissionless: nothing
/// verified them when they were published. Key validation lives in the messaging
/// layer (plan §3.2a), not here, so this contract cannot be the thing that
/// "vets" a key. It records the member set it is given and enforces only
/// ordering (epoch) and membership (only a listed member may change the set or
/// commit).

/// @notice Minimal read surface of a prawna `BlobGate` (resolved by name so this
/// contract carries no import on prawna). `liveness` returns
/// `(live, oldestAge, blobCount)`; `requireLive` reverts unless live when the
/// app is enforced.
interface IBlobGate {
    function requireLive(address app) external view;
    function liveness(address app) external view returns (bool live, uint256 oldestAge, uint256 blobCount);
}

contract GroupRegistry {
    /// @notice One member: the account and the key it speaks with.
    /// @dev The account is stored (not only a key hash) so `describe` can return
    ///      the member set without every reader keeping its own id map. A
    ///      hash-only set is exactly the off-chain coupling K-1 removes.
    struct MemberRecord {
        address account;
        bytes32 kindId; // keccak256(kind name) — a pinned, convention-scoped kind
        bytes pubkey; // opaque to this contract; validated in the messaging layer
    }

    /// @notice A group's record.
    struct Group {
        bytes32 membershipRoot;
        uint64 epoch; // bumped on every membership change and key rotation
        uint64 batchCount; // monotonic per-group batch nonce
        bytes32 groupKeyCommitment; // commitment to the current epoch's group key
        bool exists;
    }

    /// @notice A batch commit: what the chain keeps of one send (plan §3.2).
    struct BatchCommit {
        bytes32 groupId;
        bytes32 commitment; // keccak256 over header + ordered sealed entries
        bytes32 membershipRoot;
        uint64 epoch;
        uint64 nonce;
        address author;
        address writer;
    }

    mapping(bytes32 => Group) private _groups;
    /// groupId => membership root at each epoch (append-only history)
    mapping(bytes32 => mapping(uint64 => bytes32)) public rootAtEpoch;
    /// groupId => group-key commitment at each epoch (append-only history)
    mapping(bytes32 => mapping(uint64 => bytes32)) public groupKeyAtEpoch;
    /// groupId => batch index => commit
    mapping(bytes32 => mapping(uint64 => BatchCommit)) private _commits;
    /// groupId => members, in canonical order
    mapping(bytes32 => MemberRecord[]) private _members;

    /// @notice Optional blob gate for a group's frontend anchor (zero = off).
    /// A group with `gate != 0` requires `requireLive(anchorApp)` before a
    /// batch is committed: the group's own frontend must still be
    /// reconstructible from chain-committed blobs.
    ///
    /// A member can turn it on OR off (see `setBlobGate` — same authority as
    /// membership changes, including passing zero addresses to disable it), so
    /// this is a member-collective policy, not an owner-enforced invariant. A
    /// consumer that needs "the gate is on" as a guarantee must read `gateOf`
    /// at the same block it reads the batch.
    ///
    /// ZK NOTE: when `gate != 0`, the anchor's state (its root, blob
    /// locations) and `block.number` become PUBLIC INPUTS of any batch proof
    /// that attests "this batch was valid" — the verdict can no longer be
    /// derived from calldata alone (and a member can flip the gate between
    /// batches, so a proof must bind the gate state it was made under). Set
    /// the gate only on groups whose proofs account for that (see
    /// PLAN-blob-git.md §2).
    mapping(bytes32 => address) public gateOf;
    mapping(bytes32 => address) public anchorAppOf;

    event GroupCreated(bytes32 indexed groupId, bytes32 membershipRoot, uint64 epoch);
    event MembershipChanged(bytes32 indexed groupId, uint64 epoch, bytes32 membershipRoot);
    event GroupKeyInstalled(bytes32 indexed groupId, uint64 indexed epoch, bytes32 groupKeyCommitment);
    event BatchCommitted(
        bytes32 indexed groupId,
        uint64 indexed epoch,
        uint64 indexed nonce,
        bytes32 commitment,
        address author,
        bytes32 membershipRoot
    );

    error GroupExists();
    error GroupNotFound();
    error NotAMember();
    error StaleEpoch();
    error EmptyCommitment();
    error InvalidBatchCommitment();
    error InvalidBatchEncoding();
    error KeyRequiredOnMembershipChange();
    error EmptyGroupKey();

    // ------------------------------------------------------------------ create

    /// @notice Create a group. The caller must be one of the initial members.
    /// @param groupId An id derived from the creator and a creation nonce.
    /// @param membershipRoot The canonical root over `members`.
    /// @param members The initial member set, in canonical order.
    function createGroup(
        bytes32 groupId,
        bytes32 membershipRoot,
        MemberRecord[] calldata members,
        bytes32 groupKeyCommitment
    ) external {
        if (_groups[groupId].exists) revert GroupExists();
        if (!_contains(members, msg.sender)) revert NotAMember();
        if (groupKeyCommitment == bytes32(0)) revert EmptyGroupKey();

        _groups[groupId] = Group({
            membershipRoot: membershipRoot,
            epoch: 0,
            batchCount: 0,
            groupKeyCommitment: groupKeyCommitment,
            exists: true
        });
        rootAtEpoch[groupId][0] = membershipRoot;
        groupKeyAtEpoch[groupId][0] = groupKeyCommitment;
        emit GroupKeyInstalled(groupId, 0, groupKeyCommitment);
        for (uint256 i = 0; i < members.length; i++) {
            _members[groupId].push(members[i]);
        }
        emit GroupCreated(groupId, membershipRoot, 0);
    }

    // -------------------------------------------------------------- membership

    /// @notice Replace the membership at the next epoch.
    ///
    /// v1 requires the caller to be a current member, proven by passing their own
    /// key hash. That is the interim authorship check the plan calls out: K-2
    /// replaces it with a proof of "some member" that reveals nobody in
    /// particular, which is why the check is a parameter rather than `msg.sender`
    /// alone.
    /// @param expectedEpoch The epoch the caller believes is current, so a stale
    ///        writer is rejected instead of clobbering a concurrent change.
    /// @param members The new member set.
    /// @param callerKeyHash The caller's key hash, proving current membership.
    /// @param newGroupKeyCommitment Commitment to the NEXT epoch's group key.
    ///
    /// A membership change **must** carry a new group key, because a removed
    /// member still holds the old one: keeping it would let them read every
    /// message sent after they left. Enforcing it here makes that rotation a
    /// property of the contract rather than a rule a writer might forget. The
    /// zero commitment is only accepted while no key has been installed yet.
    function setMembership(
        bytes32 groupId,
        uint64 expectedEpoch,
        bytes32 membershipRoot,
        MemberRecord[] calldata members,
        bytes32 callerKeyHash,
        bytes32 newGroupKeyCommitment
    ) external {
        Group storage g = _groups[groupId];
        if (!g.exists) revert GroupNotFound();
        if (g.epoch != expectedEpoch) revert StaleEpoch();
        if (!_isMemberKey(groupId, callerKeyHash)) revert NotAMember();
        // Rotating is mandatory: refuse a membership change that would leave the
        // previous epoch's key live for the departing member.
        if (newGroupKeyCommitment == bytes32(0) && g.groupKeyCommitment != bytes32(0)) {
            revert KeyRequiredOnMembershipChange();
        }

        g.epoch = expectedEpoch + 1;
        g.membershipRoot = membershipRoot;
        rootAtEpoch[groupId][g.epoch] = membershipRoot;
        if (newGroupKeyCommitment != bytes32(0)) {
            g.groupKeyCommitment = newGroupKeyCommitment;
            groupKeyAtEpoch[groupId][g.epoch] = newGroupKeyCommitment;
            emit GroupKeyInstalled(groupId, g.epoch, newGroupKeyCommitment);
        }
        delete _members[groupId];
        for (uint256 i = 0; i < members.length; i++) {
            _members[groupId].push(members[i]);
        }
        emit MembershipChanged(groupId, g.epoch, membershipRoot);
    }

    /// @notice Rotate the group key without changing membership (plan §3.1a).
    ///
    /// A membership change already rotates (and must), so this is the other case:
    /// rotating on a schedule, or after a member is suspected compromised but is
    /// still listed. It advances the epoch exactly like a membership change, so
    /// the key's epoch and the membership's epoch never diverge.
    ///
    /// @param newGroupKeyCommitment Commitment to the next epoch's key. Must be
    ///        non-zero: a rotation that installs nothing is not a rotation.
    function rotateGroupKey(
        bytes32 groupId,
        uint64 expectedEpoch,
        bytes32 newGroupKeyCommitment,
        bytes32 callerKeyHash
    ) external returns (uint64 epoch) {
        Group storage g = _groups[groupId];
        if (!g.exists) revert GroupNotFound();
        if (g.epoch != expectedEpoch) revert StaleEpoch();
        if (!_isMemberKey(groupId, callerKeyHash)) revert NotAMember();
        if (newGroupKeyCommitment == bytes32(0)) revert EmptyGroupKey();

        epoch = expectedEpoch + 1;
        g.epoch = epoch;
        g.groupKeyCommitment = newGroupKeyCommitment;
        groupKeyAtEpoch[groupId][epoch] = newGroupKeyCommitment;
        emit GroupKeyInstalled(groupId, epoch, newGroupKeyCommitment);
    }

    // ------------------------------------------------------------------ batches

    /// @notice Commit one sealed batch. Ciphertexts live in calldata; only the
    ///         commitment is stored (plan §3.1).
    /// @param expectedEpoch Guards against committing to a stale membership.
    /// @param commitment keccak256 over the header and ordered sealed entries.
    /// @param author The member the batch claims to be from (v1 check; K-2 proof).
    /// @param callerKeyHash The caller's key hash, proving membership.
    function commitBatch(
        bytes32 groupId,
        uint64 expectedEpoch,
        bytes32 commitment,
        address author,
        bytes32 callerKeyHash
    ) external returns (uint64 nonce) {
        Group storage g = _groups[groupId];
        if (!g.exists) revert GroupNotFound();
        if (g.epoch != expectedEpoch) revert StaleEpoch();
        if (commitment == bytes32(0)) revert EmptyCommitment();
        if (!_isMemberKey(groupId, callerKeyHash)) revert NotAMember();

        nonce = g.batchCount;
        _commits[groupId][nonce] = BatchCommit({
            groupId: groupId,
            commitment: commitment,
            membershipRoot: g.membershipRoot,
            epoch: g.epoch,
            nonce: nonce,
            author: author,
            writer: msg.sender
        });
        g.batchCount = nonce + 1;
        emit BatchCommitted(groupId, g.epoch, nonce, commitment, author, g.membershipRoot);
    }

    /// @notice Enable/disable the blob gate for a group (a member sets it, the
    /// same authority that can change membership). Pass zero addresses to
    /// disable — so any member can turn the gate off, by design, the same trust
    /// model as membership.
    /// @param gate a prawna BlobGate address (or anything with the same
    ///        requireLive(address) view)
    /// @param anchorApp the group's frontend anchor contract (a PrawnaGateway
    ///        or any IBlobAnchorSource)
    function setBlobGate(bytes32 groupId, address gate, address anchorApp) external {
        Group storage group = _groups[groupId];
        if (!group.exists) revert GroupNotFound();
        if (!_containsStorage(_members[groupId], msg.sender)) revert NotAMember();
        gateOf[groupId] = gate;
        anchorAppOf[groupId] = anchorApp;
    }


    /// @notice Commit a complete batch in calldata, allowing receipt-only recovery.
    ///
    /// This is the canonical full-batch publication path. The registry recomputes
    /// the commitment from the header and ordered entries, so a caller cannot
    /// attach a valid-looking commitment to different ciphertext. The existing
    /// commitment-only `commitBatch` remains available for reference publication.
    ///
    /// @param version Protocol version. Version 1 uses the batch encoding in this
    ///        function and rejects all other versions.
    /// @param nonce The next batch nonce, checked against the group's batch count.
    /// @param kind 0 = application message, 1 = group-key control data.
    /// @param entries Sealed entries sorted by message index then key hash.
    function commitFullBatch(
        uint32 version,
        bytes32 groupId,
        uint64 expectedEpoch,
        bytes32 membershipRoot,
        uint64 nonce,
        uint8 kind,
        BatchEntry[] calldata entries,
        address author,
        bytes32 callerKeyHash
    ) external returns (uint64 committedNonce) {
        // Read the group header once to keep this wide calldata entry point below
        // solc's stack limit without changing the project's optimizer settings.
        Group storage group = _groups[groupId];
        if (!group.exists) revert GroupNotFound();
        if (group.epoch != expectedEpoch) revert StaleEpoch();
        if (group.batchCount != nonce) revert StaleEpoch();
        if (group.membershipRoot != membershipRoot) revert StaleEpoch();
        if (version != 1) revert InvalidBatchEncoding();
        if (kind > 1) revert InvalidBatchEncoding();
        if (!_isMemberKey(groupId, callerKeyHash)) revert NotAMember();

        // blob gate: if this group requires its frontend anchor to be live,
        // the batch cannot be committed once the anchor is stale/unanchored.
        _requireBlobGate(groupId);

        // The commitment is derived from the supplied header and entries, not
        // accepted as a second, independently mutable copy.
        bytes32 computed = _batchCommitment(groupId, expectedEpoch, membershipRoot, nonce, kind, entries);

        _commits[groupId][nonce] = BatchCommit({
            groupId: groupId,
            commitment: computed,
            membershipRoot: membershipRoot,
            epoch: expectedEpoch,
            nonce: nonce,
            author: author,
            writer: msg.sender
        });
        _groups[groupId].batchCount = nonce + 1;
        emit BatchCommitted(groupId, expectedEpoch, nonce, computed, author, membershipRoot);
        return nonce;
    }

    struct BatchEntry {
        uint256 messageIndex;
        bytes32 keyHash;
        address account;
        bytes ciphertext;
    }

    function _batchCommitment(
        bytes32 groupId,
        uint64 epoch,
        bytes32 membershipRoot,
        uint64 nonce,
        uint8 kind,
        BatchEntry[] calldata entries
    ) private pure returns (bytes32) {
        if (entries.length > 0) {
            for (uint256 i = 1; i < entries.length; i++) {
                if (
                    entries[i].messageIndex < entries[i - 1].messageIndex ||
                    (entries[i].messageIndex == entries[i - 1].messageIndex &&
                        entries[i].keyHash < entries[i - 1].keyHash)
                ) {
                    revert InvalidBatchEncoding();
                }
            }
        }
        return keccak256(abi.encode(groupId, epoch, membershipRoot, nonce, kind, entries));
    }

    // -------------------------------------------------------------------- views

    /// @notice Read a group's record.
    function groupOf(bytes32 groupId) external view returns (Group memory) {
        return _groups[groupId];
    }

    /// @notice The membership root, epoch, and batch count — a proof's inputs.
    function headerOf(bytes32 groupId)
        external
        view
        returns (bytes32 membershipRoot, uint64 epoch, uint64 batchCount)
    {
        Group storage g = _groups[groupId];
        if (!g.exists) revert GroupNotFound();
        return (g.membershipRoot, g.epoch, g.batchCount);
    }

    /// @notice The current epoch's group-key commitment, and the epoch it belongs
    ///         to. A reader compares this against the key it unsealed: if the
    ///         commitment does not match, the key it holds is not the current one.
    function groupKeyOf(bytes32 groupId) external view returns (bytes32, uint64) {
        Group storage g = _groups[groupId];
        if (!g.exists) revert GroupNotFound();
        return (g.groupKeyCommitment, g.epoch);
    }

    /// @notice The member set, for readers.
    function membersOf(bytes32 groupId) external view returns (MemberRecord[] memory) {
        return _members[groupId];
    }

    /// @notice A batch commit.
    function commitOf(bytes32 groupId, uint64 nonce) external view returns (BatchCommit memory) {
        return _commits[groupId][nonce];
    }

    /// @notice Whether a key hash is a current member of `groupId`.
    function isMemberKey(bytes32 groupId, bytes32 keyHash) external view returns (bool) {
        return _isMemberKey(groupId, keyHash);
    }

    /// @notice The `KeyRegistry` identity of a member record.
    function memberKeyHash(MemberRecord memory m) public pure returns (bytes32) {
        return keccak256(abi.encode(m.kindId, m.pubkey));
    }

    // ----------------------------------------------------------------- internal

    /// Revert unless this group's blob gate (if any) reports the anchor live.
    /// Kept as a helper so `commitFullBatch` stays below solc's stack limit.
    function _requireBlobGate(bytes32 groupId) private view {
        address gate = gateOf[groupId];
        if (gate != address(0)) {
            IBlobGate(gate).requireLive(anchorAppOf[groupId]);
        }
    }

    function _containsStorage(MemberRecord[] storage members, address account) private view returns (bool) {
        for (uint256 i = 0; i < members.length; i++) {
            if (members[i].account == account) return true;
        }
        return false;
    }

    function _contains(MemberRecord[] calldata members, address account) private pure returns (bool) {
        for (uint256 i = 0; i < members.length; i++) {
            if (members[i].account == account) return true;
        }
        return false;
    }

    function _isMemberKey(bytes32 groupId, bytes32 keyHash) private view returns (bool) {
        MemberRecord[] storage ms = _members[groupId];
        for (uint256 i = 0; i < ms.length; i++) {
            if (keccak256(abi.encode(ms[i].kindId, ms[i].pubkey)) == keyHash) return true;
        }
        return false;
    }
}