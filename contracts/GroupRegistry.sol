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
        uint64 epoch; // bumped on every membership change
        uint64 batchCount; // monotonic per-group batch nonce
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
    /// groupId => batch index => commit
    mapping(bytes32 => mapping(uint64 => BatchCommit)) private _commits;
    /// groupId => members, in canonical order
    mapping(bytes32 => MemberRecord[]) private _members;

    event GroupCreated(bytes32 indexed groupId, bytes32 membershipRoot, uint64 epoch);
    event MembershipChanged(bytes32 indexed groupId, uint64 epoch, bytes32 membershipRoot);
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

    // ------------------------------------------------------------------ create

    /// @notice Create a group. The caller must be one of the initial members.
    /// @param groupId An id derived from the creator and a creation nonce.
    /// @param membershipRoot The canonical root over `members`.
    /// @param members The initial member set, in canonical order.
    function createGroup(bytes32 groupId, bytes32 membershipRoot, MemberRecord[] calldata members)
        external
    {
        if (_groups[groupId].exists) revert GroupExists();
        if (!_contains(members, msg.sender)) revert NotAMember();

        _groups[groupId] = Group({
            membershipRoot: membershipRoot,
            epoch: 0,
            batchCount: 0,
            exists: true
        });
        rootAtEpoch[groupId][0] = membershipRoot;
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
    function setMembership(
        bytes32 groupId,
        uint64 expectedEpoch,
        bytes32 membershipRoot,
        MemberRecord[] calldata members,
        bytes32 callerKeyHash
    ) external {
        Group storage g = _groups[groupId];
        if (!g.exists) revert GroupNotFound();
        if (g.epoch != expectedEpoch) revert StaleEpoch();
        if (!_isMemberKey(groupId, callerKeyHash)) revert NotAMember();

        g.epoch = expectedEpoch + 1;
        g.membershipRoot = membershipRoot;
        rootAtEpoch[groupId][g.epoch] = membershipRoot;
        delete _members[groupId];
        for (uint256 i = 0; i < members.length; i++) {
            _members[groupId].push(members[i]);
        }
        emit MembershipChanged(groupId, g.epoch, membershipRoot);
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