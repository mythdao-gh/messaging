// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {GroupRegistry} from "../contracts/GroupRegistry.sol";

/// A pure Solidity reference for the canonical membership root, so the contract
/// tests and the TypeScript vectors can be compared directly.
contract MembershipRoot {
    function root(bytes[] memory leaves) public pure returns (bytes32) {
        bytes32[] memory hashes = new bytes32[](leaves.length);
        for (uint256 i = 0; i < leaves.length; i++) {
            hashes[i] = keccak256(leaves[i]);
        }
        // Insertion sort: the root is order-insensitive, so the only correct
        // canonical form is the sorted list.
        for (uint256 i = 1; i < hashes.length; i++) {
            bytes32 v = hashes[i];
            uint256 j = i;
            while (j > 0 && hashes[j - 1] > v) {
                hashes[j] = hashes[j - 1];
                j--;
            }
            hashes[j] = v;
        }
        return keccak256(abi.encode(hashes));
    }
}

contract GroupRegistryTest is Test {
    GroupRegistry reg;

    bytes32 constant GROUP = keccak256("group-one");
    bytes32 constant KIND = keccak256("x25519.std.rfc.7748");
    bytes PUB_A = hex"aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233";
    bytes PUB_B = hex"bb11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233";
    bytes PUB_C = hex"cc11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233";

    address alice = makeAddr("alice");
    address bob = makeAddr("bob");

    function setUp() public {
        reg = new GroupRegistry();
    }

    function _rec(address a, bytes memory pk) internal pure returns (GroupRegistry.MemberRecord memory) {
        return GroupRegistry.MemberRecord({account: a, kindId: KIND, pubkey: pk});
    }

    function _members2() internal view returns (GroupRegistry.MemberRecord[] memory m) {
        m = new GroupRegistry.MemberRecord[](2);
        m[0] = _rec(alice, PUB_A);
        m[1] = _rec(bob, PUB_B);
    }

    function _keyHash(address a, bytes memory pk) internal pure returns (bytes32) {
        return keccak256(abi.encode(KIND, pk));
    }

    /// Group-key commitments. These are opaque to the contract: it stores what it
    /// is given and never interprets it (the key itself is sealed per member).
    function _key0() internal pure returns (bytes32) { return keccak256("group-key-0"); }
    function _key1() internal pure returns (bytes32) { return keccak256("group-key-1"); }
    function _key2() internal pure returns (bytes32) { return keccak256("group-key-2"); }

    function _create() internal {
        vm.prank(alice);
        reg.createGroup(GROUP, keccak256("root0"), _members2(), _key0());
    }

    // ------------------------------------------------------------------ create

    function test_createsAGroupAtEpochZero() public {
        _create();
        GroupRegistry.Group memory g = reg.groupOf(GROUP);
        assertTrue(g.exists);
        assertEq(g.epoch, 0);
        assertEq(g.batchCount, 0);
        assertEq(g.membershipRoot, keccak256("root0"));
        assertEq(reg.membersOf(GROUP).length, 2);
        assertEq(reg.rootAtEpoch(GROUP, 0), keccak256("root0"));
    }

    function test_doesNotAllowTwoGroupsWithTheSameId() public {
        _create();
        vm.prank(bob);
        vm.expectRevert(GroupRegistry.GroupExists.selector);
        reg.createGroup(GROUP, keccak256("other"), _members2(), _key0());
    }

    function test_unknownGroupReadsRevert() public {
        vm.expectRevert(GroupRegistry.GroupNotFound.selector);
        reg.headerOf(keccak256("nope"));
    }

    // ------------------------------------------------------------- group key

    function test_createInstallsTheInitialGroupKey() public {
        _create();
        (bytes32 k, uint64 ep) = reg.groupKeyOf(GROUP);
        assertEq(k, _key0());
        assertEq(ep, 0);
        assertEq(reg.groupKeyAtEpoch(GROUP, 0), _key0(), "history is append-only");
    }

    function test_createRejectsAnEmptyGroupKey() public {
        vm.prank(alice);
        vm.expectRevert(GroupRegistry.EmptyGroupKey.selector);
        reg.createGroup(GROUP, keccak256("root0"), _members2(), bytes32(0));
    }

    function test_membershipChangeInstallsTheNextGroupKey() public {
        _create();
        vm.prank(alice);
        reg.setMembership(GROUP, 0, keccak256("root1"), _members2(), _keyHash(alice, PUB_A), _key1());

        (bytes32 k, uint64 ep) = reg.groupKeyOf(GROUP);
        assertEq(ep, 1);
        assertEq(k, _key1(), "the epoch's key advanced with the epoch");
        assertEq(reg.groupKeyAtEpoch(GROUP, 0), _key0(), "the previous epoch's key is still readable");
    }

    /// The security property: a removed member still holds the old key, so a
    /// membership change that did NOT rotate it would leave them able to read
    /// everything sent afterwards. The contract refuses that outright.
    function test_membershipChangeMustRotateTheGroupKey() public {
        _create();
        vm.prank(alice);
        vm.expectRevert(GroupRegistry.KeyRequiredOnMembershipChange.selector);
        reg.setMembership(GROUP, 0, keccak256("root1"), _members2(), _keyHash(alice, PUB_A), bytes32(0));
    }

    function test_rotateGroupKeyAdvancesTheEpochWithoutChangingMembership() public {
        _create();
        vm.prank(alice);
        reg.rotateGroupKey(GROUP, 0, _key1(), _keyHash(alice, PUB_A));

        GroupRegistry.Group memory g = reg.groupOf(GROUP);
        assertEq(g.epoch, 1, "rotation advances the epoch");
        assertEq(g.groupKeyCommitment, _key1());
        assertEq(g.membershipRoot, keccak256("root0"), "membership is untouched");
        assertEq(reg.membersOf(GROUP).length, 2);
    }

    function test_rotationRejectsAnEmptyKey() public {
        _create();
        vm.prank(alice);
        vm.expectRevert(GroupRegistry.EmptyGroupKey.selector);
        reg.rotateGroupKey(GROUP, 0, bytes32(0), _keyHash(alice, PUB_A));
    }

    function test_rotationRequiresMembership() public {
        _create();
        vm.prank(bob);
        vm.expectRevert(GroupRegistry.NotAMember.selector);
        reg.rotateGroupKey(GROUP, 0, _key1(), _keyHash(bob, PUB_C));
    }

    function test_rotationRejectsAStaleEpoch() public {
        _create();
        vm.prank(alice);
        reg.rotateGroupKey(GROUP, 0, _key1(), _keyHash(alice, PUB_A));

        vm.prank(alice);
        vm.expectRevert(GroupRegistry.StaleEpoch.selector);
        reg.rotateGroupKey(GROUP, 0, _key2(), _keyHash(alice, PUB_A));
    }

    function test_groupKeyOfUnknownGroupReverts() public {
        vm.expectRevert(GroupRegistry.GroupNotFound.selector);
        reg.groupKeyOf(keccak256("nope"));
    }

    // -------------------------------------------------------------- membership

    function test_aMemberCanReplaceMembershipAtTheNextEpoch() public {
        _create();
        GroupRegistry.MemberRecord[] memory m = new GroupRegistry.MemberRecord[](2);
        m[0] = _rec(alice, PUB_A);
        m[1] = _rec(makeAddr("carol"), PUB_C);

        vm.prank(alice);
        reg.setMembership(GROUP, 0, keccak256("root1"), m, _keyHash(alice, PUB_A), _key1());

        GroupRegistry.Group memory g = reg.groupOf(GROUP);
        assertEq(g.epoch, 1);
        assertEq(g.membershipRoot, keccak256("root1"));
        assertEq(reg.rootAtEpoch(GROUP, 1), keccak256("root1"), "history is append-only");
        assertTrue(reg.isMemberKey(GROUP, _keyHash(makeAddr("carol"), PUB_C)));
        assertFalse(reg.isMemberKey(GROUP, _keyHash(bob, PUB_B)), "removed member is gone");
    }

    function test_aNonMemberCannotChangeMembership() public {
        _create();
        vm.prank(bob);
        vm.expectRevert(GroupRegistry.NotAMember.selector);
        reg.setMembership(GROUP, 0, keccak256("rootX"), _members2(), _keyHash(bob, PUB_C), _key1());
    }

    function test_aStaleEpochWriteIsRejected() public {
        _create();
        vm.prank(alice);
        reg.setMembership(GROUP, 0, keccak256("root1"), _members2(), _keyHash(alice, PUB_A), _key1());

        // Second writer still believes epoch 0.
        vm.prank(alice);
        vm.expectRevert(GroupRegistry.StaleEpoch.selector);
        reg.setMembership(GROUP, 0, keccak256("root2"), _members2(), _keyHash(alice, PUB_A), _key2());
    }

    // ----------------------------------------------------------------- batches

    function test_commitsABatchAndKeepsTheProofInputs() public {
        _create();

        vm.prank(alice);
        uint64 nonce = reg.commitBatch(GROUP, 0, keccak256("commit-1"), alice, _keyHash(alice, PUB_A));
        assertEq(nonce, 0);

        GroupRegistry.BatchCommit memory c = reg.commitOf(GROUP, 0);
        assertEq(c.groupId, GROUP);
        assertEq(c.commitment, keccak256("commit-1"));
        assertEq(c.epoch, 0);
        assertEq(c.author, alice);
        assertEq(c.writer, alice);
        // The inputs K-1/K-2 will attest to are all present.
        assertEq(c.membershipRoot, keccak256("root0"));
    }

    function test_batchNonceAdvancesPerGroup() public {
        _create();
        vm.startPrank(alice);
        assertEq(reg.commitBatch(GROUP, 0, keccak256("c1"), alice, _keyHash(alice, PUB_A)), 0);
        assertEq(reg.commitBatch(GROUP, 0, keccak256("c2"), alice, _keyHash(alice, PUB_A)), 1);
        vm.stopPrank();
        assertEq(reg.groupOf(GROUP).batchCount, 2);
    }

    function test_anyMemberMayCommitButOutsidersMayNot() public {
        _create();
        // bob is in the initial member set (KEY_B).
        vm.prank(bob);
        reg.commitBatch(GROUP, 0, keccak256("c-bob"), bob, _keyHash(bob, PUB_B));

        address mallory = makeAddr("mallory");
        vm.prank(mallory);
        vm.expectRevert(GroupRegistry.NotAMember.selector);
        reg.commitBatch(GROUP, 0, keccak256("c-mal"), mallory, _keyHash(mallory, PUB_C));
    }

    function test_aBatchCannotBeCommittedAgainstAStaleEpoch() public {
        _create();
        vm.prank(alice);
        reg.setMembership(GROUP, 0, keccak256("root1"), _members2(), _keyHash(alice, PUB_A), _key1());

        vm.prank(alice);
        vm.expectRevert(GroupRegistry.StaleEpoch.selector);
        reg.commitBatch(GROUP, 0, keccak256("c"), alice, _keyHash(alice, PUB_A));
    }

    function test_anEmptyCommitmentIsRejected() public {
        _create();
        vm.prank(alice);
        vm.expectRevert(GroupRegistry.EmptyCommitment.selector);
        reg.commitBatch(GROUP, 0, bytes32(0), alice, _keyHash(alice, PUB_A));
    }

    function _entry(uint256 index, address account, bytes32 keyHash) internal pure returns (GroupRegistry.BatchEntry memory) {
        return GroupRegistry.BatchEntry({messageIndex: index, keyHash: keyHash, account: account, ciphertext: hex"010203"});
    }

    function _entries(address first, address second) internal view returns (GroupRegistry.BatchEntry[] memory entries) {
        entries = new GroupRegistry.BatchEntry[](2);
        bytes32 firstHash = _keyHash(first, PUB_A);
        bytes32 secondHash = _keyHash(second, PUB_B);
        // Canonical order is by key hash within a message index.
        if (firstHash < secondHash) {
            entries[0] = _entry(0, first, firstHash);
            entries[1] = _entry(0, second, secondHash);
        } else {
            entries[0] = _entry(0, second, secondHash);
            entries[1] = _entry(0, first, firstHash);
        }
    }

    function test_fullBatchComputesAndStoresTheCanonicalCommitment() public {
        _create();
        GroupRegistry.BatchEntry[] memory entries = _entries(alice, bob);
        vm.prank(alice);
        uint64 nonce = reg.commitFullBatch(1, GROUP, 0, keccak256("root0"), 0, 0, entries, alice, _keyHash(alice, PUB_A));
        assertEq(nonce, 0);
        GroupRegistry.BatchCommit memory c = reg.commitOf(GROUP, 0);
        assertEq(c.commitment, keccak256(abi.encode(GROUP, uint64(0), keccak256("root0"), uint64(0), uint8(0), entries)));
        assertEq(reg.groupOf(GROUP).batchCount, 1);
    }

    function test_fullBatchRejectsNoncanonicalEntryOrder() public {
        _create();
        GroupRegistry.BatchEntry[] memory entries = new GroupRegistry.BatchEntry[](2);
        entries[0] = _entry(1, alice, _keyHash(alice, PUB_A));
        entries[1] = _entry(0, bob, _keyHash(bob, PUB_B));
        vm.prank(alice);
        vm.expectRevert(GroupRegistry.InvalidBatchEncoding.selector);
        reg.commitFullBatch(1, GROUP, 0, keccak256("root0"), 0, 0, entries, alice, _keyHash(alice, PUB_A));
    }

    function test_fullBatchRejectsAWrongRootAndNonce() public {
        _create();
        GroupRegistry.BatchEntry[] memory entries = _entries(alice, bob);
        vm.startPrank(alice);
        vm.expectRevert(GroupRegistry.StaleEpoch.selector);
        reg.commitFullBatch(1, GROUP, 0, keccak256("wrong-root"), 0, 0, entries, alice, _keyHash(alice, PUB_A));
        vm.expectRevert(GroupRegistry.StaleEpoch.selector);
        reg.commitFullBatch(1, GROUP, 0, keccak256("root0"), 1, 0, entries, alice, _keyHash(alice, PUB_A));
        vm.stopPrank();
    }

    function test_fullBatchRejectsUnknownVersionAndNonmember() public {
        _create();
        GroupRegistry.BatchEntry[] memory entries = _entries(alice, bob);
        vm.prank(alice);
        vm.expectRevert(GroupRegistry.InvalidBatchEncoding.selector);
        reg.commitFullBatch(2, GROUP, 0, keccak256("root0"), 0, 0, entries, alice, _keyHash(alice, PUB_A));
        vm.prank(bob);
        vm.expectRevert(GroupRegistry.NotAMember.selector);
        reg.commitFullBatch(1, GROUP, 0, keccak256("root0"), 0, 0, entries, bob, _keyHash(bob, PUB_C));
    }

    function test_groupsAreIndependent() public {
        _create();
        bytes32 other = keccak256("group-two");
        vm.prank(bob);
        reg.createGroup(other, keccak256("root-other"), _members2(), _key0());

        vm.prank(alice);
        reg.commitBatch(GROUP, 0, keccak256("c1"), alice, _keyHash(alice, PUB_A));

        // The other group's counter is untouched.
        assertEq(reg.groupOf(other).batchCount, 0);
        assertEq(reg.groupOf(GROUP).batchCount, 1);
    }
}

contract MembershipRootTest is Test {
    MembershipRoot rooter;

    function setUp() public {
        rooter = new MembershipRoot();
    }

    function _leaf(address account, bytes32 kindId, bytes memory pubkey) internal pure returns (bytes memory) {
        return abi.encode(account, kindId, pubkey);
    }

    function test_rootIsOrderInsensitive() public {
        bytes[] memory a = new bytes[](2);
        a[0] = _leaf(address(0x11), keccak256("k"), hex"aa");
        a[1] = _leaf(address(0x22), keccak256("k"), hex"bb");

        bytes[] memory b = new bytes[](2);
        b[0] = a[1];
        b[1] = a[0];

        assertEq(rooter.root(a), rooter.root(b));
    }

    function test_rootChangesWhenAKeyChanges() public {
        bytes[] memory a = new bytes[](1);
        a[0] = _leaf(address(0x11), keccak256("k"), hex"aa");
        bytes[] memory b = new bytes[](1);
        b[0] = _leaf(address(0x11), keccak256("k"), hex"cc");
        assertTrue(rooter.root(a) != rooter.root(b));
    }
}
/// A stand-in for prawna's BlobGate `requireLive(address)`: reverts while `dead`.
contract FakeBlobGate {
    bool public dead;
    function setDead(bool d) external { dead = d; }
    function requireLive(address) external view {
        require(!dead, "blob gate: stale anchor");
    }
}

contract GroupRegistryBlobGateTest is Test {
    GroupRegistry reg;
    FakeBlobGate gate;
    address anchorApp = address(0xA11CE);

    bytes32 constant GROUP = keccak256("gated-group");
    bytes32 constant KIND = keccak256("x25519.std.rfc.7748");
    bytes PUB_A = hex"aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233";
    bytes PUB_B = hex"bb11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233";
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");

    function setUp() public {
        reg = new GroupRegistry();
        gate = new FakeBlobGate();
        GroupRegistry.MemberRecord[] memory m = new GroupRegistry.MemberRecord[](2);
        m[0] = GroupRegistry.MemberRecord({account: alice, kindId: KIND, pubkey: PUB_A});
        m[1] = GroupRegistry.MemberRecord({account: bob, kindId: KIND, pubkey: PUB_B});
        vm.prank(alice);
        reg.createGroup(GROUP, keccak256("root0"), m, keccak256("k0"));
    }

    function _keyHash(address a, bytes memory pk) internal pure returns (bytes32) {
        return keccak256(abi.encode(KIND, pk));
    }

    function _one() internal view returns (GroupRegistry.BatchEntry[] memory e) {
        e = new GroupRegistry.BatchEntry[](1);
        e[0] = GroupRegistry.BatchEntry({messageIndex: 0, keyHash: _keyHash(alice, PUB_A), account: alice, ciphertext: hex"01"});
    }

    function _commit() internal returns (uint64) {
        return reg.commitFullBatch(1, GROUP, 0, keccak256("root0"), 0, 0, _one(), alice, _keyHash(alice, PUB_A));
    }

    function test_noGateByDefault() public {
        vm.prank(alice);
        assertEq(_commit(), 0, "ungated group commits");
    }

    function test_setBlobGate_onlyMember() public {
        vm.prank(makeAddr("stranger"));
        vm.expectRevert();
        reg.setBlobGate(GROUP, address(gate), anchorApp);
    }

    function test_setBlobGate_recordsAndCanBeDisabled() public {
        vm.prank(alice);
        reg.setBlobGate(GROUP, address(gate), anchorApp);
        assertEq(reg.gateOf(GROUP), address(gate));
        assertEq(reg.anchorAppOf(GROUP), anchorApp);
        vm.prank(alice);
        reg.setBlobGate(GROUP, address(0), address(0));
        assertEq(reg.gateOf(GROUP), address(0));
    }

    function test_gate_blocksWhenNotLive() public {
        vm.prank(alice);
        reg.setBlobGate(GROUP, address(gate), anchorApp);
        gate.setDead(true);
        vm.prank(alice);
        vm.expectRevert();
        _commit();
        assertEq(reg.groupOf(GROUP).batchCount, 0, "no batch recorded while the anchor is stale");
    }

    function test_gate_permitsWhenLive() public {
        vm.prank(alice);
        reg.setBlobGate(GROUP, address(gate), anchorApp);
        gate.setDead(false);
        vm.prank(alice);
        assertEq(_commit(), 0);
        assertEq(reg.groupOf(GROUP).batchCount, 1);
    }
}

/// Ordering regression: the gate check must run BEFORE any state write in
/// commitFullBatch, so a refusal leaves batchCount and the commit store
/// untouched. corelay's smoke asserts `batchCount == 0` after a blocked send
/// and its assertion is only meaningful because of this ordering.
contract GroupRegistryBlobGateOrderingTest is Test {
    GroupRegistry reg;
    FakeBlobGate gate;
    address anchorApp = address(0xA11CE);

    bytes32 constant GROUP = keccak256("ordering-group");
    bytes32 constant KIND = keccak256("x25519.std.rfc.7748");
    bytes PUB_A = hex"aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233";
    bytes PUB_B = hex"bb11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233";
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");

    function setUp() public {
        reg = new GroupRegistry();
        gate = new FakeBlobGate();
        GroupRegistry.MemberRecord[] memory m = new GroupRegistry.MemberRecord[](2);
        m[0] = GroupRegistry.MemberRecord({account: alice, kindId: KIND, pubkey: PUB_A});
        m[1] = GroupRegistry.MemberRecord({account: bob, kindId: KIND, pubkey: PUB_B});
        vm.prank(alice);
        reg.createGroup(GROUP, keccak256("root0"), m, keccak256("k0"));
        vm.prank(alice);
        reg.setBlobGate(GROUP, address(gate), anchorApp);
    }

    function _keyHash(address a, bytes memory pk) internal pure returns (bytes32) {
        return keccak256(abi.encode(KIND, pk));
    }

    function _one() internal view returns (GroupRegistry.BatchEntry[] memory e) {
        e = new GroupRegistry.BatchEntry[](1);
        e[0] = GroupRegistry.BatchEntry({messageIndex: 0, keyHash: _keyHash(alice, PUB_A), account: alice, ciphertext: hex"01"});
    }

    function test_refusedBatchLeavesNoState() public {
        gate.setDead(true);
        vm.prank(alice);
        vm.expectRevert();
        reg.commitFullBatch(1, GROUP, 0, keccak256("root0"), 0, 0, _one(), alice, _keyHash(alice, PUB_A));
        // the ordering guarantee corelay depends on:
        assertEq(reg.groupOf(GROUP).batchCount, 0, "batchCount untouched on refusal");
        // and the commit slot is still empty (a default BatchCommit)
        GroupRegistry.BatchCommit memory c = reg.commitOf(GROUP, 0);
        assertEq(c.commitment, bytes32(0), "no commit recorded on refusal");
    }

    function test_afterRefusalTheNextBatchStillUsesNonceZero() public {
        gate.setDead(true);
        vm.prank(alice);
        vm.expectRevert();
        reg.commitFullBatch(1, GROUP, 0, keccak256("root0"), 0, 0, _one(), alice, _keyHash(alice, PUB_A));

        // once the anchor is live again the same nonce 0 must be accepted
        gate.setDead(false);
        vm.prank(alice);
        uint64 nonce = reg.commitFullBatch(1, GROUP, 0, keccak256("root0"), 0, 0, _one(), alice, _keyHash(alice, PUB_A));
        assertEq(nonce, 0, "refusal did not consume the nonce");
        assertEq(reg.groupOf(GROUP).batchCount, 1);
    }
}
