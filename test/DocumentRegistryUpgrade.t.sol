// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test, Vm} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";

import {DocumentRegistry} from "../src/DocumentRegistry.sol";
import {DocumentRegistryV1} from "./legacy/DocumentRegistryV1.sol";

/// @notice The WM-31 upgrade of DocumentRegistry (EG-3, EG-4, Q2): state kept
/// across the upgrade from the deployed implementation, batch roots in their
/// own mapping, admin-assigned namespaces, coded reasons.
contract DocumentRegistryUpgradeTest is Test {
    address admin = makeAddr("admin");
    address eg = makeAddr("eigengold-registrar");
    address depono = makeAddr("depono-registrar");
    address reviewer = makeAddr("reviewer");
    address enforcer = makeAddr("enforcer");

    bytes32 constant MINE = keccak256("ironwattle-hill");
    bytes32 constant NS_EG = keccak256("eigen.earth/owm");
    bytes32 constant NS_DEPONO = keccak256("depono.xyz");
    bytes32 constant JORC = "JORC_RESOURCE";
    bytes32 constant DOC_A = keccak256("doc A");
    bytes32 constant DOC_B = keccak256("doc B");
    bytes32 constant DOC_C = keccak256("doc C");
    bytes32 constant ROOT = keccak256("batch root 1");

    DocumentRegistry reg; // the proxy, typed as v2

    function _deployV1() internal returns (address proxy) {
        DocumentRegistryV1 impl = new DocumentRegistryV1();
        proxy = address(new ERC1967Proxy(address(impl), abi.encodeCall(DocumentRegistryV1.initialize, (admin))));
        DocumentRegistryV1 v1 = DocumentRegistryV1(proxy);
        vm.startPrank(admin);
        v1.grantRole(v1.REGISTRAR_ROLE(), eg);
        v1.grantRole(v1.REVIEWER_ROLE(), reviewer);
        v1.grantRole(v1.ENFORCER_ROLE(), enforcer);
        vm.stopPrank();
        // v1 state: A valid then superseded by B, C invalid.
        vm.startPrank(eg);
        v1.register(DOC_A, MINE, JORC, "enc://a");
        v1.register(DOC_B, MINE, JORC, "enc://b");
        v1.register(DOC_C, MINE, "LEGAL_OPINION", "enc://c");
        v1.supersede(DOC_A, DOC_B);
        vm.stopPrank();
        vm.prank(enforcer);
        v1.invalidate(DOC_C, keccak256("case-1"), "fraud");
    }

    function _upgrade(address proxy) internal {
        DocumentRegistry impl2 = new DocumentRegistry();
        vm.prank(admin);
        DocumentRegistry(proxy).upgradeToAndCall(address(impl2), "");
        reg = DocumentRegistry(proxy);
    }

    function setUp() public {
        address proxy = _deployV1();
        _upgrade(proxy);
        vm.startPrank(admin);
        reg.grantRole(reg.BATCH_REGISTRAR_ROLE(), eg);
        reg.grantRole(reg.BATCH_REGISTRAR_ROLE(), depono);
        reg.grantRole(reg.REGISTRAR_ROLE(), depono);
        reg.assignNamespace(NS_EG, eg);
        reg.assignNamespace(NS_DEPONO, depono);
        vm.stopPrank();
    }

    // ------------------------------------------------------------- upgrade

    function test_upgradePreservesState() public view {
        assertEq(reg.version(), 2);
        assertEq(uint8(reg.statusOf(DOC_A)), uint8(DocumentRegistry.Status.Superseded));
        assertEq(uint8(reg.statusOf(DOC_B)), uint8(DocumentRegistry.Status.Valid));
        assertEq(uint8(reg.statusOf(DOC_C)), uint8(DocumentRegistry.Status.Invalid));
        assertTrue(reg.isValid(DOC_B));
        assertEq(reg.mineOf(DOC_C), MINE, "mineOf alias");
        assertEq(reg.namespaceOf(DOC_C), MINE);
        assertEq(reg.invalidCount(MINE), 1);
        DocumentRegistry.Document memory a = reg.getDocument(DOC_A);
        assertEq(a.namespace, MINE);
        assertEq(a.docType, JORC);
        assertEq(a.supersededBy, DOC_B);
        assertEq(a.registeredBy, eg);
        assertEq(a.uri, "enc://a");
        assertEq(reg.getDocument(DOC_C).caseId, keccak256("case-1"));
        assertTrue(reg.hasRole(reg.REGISTRAR_ROLE(), eg));
        assertTrue(reg.hasRole(reg.ENFORCER_ROLE(), enforcer));
        assertTrue(reg.hasRole(reg.DEFAULT_ADMIN_ROLE(), admin));
    }

    /// The new mappings sit in the two slots taken from the gap (2 and 3), and
    /// v1's slots 0 and 1 still resolve: storage layout unchanged.
    function test_storageSlots() public {
        vm.prank(eg);
        reg.registerBatchRoot(NS_EG, ROOT, 3, "owm://eg/batch/1");
        bytes32 batchSlot = keccak256(abi.encode(ROOT, uint256(2)));
        assertEq(vm.load(address(reg), batchSlot), NS_EG, "Batch.namespace at slot 2");
        bytes32 ownerSlot = keccak256(abi.encode(NS_EG, uint256(3)));
        assertEq(address(uint160(uint256(vm.load(address(reg), ownerSlot)))), eg, "namespaceOwner at slot 3");
        bytes32 docSlot = keccak256(abi.encode(DOC_C, uint256(0)));
        assertEq(vm.load(address(reg), docSlot), MINE, "Document.namespace still at slot 0");
        bytes32 invSlot = keccak256(abi.encode(MINE, uint256(1)));
        assertEq(uint256(vm.load(address(reg), invSlot)), 1, "invalidCount still at slot 1");
    }

    function test_upgradeOnlyByUpgrader() public {
        DocumentRegistry impl3 = new DocumentRegistry();
        vm.expectRevert();
        vm.prank(eg);
        reg.upgradeToAndCall(address(impl3), "");
    }

    // ---------------------------------------------------------- batch roots

    function test_registerBatchRoot() public {
        vm.expectEmit(true, true, false, true, address(reg));
        emit DocumentRegistry.BatchRootRegistered(NS_EG, ROOT, 3, eg, "owm://eg/batch/1");
        vm.prank(eg);
        reg.registerBatchRoot(NS_EG, ROOT, 3, "owm://eg/batch/1");
        (bytes32 ns, uint64 count, uint64 at, address registrar) = reg.batchOf(ROOT);
        assertEq(ns, NS_EG);
        assertEq(count, 3);
        assertEq(at, uint64(block.timestamp));
        assertEq(registrar, eg);
        assertTrue(reg.isBatchRoot(ROOT));
    }

    function test_batchRootIsIdempotentByRevert() public {
        vm.startPrank(eg);
        reg.registerBatchRoot(NS_EG, ROOT, 3, "owm://eg/batch/1");
        vm.expectRevert(abi.encodeWithSelector(DocumentRegistry.BatchAlreadyRegistered.selector, ROOT));
        reg.registerBatchRoot(NS_EG, ROOT, 3, "owm://eg/batch/1");
        vm.stopPrank();
        (, uint64 count,,) = reg.batchOf(ROOT);
        assertEq(count, 3, "first registration stands");
    }

    /// A root never enters the per-digest status machinery.
    function test_batchRootNeverInStatus() public {
        vm.prank(eg);
        reg.registerBatchRoot(NS_EG, ROOT, 3, "owm://eg/batch/1");
        assertEq(uint8(reg.statusOf(ROOT)), uint8(DocumentRegistry.Status.None));
        assertFalse(reg.isValid(ROOT));
        assertEq(reg.mineOf(ROOT), bytes32(0));
        vm.expectRevert(abi.encodeWithSelector(DocumentRegistry.UnknownDocument.selector, ROOT));
        vm.prank(reviewer);
        reg.dispute(ROOT, keccak256("case"), "x");
        vm.expectRevert(abi.encodeWithSelector(DocumentRegistry.UnknownDocument.selector, ROOT));
        vm.prank(enforcer);
        reg.invalidateCoded(ROOT, keccak256("case"), "FRAUD");
    }

    function test_unknownRootReadsZero() public view {
        (bytes32 ns, uint64 count, uint64 at, address registrar) = reg.batchOf(keccak256("nope"));
        assertEq(ns, 0);
        assertEq(count, 0);
        assertEq(at, 0);
        assertEq(registrar, address(0));
    }

    function test_batchRootRejectsBadInput() public {
        vm.startPrank(eg);
        vm.expectRevert(DocumentRegistry.EmptyBatch.selector);
        reg.registerBatchRoot(NS_EG, ROOT, 0, "owm://eg/batch/1");
        vm.expectRevert(DocumentRegistry.ZeroId.selector);
        reg.registerBatchRoot(NS_EG, bytes32(0), 1, "");
        vm.expectRevert(DocumentRegistry.ZeroId.selector);
        reg.registerBatchRoot(bytes32(0), ROOT, 1, "");
        vm.stopPrank();
    }

    // ------------------------------------------------------------ namespaces

    function test_otherRegistrarsNamespaceRefused() public {
        vm.expectRevert(abi.encodeWithSelector(DocumentRegistry.NotNamespaceOwner.selector, NS_EG, depono));
        vm.prank(depono);
        reg.registerBatchRoot(NS_EG, ROOT, 1, "owm://depono/batch/1");
        vm.prank(depono);
        reg.registerBatchRoot(NS_DEPONO, ROOT, 1, "owm://depono/batch/1");
        (bytes32 ns,,, address registrar) = reg.batchOf(ROOT);
        assertEq(ns, NS_DEPONO);
        assertEq(registrar, depono);
    }

    function test_unassignedNamespaceRefusedForBatches() public {
        bytes32 nsFree = keccak256("nobody");
        vm.expectRevert(abi.encodeWithSelector(DocumentRegistry.NotNamespaceOwner.selector, nsFree, eg));
        vm.prank(eg);
        reg.registerBatchRoot(nsFree, ROOT, 1, "");
    }

    function test_batchRoleRequired() public {
        address stranger = makeAddr("stranger");
        vm.prank(admin);
        reg.assignNamespace(keccak256("s"), stranger);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, reg.BATCH_REGISTRAR_ROLE()
            )
        );
        vm.prank(stranger);
        reg.registerBatchRoot(keccak256("s"), ROOT, 1, "");
    }

    /// Individual registration in an ASSIGNED namespace is the owner's only;
    /// unassigned namespaces (EigenGold's mine slots) work as in v1.
    function test_registerRespectsAssignedNamespace() public {
        vm.expectRevert(abi.encodeWithSelector(DocumentRegistry.NotNamespaceOwner.selector, NS_DEPONO, eg));
        vm.prank(eg);
        reg.register(keccak256("d1"), NS_DEPONO, "OWM_ATTESTATION", "");
        vm.prank(depono);
        reg.register(keccak256("d1"), NS_DEPONO, "OWM_ATTESTATION", "");
        vm.prank(eg);
        reg.register(keccak256("d2"), MINE, JORC, "enc://d2");
        assertEq(reg.mineOf(keccak256("d2")), MINE);
    }

    function test_assignNamespaceOnlyAdmin() public {
        vm.expectRevert();
        vm.prank(eg);
        reg.assignNamespace(keccak256("x"), eg);
        vm.recordLogs();
        vm.prank(admin);
        reg.assignNamespace(NS_EG, depono);
        assertEq(reg.namespaceOwner(NS_EG), depono);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].topics[0], DocumentRegistry.NamespaceAssigned.selector);
        assertEq(address(uint160(uint256(logs[0].topics[2]))), eg, "previous owner");
    }

    // ---------------------------------------------------------- coded reasons

    function test_codedReasonsEmitTheCode() public {
        bytes32 caseId = keccak256("case-2");
        vm.expectEmit(true, true, true, true, address(reg));
        emit DocumentRegistry.DocumentStatusChanged(
            DOC_B, MINE, DocumentRegistry.Status.Valid, DocumentRegistry.Status.Disputed, caseId, "CP_CONCERN"
        );
        vm.prank(reviewer);
        reg.disputeCoded(DOC_B, caseId, "CP_CONCERN");

        vm.prank(enforcer);
        reg.clearDisputeCoded(DOC_B, caseId, "CLEARED");
        assertEq(uint8(reg.statusOf(DOC_B)), uint8(DocumentRegistry.Status.Valid));

        vm.prank(enforcer);
        reg.invalidateCoded(DOC_B, caseId, "FRAUD");
        assertEq(reg.invalidCount(MINE), 2);
        assertEq(reg.getDocument(DOC_B).caseId, caseId);

        vm.prank(admin);
        reg.reinstateCoded(DOC_B, caseId, "ERROR_CORRECTED");
        assertEq(uint8(reg.statusOf(DOC_B)), uint8(DocumentRegistry.Status.Valid));
        assertEq(reg.invalidCount(MINE), 1);
    }

    function test_supersedeCoded() public {
        bytes32 docD = keccak256("doc D");
        vm.startPrank(eg);
        reg.register(docD, MINE, JORC, "enc://d");
        vm.expectEmit(true, true, true, true, address(reg));
        emit DocumentRegistry.DocumentStatusChanged(
            DOC_B, MINE, DocumentRegistry.Status.Valid, DocumentRegistry.Status.Superseded, keccak256("c3"), "NEW_VERSION"
        );
        reg.supersedeCoded(DOC_B, docD, keccak256("c3"), "NEW_VERSION");
        vm.stopPrank();
        assertEq(reg.getDocument(DOC_B).supersededBy, docD);
    }

    function test_fullWidthCode() public {
        bytes32 code = 0x4142434445464748494a4b4c4d4e4f505152535455565758595a303132333435; // 32 bytes, no zero
        vm.recordLogs();
        vm.prank(reviewer);
        reg.disputeCoded(DOC_B, keccak256("c"), code);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        (,, string memory reason) = abi.decode(logs[0].data, (uint8, uint8, string));
        assertEq(bytes(reason).length, 32);
        assertEq(reason, "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345");
    }

    function test_stringVariantsStillWork() public {
        vm.prank(reviewer);
        reg.dispute(DOC_B, keccak256("c"), "free text kept for existing callers");
        assertEq(uint8(reg.statusOf(DOC_B)), uint8(DocumentRegistry.Status.Disputed));
    }
}
