// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {RegistrySuite} from "./RegistrySuite.sol";
import {Registry} from "../../src/registry/Registry.sol";
import {CorporateActions, ActionKind} from "../../src/registry/CorporateActions.sol";
import {CustodyAttestor} from "../../src/registry/CustodyAttestor.sol";
import {SecurityParams, SecurityKind, Mode, Reason, SecurityStatus} from "../../src/registry/RegistryTypes.sol";

/// @notice "Tokenised everything" (docs/GOLD_NOTES_PLAN.md §14): the same Registry carries
///   U4: shares in a fictional proprietary company (Native): issue, dividend by record date,
///       2-for-1 split, buy-back, consolidation;
///   U5: a receipt over fictional ASX-listed shares held in a custodian's HIN (Custodied):
///       issuance capped by 2-of-3 signed custody statements, and failing closed when stale;
///   U6: a 3-year US$ Conventional Note (Native): semi-annual coupons recorded against a record
///       block, and redemption at maturity.
/// All companies and assets here are fictional.
contract UseCasesTest is RegistrySuite {
    bytes32 internal constant ANN = "ACC-ANN";
    bytes32 internal constant BEN = "ACC-BEN";
    bytes32 internal constant CAT = "ACC-CAT";

    function setUp() public {
        _deploySuite();
        _open(ANN);
        _open(BEN);
        _open(CAT);
    }

    // ===================================================================== U4: shares

    function _shares() internal returns (uint64 s) {
        SecurityParams memory p = _params("WATTLE-ORD", Mode.Native, 0, address(0));
        p.kind = SecurityKind.Share;
        p.currency = "AUD";
        s = nreg.createSecurity(p, "ipfs://constitution-and-share-terms");
        nreg.issue(s, ANN, 600, Reason.Issue, "allotment-1");
        nreg.issue(s, BEN, 300, Reason.Issue, "allotment-1");
        nreg.issue(s, CAT, 100, Reason.Issue, "allotment-1");
    }

    function test_U4_SharesSplitAndConsolidate() public {
        uint64 s = _shares();
        uint256 id = cact.announce(ActionKind.Split, s, s, 0, 1_000, "2-for-1");
        vm.expectRevert(abi.encodeWithSelector(Registry.SecurityIsFrozen.selector, s));
        nreg.transfer(s, ANN, BEN, 1, Reason.Transfer, "during the split");
        bytes32[] memory h = _all();
        cact.process(id, h);
        cact.finish(id);
        assertEq(nreg.balanceOf(s, ANN), 1_200);
        assertEq(nreg.balanceOf(s, BEN), 600);
        assertEq(nreg.balanceOf(s, CAT), 200);
        assertEq(nreg.supplyOf(s), 2_000);

        uint256 id2 = cact.announce(ActionKind.Consolidation, s, s, 1_000, 0, "1-for-2");
        cact.process(id2, h);
        cact.finish(id2);
        assertEq(nreg.balanceOf(s, ANN), 600);
        assertEq(nreg.supplyOf(s), 1_000);
    }

    function test_U4_DividendByRecordBlock() public {
        uint64 s = _shares();
        uint256 recordBlock = vm.getBlockNumber();
        vm.roll(recordBlock + 1);
        nreg.transfer(s, ANN, BEN, 100, Reason.Transfer, "after the record date"); // doesn't change entitlements
        // the Registrar builds the list from balanceOfAt(recordBlock): A$0.50 a share, in cents
        bytes32[] memory leaves = new bytes32[](3);
        leaves[0] = _leaf(ANN, nreg.balanceOfAt(s, ANN, recordBlock) * 50);
        leaves[1] = _leaf(BEN, nreg.balanceOfAt(s, BEN, recordBlock) * 50);
        leaves[2] = _leaf(CAT, nreg.balanceOfAt(s, CAT, recordBlock) * 50);
        (bytes32 root, bytes32[][] memory proofs) = _tree3(leaves);
        uint256 id = cact.announceCash(s, uint64(recordBlock), "AUD", 50_000, root, "div-1", "ipfs://div-1");
        cact.confirmPayment(id, ANN, 30_000, proofs[0], "bank-ref-ann");
        vm.expectRevert(CorporateActions.BadProof.selector);
        cact.confirmPayment(id, BEN, 20_000, proofs[1], "post-record amount");
        cact.confirmPayment(id, BEN, 15_000, proofs[1], "bank-ref-ben");
        vm.expectRevert(abi.encodeWithSelector(CorporateActions.AlreadyPaid.selector, ANN));
        cact.confirmPayment(id, ANN, 30_000, proofs[0], "twice");
        assertTrue(cact.isPaid(id, ANN));
        assertEq(cact.cashAction(id).paid, 45_000);
    }

    function test_U4_BuyBackCancels() public {
        uint64 s = _shares();
        nreg.cancel(s, CAT, 100, Reason.Cancel, "buy-back-agreement");
        assertEq(nreg.supplyOf(s), 900);
        assertEq(nreg.balanceOf(s, CAT), 0);
    }

    // ===================================================================== U5: receipts over custodied shares

    function test_U5_CustodiedReceiptsCappedBySignedStatements() public {
        SecurityParams memory p = _params("XYZ-RCPT", Mode.Custodied, 0, address(custody));
        p.kind = SecurityKind.Other;
        p.currency = "AUD";
        uint64 s = nreg.createSecurity(p, "ipfs://receipt-terms");
        (address s1, uint256 k1) = makeAddrAndKey("custodian-signer-1");
        (address s2, uint256 k2) = makeAddrAndKey("custodian-signer-2");
        (address s3,) = makeAddrAndKey("custodian-signer-3");
        custody.setSigner(s, s1, true);
        custody.setSigner(s, s2, true);
        custody.setSigner(s, s3, true);
        custody.configure(s, "CUSTODIAN-HIN-1", 2, 2 days);

        vm.expectRevert(abi.encodeWithSelector(Registry.ExceedsBacking.selector, s, 10, 0));
        nreg.issue(s, ANN, 10, Reason.Issue, "nothing attested yet");

        CustodyAttestor.CustodyStatement memory st = CustodyAttestor.CustodyStatement(
            s,
            "CUSTODIAN-HIN-1",
            5_000,
            uint64(block.timestamp),
            keccak256("holding statement"),
            uint64(block.timestamp + 1 hours)
        );
        (address[] memory who, bytes[] memory sigs) = _sign2(st, s1, k1, s2, k2);
        custody.submit(st, who, sigs);
        nreg.issue(s, ANN, 4_000, Reason.Issue, "deposit-1");
        vm.expectRevert(abi.encodeWithSelector(Registry.ExceedsBacking.selector, s, 5_001, 5_000));
        nreg.issue(s, BEN, 1_001, Reason.Issue, "over the custody holding");

        vm.warp(block.timestamp + 3 days); // the custodian stops reporting
        vm.expectRevert(abi.encodeWithSelector(Registry.ExceedsBacking.selector, s, 4_001, 0));
        nreg.issue(s, BEN, 1, Reason.Issue, "stale statement fails closed");
    }

    function test_U5_OneSignatureIsNotEnough() public {
        uint64 s = nreg.createSecurity(_params("XYZ-RCPT", Mode.Custodied, 0, address(custody)), "ipfs://r");
        (address s1, uint256 k1) = makeAddrAndKey("custodian-signer-1");
        (address s2,) = makeAddrAndKey("custodian-signer-2");
        custody.setSigner(s, s1, true);
        custody.setSigner(s, s2, true);
        custody.configure(s, "HIN", 2, 1 days);
        CustodyAttestor.CustodyStatement memory st = CustodyAttestor.CustodyStatement(
            s, "HIN", 100, uint64(block.timestamp), keccak256("x"), uint64(block.timestamp + 1 hours)
        );
        bytes32 digest = _custodyDigest(st);
        (uint8 v, bytes32 r, bytes32 sg) = vm.sign(k1, digest);
        address[] memory who = new address[](1);
        bytes[] memory sigs = new bytes[](1);
        (who[0], sigs[0]) = (s1, abi.encodePacked(r, sg, v));
        vm.expectRevert(abi.encodeWithSelector(CustodyAttestor.BelowThreshold.selector, 1, 2));
        custody.submit(st, who, sigs);
    }

    // ===================================================================== U6: a 3-year US$ Conventional Note

    function test_U6_ConventionalNoteCouponsAndRedemption() public {
        SecurityParams memory p = _params("RCHUSD29", Mode.Native, 2, address(0)); // face value in US cents
        p.currency = "USD";
        p.maturity = uint64(block.timestamp + 3 * 365 days);
        uint64 s = nreg.createSecurity(p, "ipfs://pricing-supplement-RCHUSD29");
        nreg.issue(s, ANN, 1_000_000_00, Reason.Issue, "subscription-ann"); // US$1,000,000
        nreg.issue(s, BEN, 500_000_00, Reason.Issue, "subscription-ben"); // US$500,000

        // a semi-annual coupon at an assumed [ ]% (here 4.00% a half-year, an illustration only)
        uint256 recordBlock = vm.getBlockNumber();
        vm.roll(recordBlock + 1);
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = _leaf(ANN, 40_000_00);
        leaves[1] = _leaf(BEN, 20_000_00);
        bytes32 root = _hashPair(leaves[0], leaves[1]);
        uint256 cid = cact.announceCash(s, uint64(recordBlock), "USD", 60_000_00, root, "coupon-1", "ipfs://coupon-1");
        bytes32[] memory proofAnn = new bytes32[](1);
        proofAnn[0] = leaves[1];
        cact.confirmPayment(cid, ANN, 40_000_00, proofAnn, "swift-ref-1");

        // redemption at par at maturity: every holding debited, the cash paid off-chain
        vm.warp(p.maturity);
        uint256 id = cact.announce(ActionKind.Redemption, s, 0, 1_500_000_00, 0, "maturity");
        bytes32[] memory h = new bytes32[](2);
        (h[0], h[1]) = (ANN, BEN);
        cact.process(id, h);
        cact.finish(id);
        assertEq(nreg.supplyOf(s), 0);
        nreg.setStatus(s, SecurityStatus.Matured);
        vm.expectRevert(abi.encodeWithSelector(Registry.SecurityNotActive.selector, s));
        nreg.issue(s, ANN, 1, Reason.Issue, "after maturity");
    }

    function test_AnnouncerCannotTouchATwoFormSeries() public {
        uint64 s = nreg.createSecurity(_params("EEAU2028", Mode.TwoForm, 6, address(forms)), "ipfs://s");
        uint64 n = _shares();
        vm.expectRevert(abi.encodeWithSelector(CorporateActions.NotModule.selector, s));
        cact.announce(ActionKind.Distribution, n, s, 0, 100, "unbacked Notes");
    }

    // ===================================================================== helpers

    function _all() internal pure returns (bytes32[] memory h) {
        h = new bytes32[](3);
        (h[0], h[1], h[2]) = (ANN, BEN, CAT);
    }

    function _leaf(bytes32 acct, uint256 amount) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(acct, amount))));
    }

    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    /// A 3-leaf tree: root = H(H(l0, l1), l2).
    function _tree3(bytes32[] memory l) internal pure returns (bytes32 root, bytes32[][] memory proofs) {
        bytes32 n01 = _hashPair(l[0], l[1]);
        root = _hashPair(n01, l[2]);
        proofs = new bytes32[][](3);
        proofs[0] = new bytes32[](2);
        (proofs[0][0], proofs[0][1]) = (l[1], l[2]);
        proofs[1] = new bytes32[](2);
        (proofs[1][0], proofs[1][1]) = (l[0], l[2]);
        proofs[2] = new bytes32[](1);
        proofs[2][0] = n01;
    }

    function _custodyDigest(CustodyAttestor.CustodyStatement memory st) internal view returns (bytes32) {
        return _typed(
            _domain("EigenGold CustodyAttestor", address(custody)),
            keccak256(
                abi.encode(
                    custody.STATEMENT_TYPEHASH(),
                    st.security,
                    st.custodian,
                    st.amount,
                    st.asOf,
                    st.statementHash,
                    st.deadline
                )
            )
        );
    }

    function _sign2(CustodyAttestor.CustodyStatement memory st, address a, uint256 ka, address b, uint256 kb)
        internal
        view
        returns (address[] memory who, bytes[] memory sigs)
    {
        bytes32 digest = _custodyDigest(st);
        who = new address[](2);
        sigs = new bytes[](2);
        (address lo, uint256 klo, address hi, uint256 khi) = a < b ? (a, ka, b, kb) : (b, kb, a, ka);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(klo, digest);
        (who[0], sigs[0]) = (lo, abi.encodePacked(r, s, v));
        (v, r, s) = vm.sign(khi, digest);
        (who[1], sigs[1]) = (hi, abi.encodePacked(r, s, v));
    }
}
