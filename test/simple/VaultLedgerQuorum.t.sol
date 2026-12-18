// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {Test} from "forge-std/Test.sol";

import {VaultLedger} from "../../src/simple/VaultLedger.sol";
import {Wallet1271} from "./SimpleBase.sol";

/// @notice k-of-m vault signatures on the VaultLedger (D24 as amended 18 Nov 2026): a receipt
/// or release counts only with k distinct signers of the named vault; one compromised vault
/// key is not enough. Default k = 2. Every message also carries the issuer's approval (amended
/// 19 Nov 2026; here one EOA approver, k' = 1; VaultLedgerIssuer.t.sol covers its rules). No
/// vault token is set, so releases skip the backing check (VaultLedger.t.sol covers that).
contract VaultLedgerQuorumTest is Test {
    bytes32 internal constant GOLD = "gold";
    bytes32 internal constant LOT = "ABC-LOT-1";
    bytes32 internal constant VAULT = "vault-A";

    VaultLedger internal ledger;
    address internal signer;
    uint256 internal signerKey;
    address internal signer2;
    uint256 internal signerKey2;
    address internal approver;
    uint256 internal approverKey;

    function setUp() public {
        (signer, signerKey) = makeAddrAndKey("vaultSigner");
        (signer2, signerKey2) = makeAddrAndKey("vaultSigner2");
        (approver, approverKey) = makeAddrAndKey("rch-approver");
        ledger = VaultLedger(
            address(
                new ERC1967Proxy(address(new VaultLedger()), abi.encodeCall(VaultLedger.initialize, (address(this), 0)))
            )
        );
        ledger.grantRole(ledger.LOT_OPERATOR_ROLE(), address(this));
        ledger.setVault(VAULT, true, "vault-A record");
        ledger.setIssuerApprover(approver, true);
        ledger.setVaultSigner(VAULT, signer, true);
        ledger.setVaultSigner(VAULT, signer2, true);
        ledger.openLot(GOLD, 2028, 7, LOT, 1_000e18);
    }

    function _receipt(uint256 amount, bytes32 bars) internal view returns (VaultLedger.VaultReceipt memory) {
        return VaultLedger.VaultReceipt(
            VAULT, GOLD, 2028, 7, LOT, amount, bars, uint64(block.timestamp), uint64(block.timestamp + 1 hours)
        );
    }

    function _release(uint256 amount, bytes32 ref) internal view returns (VaultLedger.VaultRelease memory) {
        return VaultLedger.VaultRelease(
            VAULT, GOLD, 2028, 7, LOT, amount, "bars-out", "REDEMPTION", ref, uint64(block.timestamp), uint64(block.timestamp + 1 hours)
        );
    }

    function receiptDigestOf(VaultLedger.VaultReceipt calldata r) external view returns (bytes32) {
        return ledger.receiptDigest(r);
    }

    function releaseDigestOf(VaultLedger.VaultRelease calldata r) external view returns (bytes32) {
        return ledger.releaseDigest(r);
    }

    function _signReceipt(VaultLedger.VaultReceipt memory r, uint256 pk) internal view returns (bytes memory) {
        return _raw(pk, this.receiptDigestOf(r));
    }

    function _signRelease(VaultLedger.VaultRelease memory r, uint256 pk) internal view returns (bytes memory) {
        return _raw(pk, this.releaseDigestOf(r));
    }

    function _a(address x) internal pure returns (address[] memory y) {
        y = new address[](1);
        y[0] = x;
    }

    function _b(bytes memory x) internal pure returns (bytes[] memory y) {
        y = new bytes[](1);
        y[0] = x;
    }

    /// Two vault signers plus the issuer approver, all sorted ascending by address.
    function _pair(bytes32 digest, address a, uint256 ka, address b, uint256 kb)
        internal
        view
        returns (address[] memory signers, bytes[] memory sigs)
    {
        address[] memory who = new address[](3);
        uint256[] memory keys = new uint256[](3);
        (who[0], who[1], who[2]) = (a, b, approver);
        (keys[0], keys[1], keys[2]) = (ka, kb, approverKey);
        return _sorted(digest, who, keys);
    }

    /// One vault signer plus the issuer approver, sorted.
    function _single(bytes32 digest, address a, uint256 ka)
        internal
        view
        returns (address[] memory signers, bytes[] memory sigs)
    {
        address[] memory who = new address[](2);
        uint256[] memory keys = new uint256[](2);
        (who[0], who[1]) = (a, approver);
        (keys[0], keys[1]) = (ka, approverKey);
        return _sorted(digest, who, keys);
    }

    function _sorted(bytes32 digest, address[] memory who, uint256[] memory keys)
        internal
        pure
        returns (address[] memory signers, bytes[] memory sigs)
    {
        for (uint256 i = 1; i < who.length; ++i) {
            for (uint256 j = i; j > 0 && who[j - 1] > who[j]; --j) {
                (who[j - 1], who[j]) = (who[j], who[j - 1]);
                (keys[j - 1], keys[j]) = (keys[j], keys[j - 1]);
            }
        }
        signers = who;
        sigs = new bytes[](who.length);
        for (uint256 i; i < who.length; ++i) {
            sigs[i] = _raw(keys[i], digest);
        }
    }

    function _raw(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(rr, s, v);
    }

    function test_FreshLedgerDefaultsToTwo() public {
        VaultLedger fresh = VaultLedger(
            address(
                new ERC1967Proxy(address(new VaultLedger()), abi.encodeCall(VaultLedger.initialize, (address(this), 0)))
            )
        );
        assertEq(fresh.threshold(VAULT), 2);
        assertEq(fresh.issuerThreshold(), 1);
        assertEq(fresh.issuerApproverCount(), 0);
        assertFalse(fresh.vault(VAULT).registered);
    }

    function test_TwoDistinctSignersConfirmAndBothAreNamed() public {
        VaultLedger.VaultReceipt memory r = _receipt(100e18, "bars-a");
        bytes32 d = this.receiptDigestOf(r);
        (address[] memory signers, bytes[] memory sigs) = _pair(d, signer, signerKey, signer2, signerKey2);
        vm.expectEmit(true, true, true, true, address(ledger));
        emit VaultLedger.VaultReceiptConfirmed(GOLD, LOT, d, VAULT, 100e18, "bars-a", signers, 100e18);
        ledger.confirmReceipt(r, signers, sigs);
        assertEq(ledger.holdingsOf(GOLD), 100e18);
        assertEq(ledger.vaultHoldingsOf(VAULT, GOLD), 100e18);
    }

    function test_OneSignatureIsNotEnough() public {
        VaultLedger.VaultReceipt memory r = _receipt(100e18, "bars-a");
        (address[] memory signers, bytes[] memory sigs) = _single(this.receiptDigestOf(r), signer, signerKey);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.TooFewSignatures.selector, 1, 2));
        ledger.confirmReceipt(r, signers, sigs);
    }

    function test_DuplicateUnsortedUnregisteredOrBadSignaturesRefused() public {
        VaultLedger.VaultReceipt memory r = _receipt(100e18, "bars-a");
        bytes32 d = this.receiptDigestOf(r);
        address[] memory dup = new address[](2);
        bytes[] memory dsig = new bytes[](2);
        dup[0] = signer;
        dup[1] = signer;
        dsig[0] = _raw(signerKey, d);
        dsig[1] = dsig[0];
        if (approver < signer) {
            (dup, dsig) = _prepend(approver, _raw(approverKey, d), dup, dsig);
        }
        vm.expectRevert(VaultLedger.SignersNotSorted.selector);
        ledger.confirmReceipt(r, dup, dsig);

        (address[] memory signers, bytes[] memory sigs) = _pair(d, signer, signerKey, signer2, signerKey2);
        (signers[0], signers[1]) = (signers[1], signers[0]);
        (sigs[0], sigs[1]) = (sigs[1], sigs[0]);
        vm.expectRevert(VaultLedger.SignersNotSorted.selector);
        ledger.confirmReceipt(r, signers, sigs);

        (address mallory, uint256 malloryKey) = makeAddrAndKey("mallory");
        (signers, sigs) = _pair(d, signer, signerKey, mallory, malloryKey);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.NotVaultSigner.selector, mallory));
        ledger.confirmReceipt(r, signers, sigs);

        (signers, sigs) = _pair(d, signer, signerKey, signer2, malloryKey); // signer2's slot, wrong key
        vm.expectRevert(VaultLedger.BadSignature.selector);
        ledger.confirmReceipt(r, signers, sigs);

        vm.expectRevert(VaultLedger.LengthMismatch.selector);
        ledger.confirmReceipt(r, signers, _b(sigs[0]));
    }

    function _prepend(address a, bytes memory sa, address[] memory xs, bytes[] memory ss)
        internal
        pure
        returns (address[] memory ys, bytes[] memory ts)
    {
        ys = new address[](xs.length + 1);
        ts = new bytes[](xs.length + 1);
        ys[0] = a;
        ts[0] = sa;
        for (uint256 i; i < xs.length; ++i) {
            ys[i + 1] = xs[i];
            ts[i + 1] = ss[i];
        }
    }

    /// A contract wallet (a Safe) counts as one signer through ERC-1271.
    function test_ContractWalletIsOneOfTheQuorum() public {
        (address owner, uint256 ownerKey) = makeAddrAndKey("safe-owner");
        Wallet1271 w = new Wallet1271(owner);
        ledger.setVaultSigner(VAULT, address(w), true);
        VaultLedger.VaultReceipt memory r = _receipt(50e18, "bars-w");
        bytes32 d = this.receiptDigestOf(r);
        (address[] memory signers, bytes[] memory sigs) = _pair(d, address(w), ownerKey, signer2, signerKey2);
        ledger.confirmReceipt(r, signers, sigs);
        assertEq(ledger.holdingsOf(GOLD), 50e18);
    }

    function test_ReleaseAlsoNeedsTheQuorum() public {
        VaultLedger.VaultReceipt memory r = _receipt(100e18, "bars-a");
        bytes32 d = this.receiptDigestOf(r);
        (address[] memory signers, bytes[] memory sigs) = _pair(d, signer, signerKey, signer2, signerKey2);
        ledger.confirmReceipt(r, signers, sigs);
        VaultLedger.VaultRelease memory out = _release(40e18, "RED-1");
        bytes32 rd = this.releaseDigestOf(out);
        (signers, sigs) = _single(rd, signer, signerKey);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.TooFewSignatures.selector, 1, 2));
        ledger.confirmRelease(out, signers, sigs);
        (signers, sigs) = _pair(rd, signer, signerKey, signer2, signerKey2);
        ledger.confirmRelease(out, signers, sigs);
        assertEq(ledger.holdingsOf(GOLD), 60e18);
    }

    /// Rotation can never leave fewer signers than k, and k is bounded by the signer count.
    function test_RotationAndThresholdBounds() public {
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.BelowThreshold.selector, 1, 2));
        ledger.setVaultSigner(VAULT, signer2, false);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.BadThreshold.selector, 3, 2));
        ledger.setVaultThreshold(VAULT, 3);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.BadThreshold.selector, 0, 2));
        ledger.setVaultThreshold(VAULT, 0);
        (address next,) = makeAddrAndKey("vaultSigner3");
        ledger.setVaultSigner(VAULT, next, true);
        ledger.setVaultSigner(VAULT, signer, false); // add first, then retire: stays at 2
        assertEq(ledger.vault(VAULT).signerCount, 2);
        assertEq(ledger.threshold(VAULT), 2);
        vm.prank(makeAddr("stranger"));
        vm.expectRevert();
        ledger.setVaultThreshold(VAULT, 1);
    }
}
