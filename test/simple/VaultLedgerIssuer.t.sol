// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {Test} from "forge-std/Test.sol";

import {VaultLedger} from "../../src/simple/VaultLedger.sol";
import {Wallet1271} from "./SimpleBase.sol";

/// @dev The vault token's mint surface only (EigenToken's own tests cover its compliance).
contract MockVaultToken {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function mintWithRef(address to, uint256 amount, bytes32) external {
        balanceOf[to] += amount;
        totalSupply += amount;
    }
}

/// @notice Per-vault signer sets and the issuer's approval (D24 as amended 19 Nov 2026, owner:
/// "we hold final approval to issue any coins"). Two registered vaults, A and B, each with its
/// own signers and k (2 of 2); one or more issuer approvers (k' default 1). A receipt or
/// release counts only with k signers of the NAMED vault AND k' issuer approvals over the same
/// digest; a custodian alone, or the issuer alone, can't mint or release.
contract VaultLedgerIssuerTest is Test {
    bytes32 internal constant GOLD = "gold";
    bytes32 internal constant LOT = "LOT-1";
    bytes32 internal constant A = "vault-A";
    bytes32 internal constant B = "vault-B";

    VaultLedger internal ledger;
    address internal a1;
    uint256 internal ka1;
    address internal a2;
    uint256 internal ka2;
    address internal b1;
    uint256 internal kb1;
    address internal b2;
    uint256 internal kb2;
    address internal rch;
    uint256 internal krch;

    function setUp() public {
        (a1, ka1) = makeAddrAndKey("vaultA-1");
        (a2, ka2) = makeAddrAndKey("vaultA-2");
        (b1, kb1) = makeAddrAndKey("vaultB-1");
        (b2, kb2) = makeAddrAndKey("vaultB-2");
        (rch, krch) = makeAddrAndKey("rch-approver");
        ledger = VaultLedger(
            address(
                new ERC1967Proxy(address(new VaultLedger()), abi.encodeCall(VaultLedger.initialize, (address(this), 0)))
            )
        );
        ledger.grantRole(ledger.LOT_OPERATOR_ROLE(), address(this));
        ledger.setVault(A, true, keccak256("vault A record"));
        ledger.setVault(B, true, keccak256("vault B record"));
        ledger.setVaultSigner(A, a1, true);
        ledger.setVaultSigner(A, a2, true);
        ledger.setVaultSigner(B, b1, true);
        ledger.setVaultSigner(B, b2, true);
        ledger.setIssuerApprover(rch, true);
        ledger.openLot(GOLD, 2028, 7, LOT, 1_000e18);
    }

    // ---------------------------------------------------------------- helpers

    function _receipt(bytes32 vaultId, uint256 amount, bytes32 bars) internal view returns (VaultLedger.VaultReceipt memory) {
        return VaultLedger.VaultReceipt(
            vaultId, GOLD, 2028, 7, LOT, amount, bars, uint64(block.timestamp), uint64(block.timestamp + 1 hours)
        );
    }

    function _release(bytes32 vaultId, uint256 amount, bytes32 ref) internal view returns (VaultLedger.VaultRelease memory) {
        return VaultLedger.VaultRelease(
            vaultId,
            GOLD,
            2028,
            7,
            LOT,
            amount,
            "bars-out",
            "REDEMPTION",
            ref,
            uint64(block.timestamp),
            uint64(block.timestamp + 1 hours)
        );
    }

    function rd(VaultLedger.VaultReceipt calldata r) external view returns (bytes32) {
        return ledger.receiptDigest(r);
    }

    function ld(VaultLedger.VaultRelease calldata r) external view returns (bytes32) {
        return ledger.releaseDigest(r);
    }

    /// Signatures over `digest` by `keys` (signer = address of each key unless `who` overrides), sorted.
    function _sigs(bytes32 digest, address[] memory who, uint256[] memory keys)
        internal
        pure
        returns (address[] memory, bytes[] memory sigs)
    {
        for (uint256 i = 1; i < who.length; ++i) {
            for (uint256 j = i; j > 0 && who[j - 1] > who[j]; --j) {
                (who[j - 1], who[j]) = (who[j], who[j - 1]);
                (keys[j - 1], keys[j]) = (keys[j], keys[j - 1]);
            }
        }
        sigs = new bytes[](who.length);
        for (uint256 i; i < who.length; ++i) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(keys[i], digest);
            sigs[i] = abi.encodePacked(r, s, v);
        }
        return (who, sigs);
    }

    function _three(bytes32 d, address x, uint256 kx, address y, uint256 ky, address z, uint256 kz)
        internal
        pure
        returns (address[] memory, bytes[] memory)
    {
        address[] memory w = new address[](3);
        uint256[] memory k = new uint256[](3);
        (w[0], w[1], w[2]) = (x, y, z);
        (k[0], k[1], k[2]) = (kx, ky, kz);
        return _sigs(d, w, k);
    }

    function _two(bytes32 d, address x, uint256 kx, address y, uint256 ky)
        internal
        pure
        returns (address[] memory, bytes[] memory)
    {
        address[] memory w = new address[](2);
        uint256[] memory k = new uint256[](2);
        (w[0], w[1]) = (x, y);
        (k[0], k[1]) = (kx, ky);
        return _sigs(d, w, k);
    }

    function _one(bytes32 d, address x, uint256 kx) internal pure returns (address[] memory, bytes[] memory) {
        address[] memory w = new address[](1);
        uint256[] memory k = new uint256[](1);
        (w[0], k[0]) = (x, kx);
        return _sigs(d, w, k);
    }

    /// Receive `amount` into `vaultId` with its two signers and RCH's approval.
    function _in(bytes32 vaultId, uint256 amount, bytes32 bars) internal {
        VaultLedger.VaultReceipt memory r = _receipt(vaultId, amount, bars);
        (address x, uint256 kx, address y, uint256 ky) = vaultId == A ? (a1, ka1, a2, ka2) : (b1, kb1, b2, kb2);
        (address[] memory s, bytes[] memory g) = _three(this.rd(r), x, kx, y, ky, rch, krch);
        ledger.confirmReceipt(r, s, g);
    }

    // ------------------------------------------------------------------ tests

    function test_VaultSignersAndIssuerApprovalTogetherConfirm() public {
        _in(A, 100e18, "bars-a");
        assertEq(ledger.holdingsOf(GOLD), 100e18);
        assertEq(ledger.vaultHoldingsOf(A, GOLD), 100e18);
        assertEq(ledger.vaultHoldingsOf(B, GOLD), 0);
        assertEq(ledger.lotHeldIn(ledger.lotKey(GOLD, 2028, 7, LOT), A), 100e18);
    }

    /// The custodian alone (both of its keys) can't confirm a receipt: no issuer approval.
    function test_CustodianAloneCannotIssue() public {
        VaultLedger.VaultReceipt memory r = _receipt(A, 100e18, "bars-a");
        (address[] memory s, bytes[] memory g) = _two(this.rd(r), a1, ka1, a2, ka2);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.NoIssuerApproval.selector, 0, 1));
        ledger.confirmReceipt(r, s, g);
    }

    /// The issuer alone can't confirm a receipt either: no vault attestation.
    function test_IssuerAloneCannotAttestPossession() public {
        VaultLedger.VaultReceipt memory r = _receipt(A, 100e18, "bars-a");
        (address[] memory s, bytes[] memory g) = _one(this.rd(r), rch, krch);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.TooFewSignatures.selector, 0, 2));
        ledger.confirmReceipt(r, s, g);
    }

    /// Vault B's keys can't sign for bars said to be held at vault A, even with RCH's approval.
    function test_WrongVaultsSignerRefused() public {
        VaultLedger.VaultReceipt memory r = _receipt(A, 100e18, "bars-a");
        (address[] memory s, bytes[] memory g) = _three(this.rd(r), b1, kb1, b2, kb2, rch, krch);
        address first = s[0] == rch ? s[1] : s[0];
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.WrongVault.selector, first, B));
        ledger.confirmReceipt(r, s, g);
        // One key of each vault: still refused.
        (s, g) = _three(this.rd(r), a1, ka1, b1, kb1, rch, krch);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.WrongVault.selector, b1, B));
        ledger.confirmReceipt(r, s, g);
    }

    function test_UnknownOrInactiveVault() public {
        VaultLedger.VaultReceipt memory r = _receipt("vault-X", 1e18, "bars");
        (address[] memory s, bytes[] memory g) = _three(this.rd(r), a1, ka1, a2, ka2, rch, krch);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.UnknownVault.selector, bytes32("vault-X")));
        ledger.confirmReceipt(r, s, g);

        _in(A, 10e18, "bars-a");
        ledger.setVault(A, false, keccak256("vault A record"));
        r = _receipt(A, 1e18, "bars-b");
        (s, g) = _three(this.rd(r), a1, ka1, a2, ka2, rch, krch);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.VaultInactive.selector, A));
        ledger.confirmReceipt(r, s, g);
        // An inactive vault can still release (wind-down), with its signers and the approval.
        VaultLedger.VaultRelease memory out = _release(A, 10e18, "RED-1");
        (s, g) = _three(this.ld(out), a1, ka1, a2, ka2, rch, krch);
        ledger.confirmRelease(out, s, g);
        assertEq(ledger.vaultHoldingsOf(A, GOLD), 0);
        // And may lose its keys below k (e.g. a compromised custodian).
        ledger.setVaultSigner(A, a1, false);
        ledger.setVaultSigner(A, a2, false);
        assertEq(ledger.vault(A).signerCount, 0);
    }

    /// An issuer approver is never a vault signer, and a signer belongs to one vault only.
    function test_RoleSeparationEnforced() public {
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.RoleConflict.selector, rch));
        ledger.setVaultSigner(A, rch, true);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.RoleConflict.selector, a1));
        ledger.setIssuerApprover(a1, true);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.SignerInOtherVault.selector, a1, A));
        ledger.setVaultSigner(B, a1, true);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.UnknownVault.selector, bytes32("vault-X")));
        ledger.setVaultSigner("vault-X", makeAddr("x"), true);
        assertEq(ledger.vaultOf(a1), A);
        assertEq(ledger.vaultOf(b1), B);
        assertTrue(ledger.isIssuerApprover(rch));
        assertFalse(ledger.isVaultSigner(rch));
        // Re-registering a signer in its own vault is a no-op on the count.
        ledger.setVaultSigner(A, a1, true);
        assertEq(ledger.vault(A).signerCount, 2);
        // Only the admin manages vaults and approvers.
        vm.startPrank(makeAddr("stranger"));
        vm.expectRevert();
        ledger.setVault(A, true, 0);
        vm.expectRevert();
        ledger.setIssuerApprover(makeAddr("y"), true);
        vm.expectRevert();
        ledger.setIssuerThreshold(1);
        vm.stopPrank();
        vm.expectRevert(VaultLedger.ZeroValue.selector);
        ledger.setVault(0, true, 0);
        vm.expectRevert(VaultLedger.ZeroValue.selector);
        ledger.setIssuerApprover(address(0), true);
    }

    /// Holdings are per vault; a vault can't release more of a lot than IT holds, even when the
    /// lot and the commodity hold enough across vaults.
    function test_ReleaseBeyondThatVaultsHoldingsRefused() public {
        _in(A, 100e18, "bars-a");
        _in(B, 30e18, "bars-b");
        assertEq(ledger.holdingsOf(GOLD), 130e18);
        assertEq(ledger.vaultHoldingsOf(A, GOLD), 100e18);
        assertEq(ledger.vaultHoldingsOf(B, GOLD), 30e18);
        VaultLedger.VaultRelease memory out = _release(B, 31e18, "RED-1");
        (address[] memory s, bytes[] memory g) = _three(this.ld(out), b1, kb1, b2, kb2, rch, krch);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.ExceedsHoldings.selector, 31e18, 30e18));
        ledger.confirmRelease(out, s, g);
        out = _release(B, 30e18, "RED-2");
        (s, g) = _three(this.ld(out), b1, kb1, b2, kb2, rch, krch);
        ledger.confirmRelease(out, s, g);
        assertEq(ledger.vaultHoldingsOf(B, GOLD), 0);
        assertEq(ledger.vaultHoldingsOf(A, GOLD), 100e18);
        assertEq(ledger.holdingsOf(GOLD), 100e18);
        (, uint256 rec, uint256 rel) = ledger.lot(ledger.lotKey(GOLD, 2028, 7, LOT));
        assertEq(rec, 130e18);
        assertEq(rel, 30e18);
    }

    /// A release also needs the issuer's approval.
    function test_ReleaseNeedsIssuerApproval() public {
        _in(A, 100e18, "bars-a");
        VaultLedger.VaultRelease memory out = _release(A, 10e18, "RED-1");
        (address[] memory s, bytes[] memory g) = _two(this.ld(out), a1, ka1, a2, ka2);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.NoIssuerApproval.selector, 0, 1));
        ledger.confirmRelease(out, s, g);
    }

    /// k' can be raised (two RCH approvers); an approver can't be revoked below k'.
    function test_IssuerThresholdChanges() public {
        (address rch2, uint256 krch2) = makeAddrAndKey("rch-approver-2");
        assertEq(ledger.issuerThreshold(), 1);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.BadThreshold.selector, 2, 1));
        ledger.setIssuerThreshold(2);
        ledger.setIssuerApprover(rch2, true);
        ledger.setIssuerThreshold(2);
        assertEq(ledger.issuerThreshold(), 2);
        assertEq(ledger.issuerApproverCount(), 2);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.BelowThreshold.selector, 1, 2));
        ledger.setIssuerApprover(rch, false);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.BadThreshold.selector, 0, 2));
        ledger.setIssuerThreshold(0);

        VaultLedger.VaultReceipt memory r = _receipt(A, 5e18, "bars-a");
        bytes32 d = this.rd(r);
        (address[] memory s, bytes[] memory g) = _three(d, a1, ka1, a2, ka2, rch, krch);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.NoIssuerApproval.selector, 1, 2));
        ledger.confirmReceipt(r, s, g);
        address[] memory w = new address[](4);
        uint256[] memory k = new uint256[](4);
        (w[0], w[1], w[2], w[3]) = (a1, a2, rch, rch2);
        (k[0], k[1], k[2], k[3]) = (ka1, ka2, krch, krch2);
        (s, g) = _sigs(d, w, k);
        ledger.confirmReceipt(r, s, g);
        assertEq(ledger.vaultHoldingsOf(A, GOLD), 5e18);

        // Back to 1, and then an approver can be revoked.
        ledger.setIssuerThreshold(1);
        ledger.setIssuerApprover(rch2, false);
        assertFalse(ledger.isIssuerApprover(rch2));
    }

    /// Each vault has its own k: vault B at 1 of 2 while vault A stays at 2.
    function test_PerVaultThresholds() public {
        ledger.setVaultThreshold(B, 1);
        assertEq(ledger.threshold(B), 1);
        assertEq(ledger.threshold(A), 2);
        VaultLedger.VaultReceipt memory r = _receipt(B, 5e18, "bars-b");
        (address[] memory s, bytes[] memory g) = _two(this.rd(r), b1, kb1, rch, krch);
        ledger.confirmReceipt(r, s, g);
        r = _receipt(A, 5e18, "bars-a");
        (s, g) = _two(this.rd(r), a1, ka1, rch, krch);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.TooFewSignatures.selector, 1, 2));
        ledger.confirmReceipt(r, s, g);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.UnknownVault.selector, bytes32("vault-X")));
        ledger.setVaultThreshold("vault-X", 1);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.BelowThreshold.selector, 1, 2));
        ledger.setVaultSigner(A, a1, false);
    }

    /// RCH's approver can be a Safe (ERC-1271).
    function test_ContractWalletApprover() public {
        (address owner, uint256 ownerKey) = makeAddrAndKey("rch-safe-owner");
        Wallet1271 safe = new Wallet1271(owner);
        ledger.setIssuerApprover(address(safe), true);
        ledger.setIssuerApprover(rch, false); // k' = 1, two approvers: may drop one
        VaultLedger.VaultReceipt memory r = _receipt(A, 7e18, "bars-a");
        bytes32 d = this.rd(r);
        (address[] memory s, bytes[] memory g) = _three(d, a1, ka1, a2, ka2, address(safe), ownerKey);
        ledger.confirmReceipt(r, s, g);
        assertEq(ledger.vaultHoldingsOf(A, GOLD), 7e18);
        // The revoked EOA no longer counts as an approver (nor as a vault signer).
        r = _receipt(A, 1e18, "bars-c");
        (s, g) = _three(this.rd(r), a1, ka1, a2, ka2, rch, krch);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.NotVaultSigner.selector, rch));
        ledger.confirmReceipt(r, s, g);
    }

    /// The D24 series path needs the issuer's approval too, and books into the named vault.
    function test_SeriesPathNeedsApprovalAndBooksPerVault() public {
        MockVaultToken eeau = new MockVaultToken();
        ledger.setVaultToken(address(eeau), GOLD, address(0));
        address series = makeAddr("series");
        ledger.grantRole(ledger.SERIES_ROLE(), series);
        VaultLedger.VaultReceipt memory r = _receipt(B, 20e18, "bars-series");
        (address[] memory s, bytes[] memory g) = _two(this.rd(r), b1, kb1, b2, kb2);
        vm.prank(series);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.NoIssuerApproval.selector, 0, 1));
        ledger.confirmSeriesReceipt(r, s, g, 20e18);
        (s, g) = _three(this.rd(r), b1, kb1, b2, kb2, rch, krch);
        vm.prank(series);
        ledger.confirmSeriesReceipt(r, s, g, 20e18);
        assertEq(eeau.balanceOf(series), 20e18);
        assertEq(ledger.vaultHoldingsOf(B, GOLD), 20e18);
        assertEq(ledger.vaultHoldingsOf(A, GOLD), 0);
    }

    /// The vault id is in the signed message: changing it breaks every signature.
    function test_VaultIdIsSigned() public {
        VaultLedger.VaultReceipt memory r = _receipt(A, 5e18, "bars-a");
        (address[] memory s, bytes[] memory g) = _three(this.rd(r), a1, ka1, a2, ka2, rch, krch);
        r.vaultId = B;
        vm.expectRevert(); // A's signers are the wrong vault for B, and the signatures no longer verify
        ledger.confirmReceipt(r, s, g);
        assertTrue(ledger.receiptDigest(r) != ledger.receiptDigest(_receipt(A, 5e18, "bars-a")));
    }

    /// Fuzz: whichever subset of the five keys signs, a receipt for vault A counts only when both
    /// of A's keys and RCH's approval are in it, and never with any of B's keys.
    function testFuzz_OnlyFullQuorumOfNamedVaultCounts(uint8 mask) public {
        address[5] memory who = [a1, a2, b1, b2, rch];
        uint256[5] memory keys = [ka1, ka2, kb1, kb2, krch];
        uint256 n;
        for (uint256 i; i < 5; ++i) {
            if (mask & (1 << i) != 0) ++n;
        }
        address[] memory w = new address[](n);
        uint256[] memory k = new uint256[](n);
        n = 0;
        for (uint256 i; i < 5; ++i) {
            if (mask & (1 << i) != 0) (w[n], k[n++]) = (who[i], keys[i]);
        }
        VaultLedger.VaultReceipt memory r = _receipt(A, 1e18, "bars-f");
        (address[] memory s, bytes[] memory g) = _sigs(this.rd(r), w, k);
        bool ok = (mask & 0x1F) == 0x13; // a1 + a2 + rch, no B keys
        if (ok) {
            ledger.confirmReceipt(r, s, g);
            assertEq(ledger.vaultHoldingsOf(A, GOLD), 1e18);
        } else {
            vm.expectRevert();
            ledger.confirmReceipt(r, s, g);
        }
    }
}
