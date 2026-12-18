// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {EigenToken} from "../../src/simple/EigenToken.sol";
import {VaultLedger} from "../../src/simple/VaultLedger.sol";
import {EEAUFacility} from "../../src/EEAUFacility.sol";
import {MockXAUT, MockPAXG} from "../utils/MockXAUT.sol";
import {SimpleBase, Wallet1271, StubApprover, STUB_APPROVER, STUB_APPROVAL, TEST_VAULT} from "./SimpleBase.sol";

/// @notice The vault's signed receipts and releases, and EEAU's supply tied to them:
/// EEAU totalSupply ≤ vault holdings + the facility's approved-token backing, always.
contract VaultLedgerTest is SimpleBase {
    bytes32 internal constant GOLD = "gold";
    bytes32 internal constant LOT = "ABC-LOT-1";

    VaultLedger internal ledger;
    EigenToken internal eeau;
    EEAUFacility internal facility;
    MockXAUT internal xaut; // 6 decimals
    MockPAXG internal paxg; // 18 decimals
    address internal signer;
    uint256 internal signerKey;

    function setUp() public override {
        super.setUp();
        (signer, signerKey) = makeAddrAndKey("vaultSigner");
        ledger = VaultLedger(
            address(
                new ERC1967Proxy(address(new VaultLedger()), abi.encodeCall(VaultLedger.initialize, (address(this), 0)))
            )
        );
        ledger.grantRole(ledger.LOT_OPERATOR_ROLE(), address(this));
        ledger.setVault(TEST_VAULT, true, "vault-A record");
        vm.etch(STUB_APPROVER, address(new StubApprover()).code);
        ledger.setIssuerApprover(STUB_APPROVER, true);
        ledger.setVaultSigner(TEST_VAULT, signer, true);
        ledger.setVaultThreshold(TEST_VAULT, 1); // single-signer unit cases; k-of-m is covered in VaultLedgerQuorum.t.sol

        eeau = _token(18, address(reg), false); // EEAU: same decimals as the vintages (18)
        reg.setPolicy(address(eeau), true, 0);
        facility = EEAUFacility(
            address(
                new ERC1967Proxy(
                    address(new EEAUFacility()), abi.encodeCall(EEAUFacility.initialize, (address(eeau), address(this)))
                )
            )
        );
        facility.grantRole(facility.ASSET_MANAGER_ROLE(), address(this));
        facility.grantRole(facility.ISSUER_ROLE(), address(this));
        facility.grantRole(facility.ATTESTOR_ROLE(), address(ledger));
        eeau.grantRole(eeau.MINTER_ROLE(), address(facility));
        eeau.grantRole(eeau.BURNER_ROLE(), address(facility));
        eeau.setMintAllowance(address(facility), type(uint256).max);
        eeau.grantRole(eeau.MINTER_ROLE(), address(this));
        eeau.grantRole(eeau.BURNER_ROLE(), address(this));
        eeau.setMintAllowance(address(this), type(uint256).max);

        ledger.setVaultToken(address(eeau), GOLD, address(facility));
        eeau.setReserveOracle(address(ledger), 0);

        xaut = new MockXAUT();
        paxg = new MockPAXG();
        facility.listAsset(address(xaut), 10_000, 0);
        facility.listAsset(address(paxg), 10_000, 0);
        ledger.openLot(GOLD, 2028, 7, LOT, 1_000e18);
    }

    function _receipt(uint256 amount, bytes32 bars) internal view returns (VaultLedger.VaultReceipt memory r) {
        r = VaultLedger.VaultReceipt(TEST_VAULT, 
            GOLD, 2028, 7, LOT, amount, bars, uint64(block.timestamp), uint64(block.timestamp + 1 hours)
        );
    }

    function _release(uint256 amount, bytes32 ref) internal view returns (VaultLedger.VaultRelease memory r) {
        r = VaultLedger.VaultRelease(TEST_VAULT, 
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

    function _signReceipt(VaultLedger.VaultReceipt memory r, uint256 pk) internal view returns (bytes memory) {
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(pk, this.receiptDigestOf(r));
        return abi.encodePacked(rr, s, v);
    }

    function _signRelease(VaultLedger.VaultRelease memory r, uint256 pk) internal view returns (bytes memory) {
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(pk, this.releaseDigestOf(r));
        return abi.encodePacked(rr, s, v);
    }

    function receiptDigestOf(VaultLedger.VaultReceipt calldata r) external view returns (bytes32) {
        return ledger.receiptDigest(r);
    }

    function releaseDigestOf(VaultLedger.VaultRelease calldata r) external view returns (bytes32) {
        return ledger.releaseDigest(r);
    }

    // ---------------------------------------------------------------- receipts

    function test_ReceiptByAnyoneSignedByVault() public {
        VaultLedger.VaultReceipt memory r = _receipt(100e18, "bars-1");
        bytes memory sig = _signReceipt(r, signerKey);
        vm.prank(alice); // anyone may submit
        ledger.confirmReceipt(r, _a(signer), _b(sig));
        assertEq(ledger.holdingsOf(GOLD), 100e18);
        assertEq(facility.attestedVaultOz(), 100e18); // pushed to the facility
        (uint256 reserve,) = ledger.reserveOf(address(eeau));
        assertEq(reserve, 100e18);
        // now EEAU can be minted against it, and no further
        eeau.mint(alice, 100e18);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.ReserveExceeded.selector, 100e18, 101e18));
        eeau.mint(alice, 1e18);
    }

    function test_ReceiptRejections() public {
        VaultLedger.VaultReceipt memory r = _receipt(100e18, "bars-1");
        (address mallory, uint256 mk) = makeAddrAndKey("mallory");
        bytes memory forged = _signReceipt(r, mk);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.NotVaultSigner.selector, mallory));
        ledger.confirmReceipt(r, _a(mallory), _b(forged));
        vm.expectRevert(VaultLedger.BadSignature.selector); // forged: signed by someone else
        ledger.confirmReceipt(r, _a(signer), _b(forged));
        bytes memory sig = _signReceipt(r, signerKey);
        bytes32 d = ledger.receiptDigest(r);
        ledger.confirmReceipt(r, _a(signer), _b(sig));
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.AlreadyUsed.selector, d)); // replay
        ledger.confirmReceipt(r, _a(signer), _b(sig));
        // over-confirming the lot (cap 1,000 oz; 100 used)
        VaultLedger.VaultReceipt memory big = _receipt(901e18, "bars-2");
        bytes32 k = ledger.lotKey(GOLD, 2028, 7, LOT);
        bytes memory bigSig = _signReceipt(big, signerKey);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.ExceedsLot.selector, k, 901e18, 900e18));
        ledger.confirmReceipt(big, _a(signer), _b(bigSig));
        // expired
        VaultLedger.VaultReceipt memory late = _receipt(1e18, "bars-3");
        bytes memory lateSig = _signReceipt(late, signerKey);
        vm.warp(block.timestamp + 2 hours);
        vm.expectRevert(VaultLedger.Expired.selector);
        ledger.confirmReceipt(late, _a(signer), _b(lateSig));
        // zero fields
        VaultLedger.VaultReceipt memory z = _receipt(0, "bars-4");
        vm.expectRevert(VaultLedger.ZeroValue.selector);
        ledger.confirmReceipt(z, _a(signer), _b(""));
    }

    function test_RevokedSignerAndRotation() public {
        (address next, uint256 nk) = makeAddrAndKey("nextVaultSigner");
        ledger.setVaultSigner(TEST_VAULT, next, true);
        ledger.setVaultSigner(TEST_VAULT, signer, false);
        assertFalse(ledger.isVaultSigner(signer));
        VaultLedger.VaultReceipt memory r = _receipt(5e18, "bars-1");
        bytes memory oldSig = _signReceipt(r, signerKey);
        bytes memory newSig = _signReceipt(r, nk);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.NotVaultSigner.selector, signer));
        ledger.confirmReceipt(r, _a(signer), _b(oldSig));
        ledger.confirmReceipt(r, _a(next), _b(newSig));
        assertEq(ledger.holdingsOf(GOLD), 5e18);
        vm.prank(alice);
        vm.expectRevert();
        ledger.setVaultSigner(TEST_VAULT, alice, true);
    }

    function test_MultisigSigner1271() public {
        (address key, uint256 pk) = makeAddrAndKey("custodianKey");
        Wallet1271 w = new Wallet1271(key);
        ledger.setVaultSigner(TEST_VAULT, address(w), true);
        VaultLedger.VaultReceipt memory r = _receipt(10e18, "bars-1");
        ledger.confirmReceipt(r, _a(address(w)), _b(_signReceipt(r, pk)));
        assertEq(ledger.holdingsOf(GOLD), 10e18);
    }

    // ---------------------------------------------------------------- releases

    function test_ReleaseNeedsTheEeauBurnedFirst() public {
        VaultLedger.VaultReceipt memory r = _receipt(100e18, "bars-1");
        ledger.confirmReceipt(r, _a(signer), _b(_signReceipt(r, signerKey)));
        eeau.mint(alice, 100e18);
        VaultLedger.VaultRelease memory out = _release(10e18, "redemption-42");
        bytes memory sig = _signRelease(out, signerKey);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.WouldUnderBack.selector, 100e18, 90e18));
        ledger.confirmRelease(out, _a(signer), _b(sig));
        eeau.burnWithRef(alice, 10e18, "redemption-42");
        ledger.confirmRelease(out, _a(signer), _b(sig));
        assertEq(ledger.holdingsOf(GOLD), 90e18);
        assertEq(facility.attestedVaultOz(), 90e18);
        (uint256 cap, uint256 rec, uint256 rel) = ledger.lot(ledger.lotKey(GOLD, 2028, 7, LOT));
        assertEq(cap, 1_000e18);
        assertEq(rec, 100e18);
        assertEq(rel, 10e18);
        bytes32 outDigest = this.releaseDigestOf(out);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.AlreadyUsed.selector, outDigest));
        ledger.confirmRelease(out, _a(signer), _b(sig));
        VaultLedger.VaultRelease memory tooMuch = _release(91e18, "redemption-43");
        bytes memory tmSig = _signRelease(tooMuch, signerKey);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.ExceedsHoldings.selector, 91e18, 90e18));
        ledger.confirmRelease(tooMuch, _a(signer), _b(tmSig));
    }

    function test_ReserveCountsApprovedTokens() public {
        // no vault gold yet: a swap-in of 2 XAUT (6 dp) backs exactly 2 EEAU (18 dp)
        xaut.mint(bob, 2e6);
        vm.startPrank(bob);
        xaut.approve(address(facility), 2e6);
        facility.swapIn(address(xaut), 2e6, bob);
        vm.stopPrank();
        assertEq(eeau.balanceOf(bob), 2e18);
        (uint256 reserve,) = ledger.reserveOf(address(eeau));
        assertEq(reserve, 2e18);
        assertTrue(facility.isFullyBacked());
        // the issuer cannot mint beyond it
        vm.expectRevert(abi.encodeWithSelector(EigenToken.ReserveExceeded.selector, 2e18, 3e18));
        eeau.mint(alice, 1e18);
        // swap out pays XAUT only up to the holding, and never from dust
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(EEAUFacility.NotWholeTokenUnit.selector, 1, 1e12));
        facility.swapOut(address(xaut), 1, bob);
        vm.prank(bob);
        facility.swapOut(address(xaut), 2e18, bob);
        assertEq(xaut.balanceOf(bob), 2e6);
        assertEq(eeau.totalSupply(), 0);
    }

    /// C: both directions, 6-decimal (XAUT-like) and 18-decimal (PAXG-like): no EEAU from dust,
    /// supply never above backing, a halted token can't swap, other tokens keep working.
    function testFuzz_SwapRoundTripsNeverCreateEeau(uint256 xIn, uint256 pIn, uint256 xOutUnits) public {
        xIn = bound(xIn, 1, 1e12); // up to 1,000,000 XAUT
        pIn = bound(pIn, 1, 1e24);
        xaut.mint(bob, xIn);
        paxg.mint(bob, pIn);
        vm.startPrank(bob);
        xaut.approve(address(facility), xIn);
        paxg.approve(address(facility), pIn);
        facility.swapIn(address(xaut), xIn, bob);
        facility.swapIn(address(paxg), pIn, bob);
        vm.stopPrank();
        assertEq(eeau.balanceOf(bob), xIn * 1e12 + pIn, "1:1 by fine ounce, decimals normalised");
        assertLe(eeau.totalSupply(), facility.backing());
        xOutUnits = bound(xOutUnits, 1, xIn);
        vm.prank(bob);
        facility.swapOut(address(xaut), xOutUnits * 1e12, bob);
        assertEq(xaut.balanceOf(bob), xOutUnits);
        assertLe(eeau.totalSupply(), facility.backing());
        assertEq(eeau.totalSupply(), (xIn - xOutUnits) * 1e12 + pIn);
    }

    function test_HaltOneApprovedToken() public {
        xaut.mint(bob, 5e6);
        paxg.mint(bob, 5e18);
        vm.startPrank(bob);
        xaut.approve(address(facility), 5e6);
        paxg.approve(address(facility), 5e18);
        facility.swapIn(address(xaut), 2e6, bob);
        vm.stopPrank();
        facility.haltAsset(address(xaut)); // PAUSER, immediate
        vm.startPrank(bob);
        vm.expectRevert(abi.encodeWithSelector(EEAUFacility.SwapInDisabled.selector, address(xaut)));
        facility.swapIn(address(xaut), 1e6, bob);
        vm.expectRevert(abi.encodeWithSelector(EEAUFacility.SwapOutDisabled.selector, address(xaut)));
        facility.swapOut(address(xaut), 1e18, bob);
        facility.swapIn(address(paxg), 1e18, bob); // the other token is untouched
        vm.stopPrank();
        vm.prank(alice);
        vm.expectRevert();
        facility.haltAsset(address(paxg));
    }

    function test_SwapOnlyOneDirectionForWindDown() public {
        facility.setAssetPolicy(address(xaut), false, true, true, 10_000, 0); // swap out only
        xaut.mint(bob, 1e6);
        vm.startPrank(bob);
        xaut.approve(address(facility), 1e6);
        vm.expectRevert(abi.encodeWithSelector(EEAUFacility.SwapInDisabled.selector, address(xaut)));
        facility.swapIn(address(xaut), 1e6, bob);
        vm.stopPrank();
    }

    // ------------------------------------------------- series path and admin

    function test_SeriesReceiptVerifiesBooksAndMints() public {
        address series = makeAddr("series");
        ledger.grantRole(ledger.SERIES_ROLE(), series);
        eeau.grantRole(eeau.MINTER_ROLE(), address(ledger));
        eeau.setMintAllowance(address(ledger), type(uint256).max);
        VaultLedger.VaultReceipt memory r = _receipt(50e18, "bars-series");
        bytes memory sig = _signReceipt(r, signerKey);
        vm.prank(series);
        bytes32 d = ledger.confirmSeriesReceipt(r, _a(signer), _b(sig), 50e18);
        assertEq(eeau.balanceOf(series), 50e18, "minted to the series");
        assertEq(ledger.holdingsOf(GOLD), 50e18);
        assertEq(facility.attestedVaultOz(), 50e18);
        (, uint256 rec,) = ledger.lot(ledger.lotKey(GOLD, 2028, 7, LOT));
        assertEq(rec, 50e18, "booked under the same lot key as a direct receipt");
        // The same receipt can't count again, by either path.
        vm.prank(series);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.AlreadyUsed.selector, d));
        ledger.confirmSeriesReceipt(r, _a(signer), _b(sig), 50e18);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.AlreadyUsed.selector, d));
        ledger.confirmReceipt(r, _a(signer), _b(sig));
        // Only the series may call it, with a real signature, within the opened lot.
        VaultLedger.VaultReceipt memory r2 = _receipt(10e18, "bars-2");
        bytes memory sig2 = _signReceipt(r2, signerKey);
        vm.prank(alice);
        vm.expectRevert();
        ledger.confirmSeriesReceipt(r2, _a(signer), _b(sig2), 10e18);
        (, uint256 malloryKey) = makeAddrAndKey("mallory");
        bytes memory bad = _signReceipt(r2, malloryKey);
        vm.prank(series);
        vm.expectRevert(VaultLedger.BadSignature.selector);
        ledger.confirmSeriesReceipt(r2, _a(signer), _b(bad), 10e18);
        VaultLedger.VaultReceipt memory big = _receipt(951e18, "bars-big");
        bytes memory bigSig = _signReceipt(big, signerKey);
        bytes32 lk = ledger.lotKey(GOLD, 2028, 7, LOT);
        vm.prank(series);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.ExceedsLot.selector, lk, 951e18, 950e18));
        ledger.confirmSeriesReceipt(big, _a(signer), _b(bigSig), 951e18);
        vm.prank(series);
        vm.expectRevert(VaultLedger.ZeroValue.selector);
        ledger.confirmSeriesReceipt(r2, _a(signer), _b(sig2), 0);
    }

    function test_SeriesMintNeedsVaultToken() public {
        VaultLedger bare = VaultLedger(
            address(
                new ERC1967Proxy(address(new VaultLedger()), abi.encodeCall(VaultLedger.initialize, (address(this), 0)))
            )
        );
        bare.grantRole(bare.SERIES_ROLE(), address(this));
        VaultLedger.VaultReceipt memory rc = _receipt(1, "bars");
        vm.expectRevert(VaultLedger.ZeroValue.selector);
        bare.confirmSeriesReceipt(rc, new address[](0), new bytes[](0), 1);
        // without a facility, the reserve is the vault holdings alone
        bare.setVaultToken(address(tok), GOLD, address(0));
        (uint256 r,) = bare.reserveOf(address(tok));
        assertEq(r, 0);
    }

    function test_LotAdmin() public {
        vm.expectRevert(VaultLedger.ZeroValue.selector);
        ledger.openLot(0, 2028, 7, LOT, 1);
        VaultLedger.VaultReceipt memory r = _receipt(100e18, "bars-1");
        ledger.confirmReceipt(r, _a(signer), _b(_signReceipt(r, signerKey)));
        bytes32 k = ledger.lotKey(GOLD, 2028, 7, LOT);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.ExceedsLot.selector, k, 99e18, 0));
        ledger.openLot(GOLD, 2028, 7, LOT, 99e18); // below what was already received
        vm.prank(alice);
        vm.expectRevert();
        ledger.openLot(GOLD, 2028, 7, LOT, 1);
        vm.expectRevert(VaultLedger.ZeroValue.selector);
        ledger.setVaultSigner(TEST_VAULT, address(0), true);
        assertTrue(ledger.isUsed(ledger.receiptDigest(r)));
    }

    function test_ReleaseRejections() public {
        VaultLedger.VaultReceipt memory r = _receipt(100e18, "bars-1");
        ledger.confirmReceipt(r, _a(signer), _b(_signReceipt(r, signerKey)));
        VaultLedger.VaultRelease memory z = _release(0, "x");
        vm.expectRevert(VaultLedger.ZeroValue.selector);
        ledger.confirmRelease(z, _a(signer), _b(""));
        VaultLedger.VaultRelease memory out = _release(1e18, "x");
        bytes memory sig = _signRelease(out, signerKey);
        (address mallory, uint256 mk) = makeAddrAndKey("mallory2");
        bytes memory msig = _signRelease(out, mk);
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.NotVaultSigner.selector, mallory));
        ledger.confirmRelease(out, _a(mallory), _b(msig));
        vm.expectRevert(VaultLedger.BadSignature.selector);
        ledger.confirmRelease(out, _a(signer), _b(msig));
        vm.warp(block.timestamp + 2 hours);
        vm.expectRevert(VaultLedger.Expired.selector);
        ledger.confirmRelease(out, _a(signer), _b(sig));
    }

    function test_InitAndUpgrade() public {
        address impl = address(new VaultLedger());
        vm.expectRevert(VaultLedger.ZeroValue.selector);
        new ERC1967Proxy(impl, abi.encodeCall(VaultLedger.initialize, (address(0), 0)));
        vm.expectRevert();
        ledger.upgradeToAndCall(impl, "");
        ledger.grantRole(ledger.UPGRADER_ROLE(), address(this));
        ledger.upgradeToAndCall(impl, "");
        assertTrue(ledger.isVaultSigner(signer));
    }

    function test_ReserveOfUnknownToken() public {
        vm.expectRevert(abi.encodeWithSelector(VaultLedger.UnknownToken.selector, address(tok)));
        ledger.reserveOf(address(tok));
    }

    /// The vault signer, then the stub issuer approver (top address: always last).
    function _a(address x) internal pure returns (address[] memory y) {
        y = new address[](2);
        y[0] = x;
        y[1] = STUB_APPROVER;
    }

    function _b(bytes memory x) internal pure returns (bytes[] memory y) {
        y = new bytes[](2);
        y[0] = x;
        y[1] = STUB_APPROVAL;
    }
}
