// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";

import {EigenToken} from "../../src/simple/EigenToken.sol";
import {VaultLedger} from "../../src/simple/VaultLedger.sol";
import {EEAUFacility} from "../../src/EEAUFacility.sol";
import {EEAUFacilityV2} from "../../src/EEAUFacilityV2.sol";
import {MockXAUT, MockPAXG} from "../utils/MockXAUT.sol";
import {SimpleBase, StubApprover, STUB_APPROVER, STUB_APPROVAL, TEST_VAULT} from "./SimpleBase.sol";

/// @notice EEAUFacilityV2 (docs/SWAP_UNIVERSE.md; owner, 7 December 2026): the brokerage billed on top in the gold
/// coin ("add our commission to the bill in the gold coin"), the buffer floor (the greater of US$5m in ounces and
/// 20% of EEAU outstanding), the upgrade from the launch implementation keeping every piece of state, and the
/// liquidation order (bullion bought, vault receipt, then the withdrawal) on the D27 stack (EigenToken + VaultLedger).
contract EEAUFacilityV2Test is SimpleBase {
    bytes32 internal constant GOLD = "gold";
    bytes32 internal constant LOT = "RCH-BUY-1";
    bytes32 internal constant IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    uint16 internal constant FEE = 50; // 0.50% (owner, 7 December 2026)
    uint16 internal constant SHARE = 10_000; // maxShareBps (owner: "we can set it to 100%")
    uint16 internal constant BUF_BPS = 2_000; // 20% of EEAU outstanding
    uint256 internal constant FLOOR_X = 1_287_500_000; // 1,287.5 oz of XAUt0 (6 dp): US$5m at US$3,883.59

    VaultLedger internal ledger;
    EigenToken internal eeau;
    EEAUFacilityV2 internal facility;
    MockXAUT internal xaut; // 6 dp, like XAUt0
    MockPAXG internal paxg; // 18 dp, like PAXG
    address internal signer;
    uint256 internal signerKey;
    address internal rch = makeAddr("rch-fee-recipient");
    address internal reserveManager = makeAddr("reserve-manager");
    address internal venue = makeAddr("venue");

    function setUp() public override {
        super.setUp();
        vm.warp(1_800_000_000); // a real clock, so a never-made attestation is stale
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
        ledger.setVaultThreshold(TEST_VAULT, 1);

        eeau = _token(18, address(reg), false);
        reg.setPolicy(address(eeau), true, 0);
        // The launch implementation (V1) first, as DeployStack leaves it; then the V2 upgrade.
        EEAUFacility v1 = EEAUFacility(
            address(
                new ERC1967Proxy(
                    address(new EEAUFacility()), abi.encodeCall(EEAUFacility.initialize, (address(eeau), address(this)))
                )
            )
        );
        v1.grantRole(v1.ASSET_MANAGER_ROLE(), address(this));
        v1.grantRole(v1.RESERVE_MANAGER_ROLE(), reserveManager);
        v1.grantRole(v1.ATTESTOR_ROLE(), address(ledger));
        eeau.grantRole(eeau.MINTER_ROLE(), address(v1));
        eeau.grantRole(eeau.BURNER_ROLE(), address(v1));
        eeau.setMintAllowance(address(v1), type(uint256).max);
        ledger.setVaultToken(address(eeau), GOLD, address(v1));
        eeau.setReserveOracle(address(ledger), 0);
        v1.upgradeToAndCall(address(new EEAUFacilityV2()), abi.encodeCall(EEAUFacilityV2.initializeV2, (rch)));
        facility = EEAUFacilityV2(address(v1));

        xaut = new MockXAUT();
        paxg = new MockPAXG();
        facility.listAssetWithTerms(address(xaut), SHARE, BUF_BPS, FEE, FLOOR_X);
        facility.listAssetWithTerms(address(paxg), SHARE, 0, FEE, 0);
        ledger.openLot(GOLD, 0, 0, LOT, 10_000e18);
    }

    // ------------------------------------------------------------------ helpers

    function _fund(address who, uint256 x) internal {
        xaut.mint(who, x);
        vm.prank(who);
        xaut.approve(address(facility), type(uint256).max);
    }

    function _swapIn(address who, uint256 x) internal {
        vm.prank(who);
        facility.swapIn(address(xaut), x, who);
    }

    function _receipt(uint256 amount, bytes32 bars) internal view returns (VaultLedger.VaultReceipt memory r) {
        r = VaultLedger.VaultReceipt(
            TEST_VAULT, GOLD, 0, 0, LOT, amount, bars, uint64(block.timestamp), uint64(block.timestamp + 1 hours)
        );
    }

    function receiptDigestOf(VaultLedger.VaultReceipt calldata r) external view returns (bytes32) {
        return ledger.receiptDigest(r);
    }

    function _confirm(uint256 amount, bytes32 bars) internal {
        VaultLedger.VaultReceipt memory r = _receipt(amount, bars);
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(signerKey, this.receiptDigestOf(r));
        address[] memory who = new address[](2);
        bytes[] memory sigs = new bytes[](2);
        (who[0], who[1]) = (signer, STUB_APPROVER);
        (sigs[0], sigs[1]) = (abi.encodePacked(rr, s, v), STUB_APPROVAL);
        ledger.confirmReceipt(r, who, sigs);
    }

    // ------------------------------------------------------------------ the upgrade

    function test_UpgradeKeepsV1StateAndInitialisesOnce() public {
        // A V1 proxy with state in every V1 variable, then the upgrade.
        EEAUFacility v1 = EEAUFacility(
            address(
                new ERC1967Proxy(
                    address(new EEAUFacility()), abi.encodeCall(EEAUFacility.initialize, (address(eeau), address(this)))
                )
            )
        );
        v1.grantRole(v1.ASSET_MANAGER_ROLE(), address(this));
        v1.grantRole(v1.ATTESTOR_ROLE(), address(this));
        v1.listAsset(address(xaut), 7_000, 1_500);
        v1.listAsset(address(paxg), 10_000, 0);
        v1.attestVault(123e18, "bars-v1");
        v1.setMaxAttestationAge(3 days);
        xaut.mint(address(v1), 5e6);
        uint64 at = v1.attestedAt();

        address implV2 = address(new EEAUFacilityV2());
        // Only the upgrader may upgrade; the V2 step only through the admin.
        vm.prank(alice);
        vm.expectRevert();
        v1.upgradeToAndCall(implV2, abi.encodeCall(EEAUFacilityV2.initializeV2, (rch)));
        v1.upgradeToAndCall(implV2, abi.encodeCall(EEAUFacilityV2.initializeV2, (rch)));
        EEAUFacilityV2 f = EEAUFacilityV2(address(v1));
        assertEq(address(uint160(uint256(vm.load(address(f), IMPL_SLOT)))), implV2);

        assertEq(f.version(), 2);
        assertEq(address(f.eeau()), address(eeau));
        assertEq(f.assets().length, 2);
        assertEq(f.assetInfo(address(xaut)).maxShareBps, 7_000);
        assertEq(f.assetInfo(address(xaut)).minBufferBps, 1_500);
        assertEq(f.assetInfo(address(xaut)).scale, 1e12);
        assertEq(f.assetInfo(address(paxg)).scale, 1);
        assertEq(f.attestedVaultOz(), 123e18);
        assertEq(f.attestedAt(), at);
        assertEq(f.attestationRef(), bytes32("bars-v1"));
        assertEq(f.maxAttestationAge(), 3 days);
        assertEq(f.backing(), 123e18 + 5e18);
        assertTrue(f.hasRole(f.ATTESTOR_ROLE(), address(this)));
        // New state starts empty except the recipient; old tokens carry no fee until set.
        assertEq(f.feeRecipient(), rch);
        assertEq(f.termsOf(address(xaut)).feeBps, 0);
        assertEq(f.feeOf(address(xaut), 1e6), 0);
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        f.initializeV2(alice);
    }

    /// @dev The storage layout: V2's two new variables sit in what was V1's gap, and the gap's end is unchanged.
    /// Checked against the compiler's layout by contracts/script/check_storage_layout.py (scripts/swap_assets.sh
    /// layout); here by the slots themselves.
    function test_V2SlotsAreTheFirstTwoGapSlots() public view {
        // V1's own variables (OZ v5 keeps AccessControl and Pausable in ERC-7201 namespaces): eeau (0), _assets,
        // _assetList, attestedVaultOz, attestedAt, attestationRef, maxAttestationAge (6), then the gap (42: 7..48).
        // V2: _terms (a mapping) in slot 7, feeRecipient alone in slot 8, the gap 40 (9..48).
        assertEq(vm.load(address(facility), bytes32(uint256(0))), bytes32(uint256(uint160(address(eeau)))), "eeau in 0");
        assertEq(uint256(vm.load(address(facility), bytes32(uint256(6)))), 7 days, "maxAttestationAge alone in 6");
        assertEq(vm.load(address(facility), bytes32(uint256(8))), bytes32(uint256(uint160(rch))), "feeRecipient in 8");
        // _terms[xaut] lives at keccak(xaut . 7): feeBps in its first word, the floor in the second.
        bytes32 base = keccak256(abi.encode(address(xaut), uint256(7)));
        assertEq(uint256(vm.load(address(facility), base)), FEE);
        assertEq(uint256(vm.load(address(facility), bytes32(uint256(base) + 1))), FLOOR_X);
        for (uint256 i = 9; i < 49; ++i) {
            assertEq(vm.load(address(facility), bytes32(i)), bytes32(0), "the gap stays empty");
        }
    }

    // ------------------------------------------------------------------ the brokerage, swap in

    function test_SwapInBillsTheFeeOnTopInTheGoldCoin() public {
        _fund(alice, 10e6);
        (uint256 e, uint256 fee, uint256 total) = facility.quoteSwapIn(address(xaut), 1e6);
        assertEq(e, 1e18); // exactly 1:1
        assertEq(fee, 5_000); // 0.005 oz
        assertEq(total, 1_005_000);
        vm.expectEmit(address(facility));
        emit EEAUFacilityV2.SwapFeeCharged(address(xaut), alice, rch, true, 1e6, 5_000);
        _swapIn(alice, 1e6);
        assertEq(eeau.balanceOf(alice), 1e18);
        assertEq(xaut.balanceOf(alice), 10e6 - 1_005_000);
        assertEq(xaut.balanceOf(address(facility)), 1e6); // backing only: the fee is not here
        assertEq(xaut.balanceOf(rch), 5_000);
        assertEq(facility.backing(), eeau.totalSupply());
        assertTrue(facility.isFullyBacked());
    }

    function test_FeeRoundsUpToTheSmallestUnit() public view {
        assertEq(facility.feeOf(address(xaut), 1), 1); // 0.005 units -> 1
        assertEq(facility.feeOf(address(xaut), 199), 1); // 0.995 -> 1
        assertEq(facility.feeOf(address(xaut), 200), 1); // exactly 1
        assertEq(facility.feeOf(address(xaut), 201), 2); // 1.005 -> 2
        assertEq(facility.feeOf(address(xaut), 0), 0);
        assertEq(facility.feeOf(address(paxg), 1e18), 5e15); // 18 dp
        assertEq(facility.feeOf(address(paxg), 1), 1);
    }

    function test_SwapInRefusedWithoutTheFee() public {
        xaut.mint(alice, 1e6); // exactly the ounces, nothing for the fee
        vm.startPrank(alice);
        xaut.approve(address(facility), type(uint256).max);
        vm.expectRevert(); // ERC20InsufficientBalance on the fee leg: the whole swap reverts
        facility.swapIn(address(xaut), 1e6, alice);
        vm.stopPrank();
        assertEq(eeau.totalSupply(), 0);
        assertEq(xaut.balanceOf(alice), 1e6);
    }

    // ------------------------------------------------------------------ the brokerage, swap out

    function test_SwapOutBillsTheFeeOnTopInTheGoldCoin() public {
        _fund(alice, 10e6);
        _swapIn(alice, 4e6);
        (uint256 x, uint256 fee) = facility.quoteSwapOut(address(xaut), 2e18);
        assertEq(x, 2e6);
        assertEq(fee, 10_000);
        uint256 before = xaut.balanceOf(alice);
        vm.expectEmit(address(facility));
        emit EEAUFacilityV2.SwapFeeCharged(address(xaut), alice, rch, false, 2e6, 10_000);
        vm.prank(alice);
        facility.swapOut(address(xaut), 2e18, alice);
        assertEq(eeau.balanceOf(alice), 2e18);
        assertEq(xaut.balanceOf(alice), before + 2e6 - 10_000); // N out, the fee in, both in XAUt0
        assertEq(xaut.balanceOf(rch), 20_000 + 10_000);
        assertEq(xaut.balanceOf(address(facility)), 2e6);
        assertEq(facility.backing(), eeau.totalSupply());
    }

    function test_SwapOutToAnotherPayeeStillBillsTheCaller() public {
        _fund(alice, 10e6);
        _swapIn(alice, 1e6);
        vm.prank(alice);
        facility.swapOut(address(xaut), 1e18, bob);
        assertEq(xaut.balanceOf(bob), 1e6); // bob gets the full ounce
        assertEq(xaut.balanceOf(alice), 10e6 - 1_005_000 - 5_000);
    }

    /// The payout is made before the fee is pulled, so a holder with only EEAU who swaps out to itself pays the fee
    /// from the ounces just received (with an approval): it ends with N less the fee, and the fee is still billed
    /// on top (the event shows N and the fee separately).
    function test_SwapOutToSelfCanPayTheFeeFromThePayout() public {
        _fund(alice, 1_005_000);
        _swapIn(alice, 1e6); // alice now holds 1 EEAU and no XAUt0
        assertEq(xaut.balanceOf(alice), 0);
        vm.prank(alice);
        facility.swapOut(address(xaut), 1e18, alice);
        assertEq(xaut.balanceOf(alice), 1e6 - 5_000);
        assertEq(eeau.balanceOf(alice), 0);
    }

    function test_SwapOutRefusedWhenTheCallerCannotPayTheFee() public {
        _fund(alice, 1_005_000);
        _swapIn(alice, 1e6); // alice holds 1 EEAU and no XAUt0, and pays out to bob
        vm.prank(alice);
        vm.expectRevert(); // the fee leg fails: the burn and the payout revert with it
        facility.swapOut(address(xaut), 1e18, bob);
        assertEq(eeau.balanceOf(alice), 1e18);
        assertEq(xaut.balanceOf(address(facility)), 1e6);
        assertEq(xaut.balanceOf(bob), 0);
    }

    function test_SwapOutOnlyUpToTheHolding() public {
        _fund(alice, 10e6);
        _swapIn(alice, 1e6);
        // EEAU minted against vault bars cannot be swapped out beyond the XAUt0 held.
        _confirm(5e18, "bars-1");
        eeau.grantRole(eeau.MINTER_ROLE(), address(this));
        eeau.setMintAllowance(address(this), type(uint256).max);
        eeau.mint(bob, 5e18);
        _fund(bob, 1e6);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(EEAUFacility.InsufficientHolding.selector, address(xaut), 2e6, 1e6));
        facility.swapOut(address(xaut), 2e18, bob);
    }

    // ------------------------------------------------------------------ terms

    function test_TermsAreTheAssetManagersAndCapped() public {
        vm.expectRevert(abi.encodeWithSelector(EEAUFacilityV2.FeeTooHigh.selector, 101, 100));
        facility.setAssetTerms(address(xaut), 101, 0);
        facility.setAssetTerms(address(xaut), 100, 5);
        assertEq(facility.termsOf(address(xaut)).feeBps, 100);
        assertEq(facility.termsOf(address(xaut)).minBufferUnits, 5);
        vm.prank(alice);
        vm.expectRevert();
        facility.setAssetTerms(address(xaut), 0, 0);
        vm.expectRevert(abi.encodeWithSelector(EEAUFacility.NotListed.selector, alice));
        facility.setAssetTerms(alice, 0, 0);
        // The recipient is the admin's (the timelock).
        vm.prank(alice);
        vm.expectRevert();
        facility.setFeeRecipient(alice);
        facility.setFeeRecipient(bob);
        assertEq(facility.feeRecipient(), bob);
        vm.expectRevert(EEAUFacility.ZeroAddress.selector);
        facility.setFeeRecipient(address(0));
    }

    function test_NoFeeWithoutARecipient() public {
        // A V2 proxy upgraded without the V2 step has no recipient: a fee cannot be set.
        EEAUFacility v1 = EEAUFacility(
            address(
                new ERC1967Proxy(
                    address(new EEAUFacility()), abi.encodeCall(EEAUFacility.initialize, (address(eeau), address(this)))
                )
            )
        );
        v1.grantRole(v1.ASSET_MANAGER_ROLE(), address(this));
        v1.upgradeToAndCall(address(new EEAUFacilityV2()), "");
        EEAUFacilityV2 f = EEAUFacilityV2(address(v1));
        vm.expectRevert(EEAUFacilityV2.NoFeeRecipient.selector);
        f.listAssetWithTerms(address(xaut), SHARE, 0, FEE, 0);
        assertEq(f.assets().length, 0); // atomic: not listed without its fee
        f.listAssetWithTerms(address(xaut), SHARE, 0, 0, 0); // fee-free listing works
    }

    function test_DelistClearsTerms() public {
        MockXAUT other = new MockXAUT();
        facility.listAssetWithTerms(address(other), SHARE, 0, FEE, 77);
        facility.delistAsset(address(other));
        assertEq(facility.termsOf(address(other)).feeBps, 0);
        assertEq(facility.termsOf(address(other)).minBufferUnits, 0);
    }

    // ------------------------------------------------------------------ the buffer

    function test_BufferIsTheGreaterOfFloorAndShare() public {
        // Supply 0: the floor binds.
        (uint256 floorU, uint256 shareU, uint256 req, bool floorBinds) = facility.bufferBreakdown(address(xaut));
        assertEq(floorU, FLOOR_X);
        assertEq(shareU, 0);
        assertEq(req, FLOOR_X);
        assertTrue(floorBinds);
        // 10,000 oz outstanding: 20% = 2,000 oz > 1,287.5 oz, so the share binds.
        _fund(alice, 20_000e6);
        _swapIn(alice, 10_000e6);
        (, shareU, req, floorBinds) = facility.bufferBreakdown(address(xaut));
        assertEq(shareU, 2_000e6);
        assertEq(req, 2_000e6);
        assertFalse(floorBinds);
        assertEq(facility.minBuffer(address(xaut)), 2_000e6);
    }

    // ------------------------------------------------------------------ the liquidation order

    /// Swap-ins of XAUt0, then RCH sells XAUt0 for US$ and buys bullion: bullion bought -> vault receipt (which
    /// pushes the larger vault figure to the facility, attestVault) -> withdraw XAUt0 -> sold at a venue.
    function test_LiquidationOrderAndTheRefusals() public {
        _fund(alice, 20_000e6);
        _swapIn(alice, 3_000e6); // 3,000 oz EEAU against 3,000 XAUt0
        // 1. Wrong order: withdraw before any vault receipt. No attestation yet: stale.
        vm.prank(reserveManager);
        vm.expectRevert(abi.encodeWithSelector(EEAUFacility.StaleAttestation.selector, 0, 7 days));
        facility.withdraw(address(xaut), venue, 1_000e6, "sell-1");
        // 2. A receipt of 1,000 oz of bars bought with US$ (the ledger pushes attestVault(1,000 oz)).
        _confirm(1_000e18, "bars-bought-1");
        assertEq(facility.attestedVaultOz(), 1_000e18);
        assertEq(facility.backing(), 4_000e18);
        // 3. Wrong amount: more than the bars cover leaves EEAU under-backed.
        vm.prank(reserveManager);
        vm.expectRevert(abi.encodeWithSelector(EEAUFacility.Undercollateralised.selector, 3_000e18, 2_999e18));
        facility.withdraw(address(xaut), venue, 1_001e6, "sell-1");
        // 4. The buffer: 3,000 oz outstanding -> 20% = 600 oz < floor 1,287.5 oz, so the floor binds.
        //    1,000 out leaves 2,000 >= 1,287.5: allowed. A further 800 would leave 1,200 < 1,287.5: refused,
        //    even with bars to cover it.
        vm.prank(reserveManager);
        facility.withdraw(address(xaut), venue, 1_000e6, "sell-1");
        assertEq(xaut.balanceOf(venue), 1_000e6);
        assertTrue(facility.isFullyBacked());
        _confirm(1_000e18, "bars-bought-2");
        vm.prank(reserveManager);
        vm.expectRevert(abi.encodeWithSelector(EEAUFacility.BelowBuffer.selector, address(xaut), 1_200e6, FLOOR_X));
        facility.withdraw(address(xaut), venue, 800e6, "sell-2");
        // 5. Only the reserve manager.
        vm.prank(alice);
        vm.expectRevert();
        facility.withdraw(address(xaut), venue, 1e6, "x");
        // 6. A stale attestation (no vault movement for 7 days) blocks a withdrawal again.
        vm.warp(block.timestamp + 7 days + 1);
        vm.prank(reserveManager);
        vm.expectRevert();
        facility.withdraw(address(xaut), venue, 1e6, "sell-3");
    }

    // ------------------------------------------------------------------ fuzz

    /// Any swap in and out, with the fee: the fee is ceil(N x 50 / 10,000) in the token, never in EEAU; supply never
    /// exceeds backing; the facility holds exactly the backing XAUt0.
    function testFuzz_FeeNeverTouchesBacking(uint256 xIn, uint256 xOut) public {
        xIn = bound(xIn, 1, 1_000_000e6);
        xOut = bound(xOut, 0, xIn);
        _fund(alice, 2 * xIn + 10);
        uint256 feeIn = (xIn * FEE + 9_999) / 10_000;
        _swapIn(alice, xIn);
        assertEq(xaut.balanceOf(rch), feeIn);
        assertEq(eeau.totalSupply(), xIn * 1e12);
        if (xOut != 0) {
            vm.prank(alice);
            facility.swapOut(address(xaut), xOut * 1e12, alice);
        }
        uint256 feeOut = xOut == 0 ? 0 : (xOut * FEE + 9_999) / 10_000;
        assertEq(xaut.balanceOf(rch), feeIn + feeOut);
        assertEq(xaut.balanceOf(address(facility)), xIn - xOut);
        assertEq(eeau.totalSupply(), (xIn - xOut) * 1e12);
        assertTrue(facility.isFullyBacked());
    }
}
