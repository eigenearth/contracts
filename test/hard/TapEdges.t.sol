// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {VintageTap} from "../../src/exchange/VintageTap.sol";
import {MetalPrice} from "../../src/oracle/MetalPrice.sol";
import {MockAggregatorV3} from "../../script/lib/MockAggregatorV3.sol";
import {EigenToken} from "../../src/simple/EigenToken.sol";
import {VintageTapBase} from "../VintageTap.t.sol";

/// @dev Exposes the pricing library to fuzzing without a tap around it.
contract PriceHarness {
    function tokensForStable(uint256 a, uint8 dS, uint8 dT, uint256 s, uint256 f, uint16 sp)
        external
        pure
        returns (uint256)
    {
        return MetalPrice.tokensForStable(a, dS, dT, s, f, sp);
    }

    function stableForTokens(uint256 a, uint8 dS, uint8 dT, uint256 s, uint256 f, uint16 sp)
        external
        pure
        returns (uint256)
    {
        return MetalPrice.stableForTokens(a, dS, dT, s, f, sp);
    }
}

/// @notice Hard tests (6 December 2026) on the vintage tap's edges: exact boundaries of the
/// staleness, sequencer grace and reference band; 1-base-unit trades; splitting attacks; a
/// paused token not bricking the tap for other tokens; the per-address daily cap.
contract TapEdgesTest is VintageTapBase {
    PriceHarness internal px;

    function setUp() public override {
        super.setUp();
        px = new PriceHarness();
    }

    // ------------------------------------------------------------ exact edges

    function test_staleness_exactBoundary() public {
        feed.setAnswerAt(GOLD, block.timestamp - 26 hours); // exactly maxStaleness old: still good
        tap.quote(address(usdc), address(v27));
        feed.setAnswerAt(GOLD, block.timestamp - 26 hours - 1); // one second more: refused
        vm.expectRevert();
        tap.quote(address(usdc), address(v27));
    }

    function test_futureTimestamp_refused() public {
        feed.setAnswerAt(GOLD, block.timestamp + 1);
        vm.expectRevert(MetalPrice.BadOracleAnswer.selector);
        tap.quote(address(usdc), address(v27));
    }

    function test_sequencer_graceExactBoundary() public {
        MockAggregatorV3 seq = new MockAggregatorV3(0, "seq", 0);
        vm.prank(admin);
        tap.setSequencerFeed(address(seq), 1 hours);
        seq.setRoundData(1, 0, block.timestamp - 1 hours, block.timestamp, 1); // up exactly `grace` ago
        tap.quote(address(usdc), address(v27));
        seq.setRoundData(2, 0, block.timestamp - 1 hours + 1, block.timestamp, 2); // one second short
        vm.expectRevert();
        tap.quote(address(usdc), address(v27));
        seq.setRoundData(3, 0, 0, block.timestamp, 3); // startedAt 0 (a fresh, unknown feed): refused
        vm.expectRevert();
        tap.quote(address(usdc), address(v27));
    }

    /// The band check is inclusive at exactly maxDeviationBps and refuses one unit beyond, both ways.
    function test_referenceBand_exactEdge_bothSides() public {
        vm.prank(admin);
        tap.setReferenceConfig(1 hours, 100); // 1%
        uint256 refPrice = 3_800_00000000;
        vm.prank(server);
        tap.setReferencePrice("XAU", refPrice);
        uint256 edge = refPrice / 100; // 1% exactly
        feed.setAnswer(int256(refPrice + edge));
        tap.quote(address(usdc), address(v27));
        feed.setAnswer(int256(refPrice - edge));
        tap.quote(address(usdc), address(v27));
        feed.setAnswer(int256(refPrice + edge + 1));
        vm.expectRevert(abi.encodeWithSelector(VintageTap.PriceOutOfBand.selector, refPrice + edge + 1, refPrice, uint16(100)));
        tap.quote(address(usdc), address(v27));
        feed.setAnswer(int256(refPrice - edge - 1));
        vm.expectRevert(abi.encodeWithSelector(VintageTap.PriceOutOfBand.selector, refPrice - edge - 1, refPrice, uint16(100)));
        tap.quote(address(usdc), address(v27));
    }

    /// A price jump: the feed moves 1.5% in one round while the reference is 1%: no trade until the server's
    /// reference catches up (and the reference itself can only move by the REFERENCE_ROLE).
    function test_priceJump_blockedUntilReferenceMoves() public {
        vm.prank(admin);
        tap.setReferenceConfig(1 hours, 100);
        vm.prank(server);
        tap.setReferencePrice("XAU", uint256(GOLD));
        feed.setAnswer(GOLD * 1015 / 1000);
        vm.prank(alice);
        vm.expectRevert();
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
        vm.prank(server);
        tap.setReferencePrice("XAU", uint256(GOLD * 1015 / 1000));
        vm.prank(alice);
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
    }

    /// A feed with more than 8 decimals whose answer rounds to zero at 8 dp is refused, not priced at 0.
    function test_highDecimalFeed_tinyAnswer_refused() public {
        MockAggregatorV3 f18 = new MockAggregatorV3(18, "x", 1e9); // 1e-9 US$: 0 at 8 dp
        vm.prank(admin);
        tap.setMetal("XAU", address(f18), 26 hours, true, "troy oz");
        vm.expectRevert(MetalPrice.BadOracleAnswer.selector);
        tap.quote(address(usdc), address(v27));
    }

    // ------------------------------------------------------------ base units

    /// One base unit of USDC (US$0.000001) buys a few hundred million wei of an 18-dp vintage: rounded DOWN, so
    /// buying those tokens back by exact-out costs no more than the one unit paid (never in the buyer's favour).
    function test_oneBaseUnit_exactIn_roundsForSeller() public {
        (uint256 out,) = tap.quoteExactIn(address(usdc), address(v27), 1);
        assertGt(out, 0);
        (uint256 cost,) = tap.quoteExactOut(address(usdc), address(v27), out);
        assertLe(cost, 1);
        (uint256 cost1,) = tap.quoteExactOut(address(usdc), address(v27), out + 1);
        assertGe(cost1, 1);
        vm.prank(alice);
        assertEq(tap.swapExactIn(address(usdc), address(v27), 1, 0, alice, block.timestamp), out);
    }

    /// One base unit of a vintage still costs at least one base unit of USDC (never free).
    function test_oneBaseUnit_exactOut_neverFree() public {
        uint256 before = usdc.balanceOf(safe);
        vm.prank(alice);
        uint256 paid = tap.swapExactOut(address(usdc), address(v27), 1, type(uint256).max, alice, block.timestamp);
        assertGe(paid, 1);
        assertEq(usdc.balanceOf(safe) - before, paid);
        assertEq(v27.balanceOf(alice), 1);
    }

    /// Splitting a purchase never yields more tokens than one purchase (exact-in floors).
    function testFuzz_splitExactIn_noGain(uint256 a, uint256 b, uint256 spot, uint64 factor, uint16 spread, bool s18)
        public
        view
    {
        a = bound(a, 0, 1e12 * 1e6);
        b = bound(b, 0, 1e12 * 1e6);
        spot = bound(spot, 1, 1e13);
        uint256 f = bound(uint256(factor), 1e15, 1e18);
        spread = uint16(bound(spread, 0, 500));
        uint8 dS = s18 ? 18 : 6;
        uint256 whole = px.tokensForStable(a + b, dS, 18, spot, f, spread);
        uint256 parts = px.tokensForStable(a, dS, 18, spot, f, spread) + px.tokensForStable(b, dS, 18, spot, f, spread);
        assertLe(parts, whole, "splitting gained tokens");
    }

    /// Splitting never costs less in total (exact-out ceils).
    function testFuzz_splitExactOut_noSaving(uint256 a, uint256 b, uint256 spot, uint64 factor, uint16 spread) public view {
        a = bound(a, 0, 1e9 * 1e18);
        b = bound(b, 0, 1e9 * 1e18);
        spot = bound(spot, 1, 1e13);
        uint256 f = bound(uint256(factor), 1e15, 1e18);
        spread = uint16(bound(spread, 0, 500));
        uint256 whole = px.stableForTokens(a + b, 6, 18, spot, f, spread);
        uint256 parts = px.stableForTokens(a, 6, 18, spot, f, spread) + px.stableForTokens(b, 6, 18, spot, f, spread);
        assertGe(parts, whole, "splitting saved money");
    }

    /// Exact-in then the exact-out price of what was bought never exceeds what was paid (no arbitrage
    /// between the two entry points).
    function testFuzz_exactInOut_consistent(uint256 a, uint256 spot, uint64 factor, uint16 spread) public view {
        a = bound(a, 1, 1e12 * 1e6);
        spot = bound(spot, 1e8, 1e13);
        uint256 f = bound(uint256(factor), 1e16, 1e18);
        spread = uint16(bound(spread, 0, 500));
        uint256 out = px.tokensForStable(a, 6, 18, spot, f, spread);
        uint256 cost = px.stableForTokens(out, 6, 18, spot, f, spread);
        assertLe(cost, a, "exact-out cheaper than exact-in");
    }

    /// The most extreme configuration the tap accepts (30-decimal token and stable, the highest
    /// IRR and days, the widest spread) prices without overflow.
    function test_extremeConfig_noOverflow() public view {
        uint256 f = tap.discountFactor(10_000, 3_650);
        assertGt(f, 0);
        px.tokensForStable(1e12 * 1e30, 30, 30, 1e13, f, 500);
        px.stableForTokens(1e9 * 1e30, 30, 30, 1e13, f, 500);
    }

    // ------------------------------------------------------------ pause isolation

    /// A token's own emergency pause stops sales of THAT token only; the other vintage keeps selling,
    /// and the tap is usable again for the paused one after the unpause.
    function test_pausedToken_doesNotBrickTap() public {
        vm.prank(admin);
        v27.pause();
        vm.prank(alice);
        vm.expectRevert();
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
        vm.prank(alice);
        tap.swapExactIn(address(usdc), address(v28), 1_000e6, 0, alice, block.timestamp);
        vm.prank(admin);
        v27.unpause();
        vm.prank(alice);
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
    }

    /// While a token is paused, holders who already own it can't move it, but nothing in the tap's
    /// books moved for the failed purchase (no stablecoin taken, no `sold`, no daily use).
    function test_pausedToken_failedSaleLeavesNoTrace() public {
        uint256 soldBefore = tap.tokenConfig(address(v27)).sold;
        (uint256 aBefore, uint256 gBefore) = tap.remainingToday(alice);
        uint256 payBefore = usdc.balanceOf(safe);
        vm.prank(admin);
        v27.pause();
        vm.prank(alice);
        vm.expectRevert();
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
        assertEq(tap.tokenConfig(address(v27)).sold, soldBefore);
        (uint256 aAfter, uint256 gAfter) = tap.remainingToday(alice);
        assertEq(aAfter, aBefore);
        assertEq(gAfter, gBefore);
        assertEq(usdc.balanceOf(safe), payBefore);
    }

    // ------------------------------------------------------------ the daily cap

    /// GAP (documented, not a bug in the code as written): the per-address daily cap is keyed by the
    /// RECIPIENT, so one payer can buy more than the per-address cap in a day by naming several recipients.
    /// The global daily cap still holds. See docs/checklists/HARD_TESTS_2026-12-06.md C-TAP-1.
    function test_gap_perAddressCap_keyedByRecipient() public {
        vm.prank(safe);
        tap.setLimits(250_000e18, 300_000e18, 2_000_000e18);
        address r2 = makeAddr("alice-second-wallet");
        vm.startPrank(alice);
        tap.swapExactIn(address(usdc), address(v27), 250_000e6, 0, alice, block.timestamp);
        tap.swapExactIn(address(usdc), address(v27), 50_000e6, 0, alice, block.timestamp);
        vm.expectRevert();
        tap.swapExactIn(address(usdc), address(v27), 1e6, 0, alice, block.timestamp); // cap for `alice` as recipient
        tap.swapExactIn(address(usdc), address(v28), 250_000e6, 0, r2, block.timestamp); // same payer, new recipient
        vm.stopPrank();
    }
}
