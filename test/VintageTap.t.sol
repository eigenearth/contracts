// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";

import {EigenToken} from "../src/simple/EigenToken.sol";
import {TravelRuleRegistry} from "../src/simple/TravelRuleRegistry.sol";
import {VintageTap} from "../src/exchange/VintageTap.sol";
import {MetalPrice} from "../src/oracle/MetalPrice.sol";
import {EEAUConvertFulfiller} from "../src/exchange/EEAUConvertFulfiller.sol";
import {MockAggregatorV3} from "../script/lib/MockAggregatorV3.sol";
import {MockStable} from "./utils/ConvertFixture.sol";
import {MockSanctions} from "./simple/SimpleBase.sol";

/// @dev A stablecoin that skims 1% on every transfer (to prove the tap refuses a short payment).
contract FeeStable is ERC20 {
    constructor() ERC20("FEE", "FEE") {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 a) external {
        _mint(to, a);
    }

    function _update(address from, address to, uint256 v) internal override {
        if (from != address(0) && to != address(0)) {
            uint256 fee = v / 100;
            super._update(from, address(0xdead), fee);
            v -= fee;
        }
        super._update(from, to, v);
    }
}

/// @dev Shared set-up: two vintages (EigenToken, 18 dp, open, Travel Rule 0.25 oz with the tap exempt), USDC and USDT
/// (6 dp), an 18-dp stablecoin, the XAU/USD mock feed (8 dp), the sanctions mock, and the tap (UUPS proxy) holding
/// 1,000 oz of each vintage.
abstract contract VintageTapBase is Test {
    uint256 internal constant OZ = 1e18;
    int256 internal constant GOLD = 3_883_59000000; // US$3,883.59, 8 dp (30 Oct 2026 close)
    uint256 internal constant WED_2_DEC_2026_NOON = 1_796_212_800;
    uint64 internal constant JUNE_30_2027 = 1_814_313_600;
    uint64 internal constant JUNE_30_2028 = 1_845_936_000;
    uint64 internal constant MAY_31_2027 = 1_811_721_600;
    uint64 internal constant MAY_31_2028 = 1_843_344_000;
    uint256 internal constant FLOOR = 1_000_00000000; // US$1,000 per oz

    address internal admin = makeAddr("timelock");
    address internal safe = makeAddr("safe"); // MANAGER, INVENTORY, GUARDIAN; also payTo
    address internal ops = makeAddr("ops"); // PAUSER
    address internal server = makeAddr("server"); // REFERENCE
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    TravelRuleRegistry internal travel;
    MockSanctions internal sanctions;
    EigenToken internal v27;
    EigenToken internal v28;
    MockStable internal usdc;
    MockStable internal usdt;
    MockStable internal usd18;
    MockAggregatorV3 internal feed;
    VintageTap internal tap;

    function setUp() public virtual {
        vm.warp(WED_2_DEC_2026_NOON);
        sanctions = new MockSanctions();
        travel = TravelRuleRegistry(
            address(
                new ERC1967Proxy(
                    address(new TravelRuleRegistry()),
                    abi.encodeCall(TravelRuleRegistry.initialize, (admin, 0, address(sanctions)))
                )
            )
        );
        v27 = _vintage("EEAU2027");
        v28 = _vintage("EEAU2028");
        usdc = new MockStable("USDC", 6);
        usdt = new MockStable("USDT", 6);
        usd18 = new MockStable("USD18", 18);
        feed = new MockAggregatorV3(8, "Mock XAU / USD (test only)", GOLD);

        tap = VintageTap(
            address(
                new ERC1967Proxy(
                    address(new VintageTap()), abi.encodeCall(VintageTap.initialize, (admin, 0, safe, address(sanctions)))
                )
            )
        );

        vm.startPrank(admin);
        travel.grantRole(travel.POLICY_ROLE(), admin);
        travel.grantRole(travel.COMPLIANCE_OFFICER_ROLE(), admin);
        travel.setPolicy(address(v27), true, OZ / 4);
        travel.setPolicy(address(v28), true, OZ / 4);
        travel.setExempt(address(v27), address(tap), true); // pool-like infrastructure (D31)
        travel.setExempt(address(v28), address(tap), true);

        tap.grantRole(tap.MANAGER_ROLE(), safe);
        tap.grantRole(tap.INVENTORY_ROLE(), safe);
        tap.grantRole(tap.GUARDIAN_ROLE(), safe);
        tap.grantRole(tap.PAUSER_ROLE(), ops);
        tap.grantRole(tap.REFERENCE_ROLE(), server);
        tap.setMetal("XAU", address(feed), 26 hours, true, "troy oz");
        v27.mintWithRef(address(tap), 1_000 * OZ, "tap-seed");
        v28.mintWithRef(address(tap), 1_000 * OZ, "tap-seed");
        vm.stopPrank();

        vm.startPrank(safe);
        tap.setToken(address(v27), "XAU", VintageTap.Kind.Vintage, true, 2500, 100, JUNE_30_2027, MAY_31_2027, FLOOR, 500 * OZ);
        tap.setToken(address(v28), "XAU", VintageTap.Kind.Vintage, true, 2500, 100, JUNE_30_2028, MAY_31_2028, FLOOR, 500 * OZ);
        tap.setLimits(250_000e18, 500_000e18, 2_000_000e18);
        vm.stopPrank();
        // Accepted stablecoins are the admin's (the timelock) since TAP-01.
        vm.startPrank(admin);
        tap.setStable(address(usdc), true, address(0), 0, 0);
        tap.setStable(address(usdt), true, address(0), 0, 0);
        tap.setStable(address(usd18), true, address(0), 0, 0);
        vm.stopPrank();

        for (uint256 i; i < 2; ++i) {
            address who = i == 0 ? alice : bob;
            usdc.mint(who, 10_000_000e6);
            usdt.mint(who, 10_000_000e6);
            usd18.mint(who, 10_000_000e18);
            vm.startPrank(who);
            usdc.approve(address(tap), type(uint256).max);
            usdt.approve(address(tap), type(uint256).max);
            usd18.approve(address(tap), type(uint256).max);
            vm.stopPrank();
        }
    }

    function _vintage(string memory sym) internal returns (EigenToken t) {
        t = EigenToken(
            address(
                new ERC1967Proxy(
                    address(new EigenToken()),
                    abi.encodeCall(EigenToken.initialize, (sym, sym, 18, admin, 0, address(travel), false))
                )
            )
        );
        vm.startPrank(admin);
        t.grantRole(t.MINTER_ROLE(), admin);
        t.setMintAllowance(admin, type(uint256).max);
        t.grantRole(t.ALLOWLIST_ROLE(), admin);
        t.grantRole(t.PAUSER_ROLE(), admin);
        vm.stopPrank();
    }

    /// @dev The price formula, written out independently of the contract.
    function _expectedPrice(uint256 spot, uint256 factor, uint16 spread) internal pure returns (uint256) {
        return Math.mulDiv(spot, factor * (10_000 + uint256(spread)), 1e18 * 10_000, Math.Rounding.Ceil);
    }
}

contract VintageTapTest is VintageTapBase {
    // ------------------------------------------------------------- the factor

    // Generated by script/vintage_tap_reference.py --sol (exact integer replica; Decimal at 60 digits agrees within 1 wei).
    function _vectors() internal pure returns (uint256[3][] memory v) {
        v = new uint256[3][](21);
        v[0] = [uint256(2500), 1, 999388834642295521];
        v[1] = [uint256(2500), 30, 981826598791801227];
        v[2] = [uint256(2500), 207, 881130176134803602];
        v[3] = [uint256(2500), 365, 800000000000000000];
        v[4] = [uint256(2500), 572, 704904140907842881];
        v[5] = [uint256(2500), 573, 704473327916417571];
        v[6] = [uint256(2500), 938, 563578662333134057];
        v[7] = [uint256(2500), 1000, 542616649055191576];
        v[8] = [uint256(2500), 3650, 107374182400000000];
        v[9] = [uint256(3000), 1, 999281452075270987];
        v[10] = [uint256(3000), 207, 861747577928277391];
        v[11] = [uint256(3000), 365, 769230769230769231];
        v[12] = [uint256(3000), 572, 662882752252521070];
        v[13] = [uint256(3000), 938, 509543414789654895];
        v[14] = [uint256(1), 1, 999999726041132504];
        v[15] = [uint256(1), 3650, 999000549780071480];
        v[16] = [uint256(10000), 1, 998102768651594634];
        v[17] = [uint256(10000), 365, 500000000000000000];
        v[18] = [uint256(10000), 3650, 976562500000000];
        v[19] = [uint256(800), 400, 919117905730968468];
        v[20] = [uint256(1234), 777, 780591807760872156];
    }

    function test_factorMatchesReference() public view {
        uint256[3][] memory v = _vectors();
        for (uint256 i; i < v.length; ++i) {
            assertEq(tap.discountFactor(v[i][0], v[i][1]), v[i][2], "factor vector");
        }
        assertEq(tap.discountFactor(2500, 0), 1e18);
        assertEq(tap.discountFactor(0, 500), 1e18);
    }

    /// The factor falls with time and with the rate, and stays in (0, 1].
    function testFuzz_factorMonotone(uint16 bps, uint16 daysA, uint16 daysB) public view {
        bps = uint16(bound(bps, 1, 10_000));
        uint256 a = bound(daysA, 0, 3650);
        uint256 b = bound(daysB, a, 3650);
        uint256 fa = tap.discountFactor(bps, a);
        uint256 fb = tap.discountFactor(bps, b);
        assertLe(fb, fa);
        assertLe(fa, 1e18);
        assertGt(fb, 0);
        if (bps < 10_000) assertGe(fa, tap.discountFactor(bps + 1, a));
    }

    // -------------------------------------------------------------- the price

    function test_priceMatchesFormula() public view {
        VintageTap.Quote memory q = tap.quote(address(usdc), address(v27));
        // 2 Dec 2026 to 30 Jun 2027: 210 days
        assertEq(q.daysToDelivery, 210);
        assertEq(q.irrBps, 2500);
        assertEq(q.spreadBps, 100);
        assertEq(q.spot, uint256(GOLD));
        assertEq(q.factor, tap.discountFactor(2500, 210));
        assertEq(q.price, _expectedPrice(uint256(GOLD), q.factor, 100));
        assertEq(q.midPrice, uint256(GOLD) * q.factor / 1e18);
        assertEq(q.roundId, 1);
        assertGt(q.price, q.midPrice);
        assertLt(q.price, uint256(GOLD));
    }

    function test_worked_example_exactIn_1000_usdc() public {
        (uint256 out, VintageTap.Quote memory q) = tap.quoteExactIn(address(usdc), address(v28), 1_000e6);
        uint256 payBefore = usdc.balanceOf(safe);
        vm.prank(alice);
        uint256 got = tap.swapExactIn(address(usdc), address(v28), 1_000e6, out, alice, block.timestamp);
        assertEq(got, out);
        assertEq(v28.balanceOf(alice), out);
        assertEq(usdc.balanceOf(safe) - payBefore, 1_000e6, "stable straight to payTo");
        assertEq(usdc.balanceOf(address(tap)), 0, "tap never holds stables");
        assertEq(out, Math.mulDiv(1_000e6, 1e26 * 1e4 * 1e18, 1e6 * q.spot * q.factor * 10_100));
        emit log_named_uint("EEAU2028 days", q.daysToDelivery);
        emit log_named_uint("factor (18 dp)", q.factor);
        emit log_named_uint("price incl. spread (8 dp)", q.price);
        emit log_named_uint("1,000 USDC buys (18 dp)", out);
        assertEq(tap.tokenConfig(address(v28)).sold, out);
    }

    function test_exactOut() public {
        uint256 want = 2 * OZ;
        (uint256 need, VintageTap.Quote memory q) = tap.quoteExactOut(address(usdt), address(v27), want);
        assertEq(need, Math.mulDiv(want, 1e6 * q.spot * q.factor * 10_100, 1e26 * 1e4 * 1e18, Math.Rounding.Ceil));
        vm.prank(alice);
        uint256 paid = tap.swapExactOut(address(usdt), address(v27), want, need, bob, block.timestamp);
        assertEq(paid, need);
        assertEq(v27.balanceOf(bob), want);
        assertEq(usdt.balanceOf(safe), need);
    }

    function test_slippage_and_deadline() public {
        (uint256 out,) = tap.quoteExactIn(address(usdc), address(v27), 1_000e6);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.InsufficientOutput.selector, out, out + 1));
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, out + 1, alice, block.timestamp);

        (uint256 need,) = tap.quoteExactOut(address(usdc), address(v27), OZ);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.ExcessiveInput.selector, need, need - 1));
        tap.swapExactOut(address(usdc), address(v27), OZ, need - 1, alice, block.timestamp);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.Expired.selector, block.timestamp - 1));
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp - 1);
    }

    function test_travelRule_exempt_above_threshold() public {
        // 10 oz is far above the 0.25 oz threshold: the tap is exempt, so no pre-cleared record is needed.
        (uint256 need,) = tap.quoteExactOut(address(usdc), address(v27), 10 * OZ);
        vm.prank(alice);
        tap.swapExactOut(address(usdc), address(v27), 10 * OZ, need, alice, block.timestamp);
        assertEq(v27.balanceOf(alice), 10 * OZ);
    }

    // ------------------------------------------------------------- decimals

    function test_decimals_18_stable() public {
        (uint256 out6,) = tap.quoteExactIn(address(usdc), address(v27), 1_000e6);
        (uint256 out18,) = tap.quoteExactIn(address(usd18), address(v27), 1_000e18);
        assertEq(out6, out18, "same dollars, same tokens, whatever the decimals");
        vm.prank(alice);
        tap.swapExactIn(address(usd18), address(v27), 1_000e18, out18, alice, block.timestamp);
        assertEq(usd18.balanceOf(safe), 1_000e18);
    }

    function test_decimals_6_vintage() public {
        MockStable v6 = new MockStable("V6", 6);
        v6.mint(address(tap), 1_000e6);
        vm.prank(safe);
        tap.setToken(address(v6), "XAU", VintageTap.Kind.Vintage, true, 2500, 100, JUNE_30_2027, MAY_31_2027, FLOOR, 1_000e6);
        (uint256 out6, VintageTap.Quote memory q) = tap.quoteExactIn(address(usdc), address(v6), 1_000e6);
        (uint256 out18,) = tap.quoteExactIn(address(usdc), address(v27), 1_000e6);
        assertEq(out6, Math.mulDiv(1_000e6, 1e14 * 1e4 * 1e18, 1e6 * q.spot * q.factor * 10_100));
        assertEq(out6, out18 / 1e12, "6-dp vintage is the 18-dp amount truncated");
        vm.prank(alice);
        tap.swapExactIn(address(usdc), address(v6), 1_000e6, out6, alice, block.timestamp);
        assertEq(v6.balanceOf(alice), out6);
    }

    // ------------------------------------------------------------------ feed

    function test_staleFeed_noTrade() public {
        feed.setAnswerAt(GOLD, block.timestamp - 26 hours - 1);
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(MetalPrice.StalePrice.selector, block.timestamp - 26 hours - 1, uint64(26 hours))
        );
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
    }

    function test_badAnswers_noTrade() public {
        feed.setAnswer(0);
        vm.expectRevert(MetalPrice.BadOracleAnswer.selector);
        tap.quote(address(usdc), address(v27));
        feed.setAnswer(-1);
        vm.expectRevert(MetalPrice.BadOracleAnswer.selector);
        tap.quote(address(usdc), address(v27));
        feed.setAnswer(GOLD);
        feed.setIncomplete();
        vm.expectRevert(MetalPrice.BadOracleAnswer.selector);
        tap.quote(address(usdc), address(v27));
        feed.setRoundData(9, GOLD, block.timestamp, block.timestamp + 1, 9);
        vm.expectRevert(MetalPrice.BadOracleAnswer.selector);
        tap.quote(address(usdc), address(v27));
    }

    function test_sequencer_down_and_grace() public {
        MockAggregatorV3 seq = new MockAggregatorV3(0, "Mock sequencer (test only)", 0);
        vm.prank(admin);
        tap.setSequencerFeed(address(seq), 1 hours);
        seq.setRoundData(1, 0, block.timestamp - 2 hours, block.timestamp, 1);
        tap.quote(address(usdc), address(v27)); // up and past its grace
        seq.setRoundData(2, 1, block.timestamp, block.timestamp, 2);
        vm.expectRevert(MetalPrice.SequencerDown.selector);
        tap.quote(address(usdc), address(v27));
        seq.setRoundData(3, 0, block.timestamp - 10 minutes, block.timestamp, 3);
        vm.expectRevert(abi.encodeWithSelector(MetalPrice.SequencerGrace.selector, block.timestamp - 10 minutes, 1 hours));
        tap.quote(address(usdc), address(v27));
    }

    function test_marketClosed_weekend() public {
        // Saturday 5 Dec 2026 12:00 UTC: closed.
        vm.warp(1_796_472_000);
        feed.setAnswer(GOLD);
        assertTrue(tap.isMarketClosed(block.timestamp));
        vm.expectRevert(VintageTap.MarketClosed.selector);
        tap.quote(address(usdc), address(v27));
        vm.prank(admin);
        tap.setTradeWhenMarketClosed(true);
        tap.quote(address(usdc), address(v27));
        // Friday 20:59 open; 21:00 closed; Sunday 23:00 open again.
        assertFalse(tap.isMarketClosed(1_796_417_940));
        assertTrue(tap.isMarketClosed(1_796_418_000));
        assertTrue(tap.isMarketClosed(1_796_418_000 + 50 hours - 1));
        assertFalse(tap.isMarketClosed(1_796_418_000 + 50 hours));
    }

    function test_reference_band() public {
        vm.prank(admin);
        tap.setReferenceConfig(1 hours, 100); // 1%
        vm.expectRevert(abi.encodeWithSelector(VintageTap.ReferenceStale.selector, uint64(0), uint64(1 hours)));
        tap.quote(address(usdc), address(v27));
        vm.prank(server);
        tap.setReferencePrice("XAU", uint256(GOLD) * 1005 / 1000); // 0.5% away: fine
        tap.quote(address(usdc), address(v27));
        vm.prank(server);
        tap.setReferencePrice("XAU", uint256(GOLD) * 1020 / 1000); // 2% away: no trade
        vm.expectRevert();
        tap.quote(address(usdc), address(v27));
        vm.warp(block.timestamp + 2 hours);
        feed.setAnswer(GOLD);
        vm.expectRevert();
        tap.quote(address(usdc), address(v27));
    }

    function test_depeg_noTrade() public {
        MockAggregatorV3 peg = new MockAggregatorV3(8, "Mock USDT / USD (test only)", 1e8);
        vm.prank(admin);
        tap.setStable(address(usdt), true, address(peg), 50, 1 days); // 0.5% band
        tap.quote(address(usdt), address(v27));
        peg.setAnswer(0.99e8);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.Depegged.selector, address(usdt), uint256(0.99e8)));
        tap.quote(address(usdt), address(v27));
        peg.setAnswerAt(1e8, block.timestamp - 2 days);
        vm.expectRevert();
        tap.quote(address(usdt), address(v27));
        // USDC (no peg feed) unaffected
        tap.quote(address(usdc), address(v27));
    }

    function test_floor_neverSellBelow() public {
        feed.setAnswer(800_00000000); // gold crashes to US$800: price under the US$1,000 floor
        vm.prank(alice);
        vm.expectRevert();
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
        // the manager may raise the floor but not lower it
        vm.prank(safe);
        tap.setFloor(address(v27), FLOOR * 2);
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.FloorLowerNeedsAdmin.selector, FLOOR * 2, FLOOR));
        tap.setFloor(address(v27), FLOOR);
        vm.prank(admin);
        tap.setFloor(address(v27), FLOOR);
        assertEq(tap.tokenConfig(address(v27)).floorPrice, FLOOR);
    }

    // ------------------------------------------------------------------ caps

    function test_caps() public {
        vm.prank(safe);
        tap.setLimits(1_000e18, 1_500e18, 2_500e18);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.AboveTxCap.selector, 1_001e18, 1_000e18));
        tap.swapExactIn(address(usdc), address(v27), 1_001e6, 0, alice, block.timestamp);

        vm.startPrank(alice);
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.AboveAddressDailyCap.selector, alice, 1_501e18, 1_500e18));
        tap.swapExactIn(address(usdc), address(v27), 501e6, 0, alice, block.timestamp);
        tap.swapExactIn(address(usdc), address(v27), 500e6, 0, alice, block.timestamp);
        vm.stopPrank();
        (uint256 left, uint256 global) = tap.remainingToday(alice);
        assertEq(left, 0);
        assertEq(global, 1_000e18);

        vm.startPrank(bob);
        tap.swapExactIn(address(usdc), address(v28), 1_000e6, 0, bob, block.timestamp);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.AboveGlobalDailyCap.selector, 2_501e18, 2_500e18));
        tap.swapExactIn(address(usdc), address(v28), 1e6, 0, bob, block.timestamp);
        vm.stopPrank();

        // next UTC day: fresh daily caps
        vm.warp(block.timestamp + 1 days);
        feed.setAnswer(GOLD);
        vm.prank(alice);
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
    }

    function test_vintageTotalCap_and_inventory() public {
        vm.prank(safe);
        tap.setToken(address(v27), "XAU", VintageTap.Kind.Vintage, true, 2500, 100, JUNE_30_2027, MAY_31_2027, FLOOR, 3 * OZ);
        (uint256 need,) = tap.quoteExactOut(address(usdc), address(v27), 3 * OZ);
        vm.prank(alice);
        tap.swapExactOut(address(usdc), address(v27), 3 * OZ, need, alice, block.timestamp);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.AboveTokenCap.selector, address(v27), 1, 0));
        tap.swapExactOut(address(usdc), address(v27), 1, type(uint256).max, alice, block.timestamp);

        // inventory: withdraw all but 1 oz, then try to buy 2
        vm.prank(safe);
        tap.withdrawInventory(address(v28), 999 * OZ, "back-to-safe");
        assertEq(v28.balanceOf(safe), 999 * OZ);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.InventoryShort.selector, address(v28), 2 * OZ, OZ));
        tap.swapExactOut(address(usdc), address(v28), 2 * OZ, type(uint256).max, alice, block.timestamp);
        // the Safe tops it back up
        vm.startPrank(safe);
        v28.approve(address(tap), 999 * OZ);
        tap.topUp(address(v28), 999 * OZ, "top-up");
        vm.stopPrank();
        assertEq(tap.inventory(address(v28)), 1_000 * OZ);
    }

    // ------------------------------------------------------------- sanctions

    function test_sanctioned_cannotBuy() public {
        sanctions.set(alice, true);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.Sanctioned.selector, alice));
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
        // nor buy for a clean recipient, nor send to a sanctioned one
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.Sanctioned.selector, alice));
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, bob, block.timestamp);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.Sanctioned.selector, alice));
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
        // nor through a router: tx.origin is screened
        vm.prank(bob, alice);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.Sanctioned.selector, alice));
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, bob, block.timestamp);
        assertFalse(tap.isClear(alice));
    }

    function test_sanctionsOracleDown_failsClosed() public {
        sanctions.breakIt(true);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.Sanctioned.selector, alice));
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
    }

    function test_tokenBlocklist_and_tokenPause_apply() public {
        vm.prank(admin);
        v27.setBlocked(bob, true);
        vm.prank(alice);
        vm.expectRevert();
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, bob, block.timestamp);
        vm.prank(admin);
        v28.pause();
        vm.prank(alice);
        vm.expectRevert();
        tap.swapExactIn(address(usdc), address(v28), 1_000e6, 0, alice, block.timestamp);
        assertEq(usdc.balanceOf(safe), 0, "nothing paid when the transfer out fails");
    }

    function test_mainnetNeedsSanctionsOracle() public {
        VintageTap impl = new VintageTap();
        vm.chainId(8453);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.SanctionsOracleRequired.selector, uint256(8453)));
        new ERC1967Proxy(address(impl), abi.encodeCall(VintageTap.initialize, (admin, 0, safe, address(0))));
    }

    // ------------------------------------------------------- pause and roles

    function test_paused_noTrade() public {
        vm.prank(ops);
        tap.pause();
        vm.prank(alice);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
        vm.prank(ops);
        vm.expectRevert();
        tap.unpause(); // the pauser can't lift it
        vm.prank(safe);
        tap.unpause();
        vm.prank(alice);
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
    }

    function test_pauserSwitchesOff_notOn() public {
        vm.prank(ops);
        tap.setTokenEnabled(address(v27), false);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.TokenNotOnSale.selector, address(v27)));
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
        vm.prank(ops);
        vm.expectRevert();
        tap.setTokenEnabled(address(v27), true);
        vm.prank(ops);
        tap.setStableEnabled(address(usdt), false);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.StableNotAccepted.selector, address(usdt)));
        tap.swapExactIn(address(usdt), address(v28), 1_000e6, 0, alice, block.timestamp);
    }

    function test_saleEnd() public {
        vm.warp(MAY_31_2027);
        feed.setAnswer(GOLD);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.SaleEnded.selector, address(v27), MAY_31_2027));
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, alice, block.timestamp);
    }

    function test_guardianRevoke() public {
        bytes32 pauser = tap.PAUSER_ROLE();
        vm.prank(safe);
        tap.guardianRevoke(pauser, ops);
        assertFalse(tap.hasRole(pauser, ops));
        bytes32 upg = tap.UPGRADER_ROLE();
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.GuardianCannotRevoke.selector, upg));
        tap.guardianRevoke(upg, admin);
        vm.prank(safe);
        vm.expectRevert();
        tap.grantRole(pauser, ops); // granting stays with the timelock
    }

    function test_onlyRoles() public {
        VintageTap impl2 = new VintageTap();
        vm.startPrank(alice);
        vm.expectRevert();
        tap.setIrr(address(v27), 0, 0);
        vm.expectRevert();
        tap.setLimits(type(uint256).max, type(uint256).max, type(uint256).max);
        vm.expectRevert();
        tap.withdrawInventory(address(v27), 1, "x");
        vm.expectRevert();
        tap.withdrawInventoryTo(address(v27), alice, 1, "x");
        vm.expectRevert();
        tap.setMetal("XAU", address(feed), 1, true, "troy oz");
        vm.expectRevert();
        tap.upgradeToAndCall(address(impl2), "");
        vm.stopPrank();
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.BadBps.selector, uint16(10_001)));
        tap.setIrr(address(v27), 10_001, 100);
    }

    function test_irrChange_movesPrice() public {
        VintageTap.Quote memory a = tap.quote(address(usdc), address(v28));
        vm.prank(safe);
        tap.setIrr(address(v28), 3000, 100);
        VintageTap.Quote memory b = tap.quote(address(usdc), address(v28));
        assertLt(b.price, a.price);
        assertEq(b.factor, tap.discountFactor(3000, b.daysToDelivery));
    }

    function test_payerIsPayTo_refused() public {
        usdc.mint(safe, 1_000e6);
        vm.startPrank(safe);
        usdc.approve(address(tap), type(uint256).max);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.PayerIsPayTo.selector, safe));
        tap.swapExactIn(address(usdc), address(v27), 1_000e6, 0, safe, block.timestamp);
        vm.stopPrank();
    }

    function test_feeOnTransferStable_refused() public {
        FeeStable fee = new FeeStable();
        fee.mint(alice, 10_000e6);
        vm.prank(admin); // listing a stablecoin is the admin's (TAP-01)
        tap.setStable(address(fee), true, address(0), 0, 0);
        vm.startPrank(alice);
        fee.approve(address(tap), type(uint256).max);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.ShortPayment.selector, 1_000e6, 990e6));
        tap.swapExactIn(address(fee), address(v27), 1_000e6, 0, alice, block.timestamp);
        vm.stopPrank();
    }

    // ------------------------------------------------- vault token, metals

    function _listEeau() internal returns (EigenToken eeau) {
        eeau = _vintage("EEAU");
        vm.prank(admin);
        eeau.mintWithRef(address(tap), 1_000 * OZ, "tap-seed");
        vm.prank(admin);
        travel.setPolicy(address(eeau), true, OZ / 4);
        vm.prank(admin);
        travel.setExempt(address(eeau), address(tap), true);
        vm.prank(safe);
        tap.setToken(address(eeau), "XAU", VintageTap.Kind.Vault, true, 0, 100, 0, type(uint64).max, FLOOR, 500 * OZ);
    }

    function test_vaultToken_atSpotPlusSpread() public {
        EigenToken eeau = _listEeau();
        (uint256 out, VintageTap.Quote memory q) = tap.quoteExactIn(address(usdc), address(eeau), 1_000e6);
        assertEq(uint8(q.kind), uint8(VintageTap.Kind.Vault));
        assertEq(q.factor, 1e18);
        assertEq(q.daysToDelivery, 0);
        assertEq(q.midPrice, uint256(GOLD));
        assertEq(q.price, uint256(GOLD) * 101 / 100);
        vm.prank(alice);
        tap.swapExactIn(address(usdc), address(eeau), 1_000e6, out, alice, block.timestamp);
        assertEq(eeau.balanceOf(alice), out);
    }

    /// The standard pricing mechanism: for EEAU the tap gives exactly what EEAUConvertFulfiller gives, on the same
    /// feed at the same moment, with the same spread.
    function testFuzz_matchesFulfiller(uint256 amountIn, int256 gold, uint16 spread, bool use18) public {
        EigenToken eeau = _listEeau();
        EEAUConvertFulfiller f = EEAUConvertFulfiller(
            address(
                new ERC1967Proxy(
                    address(new EEAUConvertFulfiller()),
                    abi.encodeCall(EEAUConvertFulfiller.initialize, (admin, 0, address(eeau), safe, address(0), address(0), address(travel)))
                )
            )
        );
        vm.prank(admin);
        f.setPriceFeed(address(feed), 26 hours, 100);
        gold = int256(bound(uint256(gold), 1_000_00000000, 20_000_00000000));
        spread = uint16(bound(spread, 0, 500));
        feed.setAnswer(gold);
        vm.prank(safe);
        tap.setIrr(address(eeau), 0, spread);
        uint8 d = use18 ? 18 : 6;
        amountIn = bound(amountIn, 1, 10_000_000 * 10 ** d);
        (uint256 tapOut, VintageTap.Quote memory q) = tap.quoteExactIn(use18 ? address(usd18) : address(usdc), address(eeau), amountIn);
        uint256 fulfillerPrice = f.oraclePrice();
        assertEq(q.spot, fulfillerPrice, "same spot");
        assertEq(tapOut, f.eeauForStable(amountIn, d, fulfillerPrice, spread), "same tokens");
    }

    function test_kindRules() public {
        vm.startPrank(safe);
        vm.expectRevert(VintageTap.BadKind.selector);
        tap.setToken(address(v27), "XAU", VintageTap.Kind.Vault, true, 2500, 100, 0, type(uint64).max, FLOOR, OZ);
        vm.expectRevert(VintageTap.BadKind.selector);
        tap.setToken(address(v27), "XAU", VintageTap.Kind.Vault, true, 0, 100, JUNE_30_2027, type(uint64).max, FLOOR, OZ);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.BadDates.selector, uint64(0), MAY_31_2027));
        tap.setToken(address(v27), "XAU", VintageTap.Kind.Vintage, true, 2500, 100, 0, MAY_31_2027, FLOOR, OZ);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.UnknownMetal.selector, bytes32("XPT")));
        tap.setToken(address(v27), "XPT", VintageTap.Kind.Vintage, true, 2500, 100, JUNE_30_2027, MAY_31_2027, FLOOR, OZ);
        vm.stopPrank();
    }

    /// A second metal is data, not code: silver (XAG) with its own feed prices its own token.
    function test_secondMetal_silver() public {
        MockAggregatorV3 xag = new MockAggregatorV3(8, "Mock XAG / USD (test only)", 48_50000000); // US$48.50
        EigenToken eeag = _vintage("EEAG2028");
        vm.prank(admin);
        eeag.mintWithRef(address(tap), 10_000 * OZ, "tap-seed");
        vm.prank(admin);
        tap.setMetal("XAG", address(xag), 26 hours, true, "troy oz");
        vm.prank(safe);
        tap.setToken(address(eeag), "XAG", VintageTap.Kind.Vintage, true, 2500, 100, JUNE_30_2028, MAY_31_2028, 10_00000000, 5_000 * OZ);
        VintageTap.Quote memory q = tap.quote(address(usdc), address(eeag));
        assertEq(q.metal, bytes32("XAG"));
        assertEq(q.spot, 48_50000000);
        assertEq(q.price, _expectedPrice(48_50000000, tap.discountFactor(2500, q.daysToDelivery), 100));
        // the gold token is unaffected, and the silver feed going stale stops silver only
        xag.setAnswerAt(48_50000000, block.timestamp - 27 hours);
        vm.expectRevert();
        tap.quote(address(usdc), address(eeag));
        tap.quote(address(usdc), address(v28));
        // the pauser can switch a metal off
        xag.setAnswer(48_50000000);
        vm.prank(ops);
        tap.setMetalEnabled("XAG", false);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.MetalOff.selector, bytes32("XAG")));
        tap.quote(address(usdc), address(eeag));
    }

    // ------------------------------------------------------------------ fuzz

    /// Exact in: the output is the formula's floor, the effective price is never below the quoted price or the floor.
    function testFuzz_exactIn(uint256 amountIn, int256 gold, uint16 irr, uint16 spread, bool use18) public {
        gold = int256(bound(uint256(gold), 1_500_00000000, 20_000_00000000));
        irr = uint16(bound(irr, 0, 10_000));
        spread = uint16(bound(spread, 0, 500));
        feed.setAnswer(gold);
        vm.prank(safe);
        tap.setIrr(address(v28), irr, spread);
        vm.prank(admin);
        tap.setFloor(address(v28), 100_00000000); // US$100: the fuzz explores prices, test_floor the floor
        MockStable s = use18 ? usd18 : usdc;
        uint256 unit = use18 ? 1e18 : 1e6;
        amountIn = bound(amountIn, unit / 100, 200_000 * unit);
        (uint256 out, VintageTap.Quote memory q) = tap.quoteExactIn(address(s), address(v28), amountIn);
        vm.assume(out > 0 && out <= 500 * OZ);
        assertEq(q.price, _expectedPrice(uint256(gold), tap.discountFactor(irr, q.daysToDelivery), spread));
        vm.prank(alice);
        uint256 got = tap.swapExactIn(address(s), address(v28), amountIn, 0, alice, block.timestamp);
        assertEq(got, out);
        // effective price per oz (8 dp, from the dollars paid) >= the quoted price >= the floor
        assertGe(Math.mulDiv(amountIn, 1e8 * OZ, unit * got) + 1, q.price); // q.price is the exact price rounded up
        assertGe(q.price, 100_00000000);
    }

    /// Exact out: the input is the formula's ceiling; paying one unit less would not cover the tokens.
    function testFuzz_exactOut(uint256 amountOut, uint16 irr) public {
        irr = uint16(bound(irr, 0, 10_000));
        vm.prank(safe);
        tap.setIrr(address(v27), irr, 100);
        amountOut = bound(amountOut, 1e12, 50 * OZ);
        (uint256 need, VintageTap.Quote memory q) = tap.quoteExactOut(address(usdc), address(v27), amountOut);
        vm.prank(alice);
        uint256 paid = tap.swapExactOut(address(usdc), address(v27), amountOut, need, alice, block.timestamp);
        assertEq(paid, need);
        uint256 cost = amountOut * 1e6 * q.spot * q.factor * 10_100; // / 1e(26+4+18) = US$ units of USDC
        assertGe(paid * 1e48, cost, "paid covers the exact cost");
        if (paid > 0) assertLt((paid - 1) * 1e48, cost, "one unit less would not");
    }
}

/// @dev Random swaps by random buyers in random sizes, with the feed and the clock moving.
///
/// Sizes (9 Dec 2026). swapIn and swapOut draw within the tap's per-transaction cap, and swapAboveCap draws only above
/// it. Before, both drew from ranges mostly above the cap (US$300,000 and 100 oz against a US$100,000 cap), and
/// forge-std's bound() wraps a fuzzed value below the minimum (the fuzzer's small integers: 468, 1078, 4236 ...) to
/// near the maximum, so most swaps were refused with AboveTxCap. A run of 64 calls then sometimes had no fill at all
/// and afterInvariant ("no swap went through") failed, intermittently, over the 1,024 runs of a release check (4
/// invariants x 128 runs x 2 compiler profiles). The tap was right to refuse every one of them. The refusals above the cap are now
/// their own action, and the cap itself is an invariant (no fill above it), so nothing is explored less.
contract VintageTapHandler is Test {
    VintageTap internal tap;
    MockAggregatorV3 internal feed;
    address[] internal stables;
    address[] internal vints;
    address[] internal buyers;
    address internal safe;

    uint256 public ghostPaid; // stablecoin received by payTo, US$ 18 dp
    mapping(address => uint256) public ghostOut;
    uint256 public ghostMinEffectiveOverFloor = type(uint256).max; // smallest (effective price − floor) seen
    uint256 public swaps;
    uint256 public ghostMaxTxUsd; // the largest single fill, US$ 18 dp
    uint256 public aboveCapTries; // attempts above the per-transaction cap (each must be refused)
    bool public breach; // a sale below the floor
    mapping(uint256 => uint256) public ghostDayUsd;

    constructor(VintageTap t, MockAggregatorV3 f, address[] memory s, address[] memory v, address[] memory b, address safe_) {
        tap = t;
        feed = f;
        stables = s;
        vints = v;
        buyers = b;
        safe = safe_;
    }

    /// The per-transaction cap in a stablecoin of `d` decimals (rounded down).
    function _capIn(uint8 d) private view returns (uint256) {
        return tap.limits().maxPerTx / 10 ** (18 - d);
    }

    /// Exact in: from US$0.01 up to the per-transaction cap.
    function swapIn(uint256 si, uint256 vi, uint256 bi, uint256 amount) external {
        address s = stables[si % stables.length];
        address v = vints[vi % vints.length];
        address b = buyers[bi % buyers.length];
        uint8 d = ERC20(s).decimals();
        amount = bound(amount, 10 ** d / 100, _capIn(d));
        vm.prank(b);
        try tap.swapExactIn(s, v, amount, 0, b, block.timestamp) returns (uint256 out) {
            _record(s, v, amount, out, d);
        } catch {}
    }

    /// Exact out: from 1e9 units up to what the per-transaction cap buys at the current price (100 oz if there is no
    /// price, e.g. below the floor: then the swap is refused, as it should be).
    function swapOut(uint256 si, uint256 vi, uint256 bi, uint256 amount) external {
        address s = stables[si % stables.length];
        address v = vints[vi % vints.length];
        address b = buyers[bi % buyers.length];
        uint8 d = ERC20(s).decimals();
        uint256 most = 100e18;
        try tap.quoteExactIn(s, v, _capIn(d)) returns (uint256 out, VintageTap.Quote memory) {
            if (out >= 1e9) most = out;
        } catch {}
        amount = bound(amount, 1e9, most);
        vm.prank(b);
        try tap.swapExactOut(s, v, amount, type(uint256).max, b, block.timestamp) returns (uint256 paid) {
            _record(s, v, paid, amount, d);
        } catch {}
    }

    /// Exact in, above the per-transaction cap (up to US$300,000): always refused (invariant_neverAboveTxCap).
    function swapAboveCap(uint256 si, uint256 vi, uint256 bi, uint256 amount) external {
        address s = stables[si % stables.length];
        address v = vints[vi % vints.length];
        address b = buyers[bi % buyers.length];
        uint8 d = ERC20(s).decimals();
        uint256 cap = _capIn(d);
        amount = bound(amount, cap + 1, cap + 200_000 * 10 ** d);
        aboveCapTries++;
        vm.prank(b);
        try tap.swapExactIn(s, v, amount, 0, b, block.timestamp) returns (uint256 out) {
            _record(s, v, amount, out, d);
        } catch {}
    }

    function moveGold(int256 gold) external {
        gold = int256(bound(uint256(gold), 500_00000000, 10_000_00000000));
        feed.setAnswer(gold);
    }

    function passTime(uint256 secs) external {
        vm.warp(block.timestamp + bound(secs, 1, 3 days));
        feed.setAnswer(feed.answer());
    }

    function _record(address, address v, uint256 paid, uint256 out, uint8 d) private {
        uint256 usd = paid * 10 ** (18 - d);
        ghostPaid += usd;
        ghostOut[v] += out;
        ghostDayUsd[block.timestamp / 1 days] += usd;
        if (usd > ghostMaxTxUsd) ghostMaxTxUsd = usd;
        swaps++;
        uint256 eff = Math.mulDiv(paid * 10 ** (18 - d), 1e8, out); // US$ 8 dp per 1e18 units
        uint256 floor = tap.tokenConfig(v).floorPrice;
        if (eff < floor) breach = true;
        else if (eff - floor < ghostMinEffectiveOverFloor) ghostMinEffectiveOverFloor = eff - floor;
    }
}

/// forge-config: default.invariant.runs = 128
/// forge-config: default.invariant.depth = 64
contract VintageTapInvariant is VintageTapBase {
    VintageTapHandler internal handler;

    function setUp() public override {
        super.setUp();
        vm.prank(admin);
        tap.setTradeWhenMarketClosed(true);
        vm.prank(safe);
        tap.setLimits(100_000e18, 300_000e18, 1_000_000e18);
        address[] memory s = new address[](3);
        s[0] = address(usdc);
        s[1] = address(usdt);
        s[2] = address(usd18);
        address[] memory v = new address[](2);
        v[0] = address(v27);
        v[1] = address(v28);
        address[] memory b = new address[](2);
        b[0] = alice;
        b[1] = bob;
        handler = new VintageTapHandler(tap, feed, s, v, b, safe);
        targetContract(address(handler));
    }

    /// Everything paid went to payTo; the tap holds no stablecoin.
    function invariant_paidToSafe() public view {
        uint256 got = usdc.balanceOf(safe) * 1e12 + usdt.balanceOf(safe) * 1e12 + usd18.balanceOf(safe);
        assertEq(got, handler.ghostPaid());
        assertEq(usdc.balanceOf(address(tap)) + usdt.balanceOf(address(tap)) + usd18.balanceOf(address(tap)), 0);
    }

    /// The handler really trades (a run of only refusals would prove nothing).
    function afterInvariant() public view {
        assertGt(handler.swaps(), 0, "no swap went through");
    }

    /// Never a sale below the floor.
    function invariant_neverBelowFloor() public view {
        assertFalse(handler.breach());
    }

    /// No single fill above the per-transaction cap (swapAboveCap tries only that).
    function invariant_neverAboveTxCap() public view {
        assertLe(handler.ghostMaxTxUsd(), tap.limits().maxPerTx);
    }

    /// Sold = tokens out = inventory down; never above the vintage cap.
    function invariant_vintageCaps() public view {
        for (uint256 i; i < 2; ++i) {
            EigenToken v = i == 0 ? v27 : v28;
            VintageTap.TokenConfig memory c = tap.tokenConfig(address(v));
            assertEq(c.sold, handler.ghostOut(address(v)));
            assertLe(c.sold, c.maxTotal);
            assertEq(v.balanceOf(address(tap)) + c.sold, 1_000 * OZ);
        }
    }

    /// The global daily cap holds on every day.
    function invariant_globalDailyCap() public view {
        uint256 day = block.timestamp / 1 days;
        for (uint256 d = day > 30 ? day - 30 : 0; d <= day; ++d) {
            assertLe(tap.usedGlobal(d), tap.limits().maxGlobalDaily);
            assertEq(tap.usedGlobal(d), handler.ghostDayUsd(d));
        }
    }
}
