// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";

import {RollPoolKeeper} from "../../src/exchange/RollPoolKeeper.sol";
import {VintageRollDesk} from "../../src/exchange/VintageRollDesk.sol";
import {MockSanctions} from "../simple/SimpleBase.sol";
import {PausableToken, MockV3Pool, MockTrader} from "./RollPoolMocks.sol";

/// RollPoolKeeper and VintageRollDesk (docs/ROLL_POOLS_PLAN.md), against the v3 pool mock (rule 10). The fork tests
/// (test/fork/RollPools.fork.t.sol) run the same against Uniswap on Base and Arbitrum.
contract RollPoolKeeperTest is Test {
    uint64 constant D27 = 1814313600; // 30 June 2027
    uint64 constant D28 = 1845936000; // 30 June 2028
    uint64 constant END27 = 1811721600; // 31 May 2027 (the near leg's sale end)
    uint256 constant T0 = 1796601600; // 7 December 2026
    bytes32 constant XAU = "XAU";
    uint128 constant L = 1e22;

    RollPoolKeeper keeper;
    VintageRollDesk desk;
    MockSanctions sanctions;
    PausableToken near;
    PausableToken far;
    MockV3Pool pool;
    MockTrader trader;
    address treasury = makeAddr("treasury");
    address keeperKey = makeAddr("mn-pool-keeper");
    address alice = makeAddr("alice");
    uint256 id;

    function setUp() public {
        vm.warp(T0);
        near = new PausableToken("EEAU2027");
        far = new PausableToken("EEAU2028");
        keeper = RollPoolKeeper(
            address(
                new ERC1967Proxy(
                    address(new RollPoolKeeper()), abi.encodeCall(RollPoolKeeper.initialize, (address(this), 0, treasury))
                )
            )
        );
        keeper.grantRole(keeper.MANAGER_ROLE(), address(this));
        keeper.grantRole(keeper.KEEPER_ROLE(), keeperKey);
        keeper.grantRole(keeper.PAUSER_ROLE(), address(this));
        keeper.grantRole(keeper.INVENTORY_ROLE(), address(this));
        keeper.grantRole(keeper.GUARDIAN_ROLE(), address(this));
        keeper.setMetalRate(XAU, 1050); // GOLD_COST_OF_CAPITAL_BPS, the base rate

        pool = new MockV3Pool(address(near), address(far), 500, _fairSqrt(), L);
        near.mint(address(pool), 1_000_000e18);
        far.mint(address(pool), 1_000_000e18);
        id = keeper.addPool(address(pool), address(near), address(far), XAU, D27, D28, END27, _params());
        near.mint(address(keeper), 1_000e18);
        far.mint(address(keeper), 1_000e18);
        trader = new MockTrader();
        near.mint(alice, 10_000e18);
        far.mint(alice, 10_000e18);
        vm.startPrank(alice);
        near.approve(address(trader), type(uint256).max);
        far.approve(address(trader), type(uint256).max);
        vm.stopPrank();

        sanctions = new MockSanctions();
        desk = VintageRollDesk(
            address(
                new ERC1967Proxy(
                    address(new VintageRollDesk()),
                    abi.encodeCall(VintageRollDesk.initialize, (address(this), 0, address(keeper), address(sanctions), treasury))
                )
            )
        );
        desk.grantRole(desk.MANAGER_ROLE(), address(this));
        desk.grantRole(desk.PAUSER_ROLE(), address(this));
        desk.setPair(id, true, 50, 1_000e18, 5_000e18);
        near.mint(address(desk), 10_000e18);
        far.mint(address(desk), 10_000e18);
    }

    function _params() internal pure returns (RollPoolKeeper.Params memory p) {
        p.bandBps = 10;
        p.beatBps = 2;
        p.heartbeat = 3600;
        p.heartbeatOn = true;
        p.beatInNear = 1e15;
        p.beatInFar = 1e15;
        p.maxTradeIn = 500e18;
        p.dailyCapIn = 2_000e18;
    }

    function _fairSqrt() internal view returns (uint160) {
        uint256 r = keeper.fairRatio(1050, D27, D28);
        bool farIs0 = address(far) < address(near);
        return keeper.sqrtPriceX96Of(farIs0 ? r : 1e36 / r);
    }

    function _sqrt() internal view returns (uint160 s) {
        (s,,,,,,) = pool.slot0();
    }

    /// A customer pushes the pool: sells `amt` of near (true) or far.
    function _push(bool sellNear, uint256 amt) internal {
        bool zeroForOne = sellNear == (address(near) < address(far));
        vm.prank(alice);
        trader.swap(pool, zeroForOne, amt, zeroForOne ? 4295128740 : type(uint160).max - 1);
    }

    function _dev() internal view returns (int256 d) {
        (, , d) = keeper.decide(id);
    }

    function _poke() internal {
        uint256[] memory ids = new uint256[](1);
        ids[0] = id;
        vm.prank(keeperKey);
        keeper.poke(ids);
    }

    // ------------------------------------------------------------------ the price

    /// One price for a roll: the keeper's on-chain maths against analysis/roll_pools.py's vectors (the shared test).
    function test_fairMatchesTheSharedVectors() public view {
        string memory j = vm.readFile(string.concat(vm.projectRoot(), "/test/data/roll_pools_vectors.json"));
        uint256 n = abi.decode(vm.parseJson(j, ".pairs"), (bytes[])).length;
        assertEq(n, 16, "4 metals x 4 rolls");
        for (uint256 i; i < n; ++i) {
            string memory k = string.concat(".pairs[", vm.toString(i), "]");
            uint256 irr = vm.parseJsonUint(j, string.concat(k, ".irrBps"));
            uint256 nd = vm.parseJsonUint(j, string.concat(k, ".nearDelivery"));
            uint256 fd = vm.parseJsonUint(j, string.concat(k, ".farDelivery"));
            uint256 want = vm.parseUint(vm.parseJsonString(j, string.concat(k, ".fairRatioWad")));
            uint256 got = keeper.fairRatio(uint16(irr), uint64(nd), uint64(fd));
            assertApproxEqAbs(got, want, 2, "fair ratio: keeper vs analysis/roll_pools.py");
            uint256 sq = vm.parseUint(vm.parseJsonString(j, string.concat(k, ".sqrtPriceX96FarToken0")));
            assertApproxEqRel(keeper.sqrtPriceX96Of(got), sq, 1e6, "sqrt price");
        }
    }

    function test_workedExample_gold2027to2028() public view {
        assertApproxEqAbs(keeper.fairRatio(1050, D27, D28), 904729853889726829, 2);
        (uint256 r, uint160 s) = keeper.fairOf(id);
        assertEq(s, _fairSqrt());
        assertApproxEqAbs(r, 904729853889726829, 2);
    }

    /// The rate is one number per metal; nothing else (a boost or tier rate) has a way in.
    function test_baseRateOnly_oneRatePerMetal_recomputesThePools() public {
        (, uint160 before) = keeper.fairOf(id);
        keeper.setMetalRate(XAU, 1100);
        (uint256 r, uint160 afterS) = keeper.fairOf(id);
        assertTrue(afterS != before);
        assertEq(r, keeper.fairRatio(1100, D27, D28));
        vm.expectRevert(abi.encodeWithSelector(RollPoolKeeper.RateTooHigh.selector, uint16(10_001)));
        keeper.setMetalRate(XAU, 10_001);
    }

    // ------------------------------------------------------------------ due / poke

    function test_inBandAndFresh_nothingDue_noGas() public view {
        (uint256[] memory ids,) = keeper.due();
        assertEq(ids.length, 0, "just created: traded recently");
    }

    function test_heartbeatDueAfterAnHour_thenBeatsAlternate() public {
        vm.warp(T0 + 3600);
        (uint256[] memory ids, RollPoolKeeper.Action[] memory a) = keeper.due();
        assertEq(ids.length, 1);
        assertEq(uint8(a[0]), uint8(RollPoolKeeper.Action.Beat));
        uint256 n0 = near.balanceOf(address(keeper));
        _poke();
        assertLt(near.balanceOf(address(keeper)), n0, "first beat sells the near vintage");
        int256 d = _dev();
        assertLe(d < 0 ? -d : d, 2, "a beat stays within its 2 bp");
        (uint256[] memory ids2,) = keeper.due();
        assertEq(ids2.length, 0, "beaten: nothing due for an hour");
        vm.warp(T0 + 7200);
        uint256 f0 = far.balanceOf(address(keeper));
        _poke();
        assertLt(far.balanceOf(address(keeper)), f0, "second beat sells the far vintage");
    }

    function test_customerTradeSavesTheBeat() public {
        vm.warp(T0 + 3000);
        _push(true, 1e18); // a small customer roll, in band
        vm.warp(T0 + 3600 + 1);
        (uint256[] memory ids,) = keeper.due();
        assertEq(ids.length, 0, "traded within the hour by someone else: no beat");
    }

    function test_heartbeatOff_inBand_skipsForever() public {
        RollPoolKeeper.Params memory p = _params();
        p.heartbeatOn = false;
        keeper.setParams(id, p);
        vm.warp(T0 + 30 days);
        (uint256[] memory ids,) = keeper.due();
        assertEq(ids.length, 0);
    }

    function test_outOfBand_trackingTradePrintsExactlyFair_bothWays() public {
        _push(true, 200e18); // customers sell the near vintage hard
        int256 d = _dev();
        assertGt(d < 0 ? -d : d, 10, "pushed out of band");
        (, RollPoolKeeper.Action[] memory a) = keeper.due();
        assertEq(uint8(a[0]), uint8(RollPoolKeeper.Action.Track));
        _poke();
        assertEq(_sqrt(), _fairSqrt(), "the trade stops exactly at fair");
        _push(false, 300e18); // and the other way
        _poke();
        assertEq(_sqrt(), _fairSqrt());
    }

    /// The fork found it: a gas estimate settled where a token's transfer hook ran out of gas deep inside the swap,
    /// the pool reverted "TF", and the poke succeeded having done nothing. Too little gas now reverts the poke.
    function test_tooLittleGasRevertsThePoke_neverASilentSkip() public {
        _push(true, 200e18);
        uint256[] memory ids = new uint256[](1);
        vm.prank(keeperKey);
        vm.expectRevert(RollPoolKeeper.SwapOutOfGas.selector);
        keeper.poke{gas: 400_000}(ids);
        _poke();
        assertEq(_sqrt(), _fairSqrt(), "with gas it tracks to exactly fair");
    }

    function test_neverTradesAwayFromFair() public {
        _push(true, 200e18);
        uint160 fair = _fairSqrt();
        uint160 s0 = _sqrt();
        _poke();
        uint160 s1 = _sqrt();
        // the price moved towards fair and did not cross it
        if (s0 > fair) assertTrue(s1 >= fair && s1 < s0);
        else assertTrue(s1 <= fair && s1 > s0);
    }

    function test_maxTradeIn_partialTrack_thenContinues() public {
        RollPoolKeeper.Params memory p = _params();
        p.maxTradeIn = 10e18;
        keeper.setParams(id, p);
        _push(true, 500e18);
        _poke();
        assertTrue(_sqrt() != _fairSqrt(), "capped: part of the way");
        int256 d = _dev();
        assertGt(d < 0 ? -d : d, 10);
    }

    function test_dailyCap() public {
        RollPoolKeeper.Params memory p = _params();
        p.dailyCapIn = 1e18;
        keeper.setParams(id, p);
        _push(true, 200e18);
        _poke();
        (RollPoolKeeper.Action a, bytes32 why,) = keeper.decide(id);
        assertEq(uint8(a), uint8(RollPoolKeeper.Action.Skip));
        assertEq(why, bytes32("daily cap"));
        vm.warp(block.timestamp + 1 days);
        (a,,) = keeper.decide(id);
        assertEq(uint8(a), uint8(RollPoolKeeper.Action.Track), "a new UTC day");
    }

    function test_skips_pausedToken_disabled_closed_noInventory_noLiquidity() public {
        vm.warp(T0 + 3600);
        near.setPaused(true); // emergency or a D24 roll round
        (RollPoolKeeper.Action a, bytes32 why,) = keeper.decide(id);
        assertEq(why, bytes32("token paused"));
        _poke(); // skipped, not reverted
        near.setPaused(false);
        keeper.setPoolEnabled(id, false);
        (, why,) = keeper.decide(id);
        assertEq(why, bytes32("disabled"));
        keeper.setPoolEnabled(id, true);
        pool.setLiquidity(0);
        (, why,) = keeper.decide(id);
        assertEq(why, bytes32("no liquidity"));
        pool.setLiquidity(L);
        _push(true, 200e18);
        keeper.withdrawInventory(address(far), far.balanceOf(address(keeper)), "out");
        keeper.withdrawInventory(address(near), near.balanceOf(address(keeper)), "out");
        (a, why,) = keeper.decide(id);
        assertEq(why, bytes32("no inventory"));
        assertEq(far.balanceOf(treasury), 1_000e18, "inventory only ever to the treasury");
        vm.warp(END27);
        (, why,) = keeper.decide(id);
        assertEq(why, bytes32("near leg closed"));
        assertEq(uint8(a), uint8(RollPoolKeeper.Action.Skip));
    }

    function test_callbackOnlyFromTheActivePool() public {
        vm.expectRevert(abi.encodeWithSelector(RollPoolKeeper.NotActivePool.selector, address(this)));
        keeper.uniswapV3SwapCallback(1e18, 0, "");
        vm.prank(address(pool)); // the pool itself, outside a keeper swap
        vm.expectRevert(abi.encodeWithSelector(RollPoolKeeper.NotActivePool.selector, address(pool)));
        keeper.uniswapV3SwapCallback(1e18, 0, "");
    }

    function test_roles() public {
        uint256[] memory ids = new uint256[](1);
        vm.prank(alice);
        vm.expectRevert();
        keeper.poke(ids);
        vm.prank(keeperKey);
        vm.expectRevert();
        keeper.setMetalRate(XAU, 0);
        vm.prank(keeperKey);
        vm.expectRevert();
        keeper.withdrawInventory(address(near), 1, "");
        keeper.guardianRevoke(keeper.KEEPER_ROLE(), keeperKey); // the guardian's instant revoke
        assertFalse(keeper.hasRole(keeper.KEEPER_ROLE(), keeperKey));
        bytes32 up = keeper.UPGRADER_ROLE();
        vm.expectRevert(abi.encodeWithSelector(RollPoolKeeper.GuardianCannotRevoke.selector, up));
        keeper.guardianRevoke(up, address(this));
        keeper.pause();
        keeper.grantRole(keeper.KEEPER_ROLE(), keeperKey);
        vm.prank(keeperKey);
        vm.expectRevert();
        keeper.poke(ids);
    }

    function test_addPool_refusesWrongTokensAndBadParams() public {
        MockV3Pool other = new MockV3Pool(address(near), address(new PausableToken("X")), 500, 2 ** 96, L);
        vm.expectRevert(abi.encodeWithSelector(RollPoolKeeper.PoolTokensMismatch.selector, address(other)));
        keeper.addPool(address(other), address(near), address(far), XAU, D27, D28, END27, _params());
        RollPoolKeeper.Params memory p = _params();
        p.beatBps = 10; // a beat as wide as the band
        MockV3Pool p2 = new MockV3Pool(address(near), address(far), 3000, 2 ** 96, L);
        vm.expectRevert(RollPoolKeeper.BadParams.selector);
        keeper.addPool(address(p2), address(near), address(far), XAU, D27, D28, END27, p);
    }

    // ------------------------------------------------------------------ the desk

    function test_desk_quoteIsTheKeepersFairLessTheSpread() public view {
        (uint256 r,) = keeper.fairOf(id);
        VintageRollDesk.Quote memory q = desk.quote(id, true, 1e18);
        assertEq(q.fairRatioWad, r, "one price source: the keeper");
        assertEq(q.amountOut, (1e18 * uint256(1e18) * 9_950) / (r * 10_000));
        q = desk.quote(id, false, 1e18);
        assertEq(q.amountOut, (1e18 * r * 9_950) / (1e18 * 10_000));
        assertEq(q.floorBps, 15, "band 10 bp + pool fee 5 bp");
    }

    function test_desk_rollAndChecks() public {
        vm.startPrank(alice);
        near.approve(address(desk), type(uint256).max);
        uint256 out = desk.roll(id, true, 10e18, 0, alice);
        vm.stopPrank();
        assertEq(out, desk.quote(id, true, 10e18).amountOut);
        assertGt(out, 10e18, "1 EEAU2027 rolls into about 1.10 EEAU2028, less the spread");
        sanctions.set(alice, true);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(VintageRollDesk.Sanctioned.selector, alice));
        desk.roll(id, true, 1e18, 0, alice);
        sanctions.set(alice, false);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(VintageRollDesk.AboveTxCap.selector, 1_001e18, 1_000e18));
        desk.roll(id, true, 1_001e18, 0, alice);
        vm.warp(END27);
        vm.expectRevert(abi.encodeWithSelector(VintageRollDesk.NearLegClosed.selector, id, END27));
        desk.quote(id, true, 1e18);
    }

    function test_desk_refusesASpreadBelowThePools() public {
        vm.expectRevert(abi.encodeWithSelector(VintageRollDesk.SpreadBelowPools.selector, uint16(14), uint16(15)));
        desk.setPair(id, true, 14, 1e18, 1e18);
        desk.setPair(id, true, 15, 1_000e18, 5_000e18);
        // the band widens later: the desk stops quoting until its spread is raised
        RollPoolKeeper.Params memory p = _params();
        p.bandBps = 40;
        keeper.setParams(id, p);
        vm.expectRevert(abi.encodeWithSelector(VintageRollDesk.SpreadBelowPools.selector, uint16(15), uint16(45)));
        desk.quote(id, true, 1e18);
    }

    /// The arbitrage the desk must not give away: a customer has pushed the pool to the edge of the keeper's band;
    /// an arbitrageur buys the far vintage at the desk and sells it into the pool. At the floor spread it loses.
    function test_desk_neverArbitrageableAgainstThePools() public {
        desk.setPair(id, true, 15, 1_000e18, 5_000e18);
        // push the pool's price of far up to just inside the band (customers buying far)
        for (uint256 i; i < 400; ++i) {
            int256 d = _dev();
            bool farIsToken0 = address(far) < address(near);
            int256 farUp = farIsToken0 ? d : -d; // deviation of far's price in near
            if (farUp >= 9) break;
            _push(true, 1e17);
        }
        uint256 nearStart = near.balanceOf(alice);
        vm.startPrank(alice);
        near.approve(address(desk), type(uint256).max);
        uint256 farGot = desk.roll(id, true, 10e18, 0, alice); // buy far at the desk with 10 near
        vm.stopPrank();
        _push(false, farGot); // sell that far into the pool for near
        assertLt(near.balanceOf(alice), nearStart, "the round trip loses: no arbitrage against RCH");
    }
}
