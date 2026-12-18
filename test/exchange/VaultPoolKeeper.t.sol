// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";

import {VaultPoolKeeper} from "../../src/exchange/VaultPoolKeeper.sol";
import {MetalPushFeed} from "../../src/oracle/MetalPushFeed.sol";

/// @notice Unit tests of VaultPoolKeeper's price maths, roles and parameter checks, and of MetalPushFeed. The pools
/// themselves (real Uniswap v3: seed, track, recentre, swaps) are exercised on a fork of Arbitrum mainnet by
/// scripts/vault_pools_fork_test.sh.
contract VaultPoolKeeperTest is Test {
    VaultPoolKeeper k;
    MetalPushFeed feed;
    address tl = address(0x71);
    address safe = address(0x5afe);
    address npm = address(0x4e9);
    address feeder = address(0xfeed);

    function setUp() public {
        VaultPoolKeeper impl = new VaultPoolKeeper();
        k = VaultPoolKeeper(
            address(
                new ERC1967Proxy(
                    address(impl), abi.encodeCall(VaultPoolKeeper.initialize, (tl, safe, npm, address(0), 0))
                )
            )
        );
        feed = new MetalPushFeed(tl, 1 days, "XPT / USD", 500, 60);
        vm.startPrank(tl);
        feed.grantRole(feed.FEEDER_ROLE(), feeder);
        feed.grantRole(feed.GUARDIAN_ROLE(), safe);
        vm.stopPrank();
    }

    function _params() internal pure returns (VaultPoolKeeper.Params memory p) {
        p = VaultPoolKeeper.Params({
            bandBps: 60,
            haltBps: 500,
            halfWidthTicks: 300,
            recenterTicks: 150,
            minRecenterGap: 3600,
            lpShareBps: 9000,
            maxTradeQuote: 10_000e6,
            dailyCapQuote: 25_000e6,
            maxDailyMoveBps: 800,
            maxSkewBps: 8000
        });
    }

    /// One EEAU (18 dp) at US$3,725.12 in USDC (6 dp): sqrtPriceX96² / 2^192 = 3725.12e6 / 1e18 raw.
    function test_fairSqrtPrice_usd_bothOrders() public view {
        uint256 fw = 3725.12e18;
        uint160 s0 = k.sqrtPriceX96Of(fw, true, 18, 6);
        uint256 p0 = (uint256(s0) * uint256(s0)) >> 96; // raw price × 2^96
        uint256 want0 = (uint256(372512) * 1e4 << 96) / 1e18; // 3725.12e6 / 1e18 × 2^96
        assertApproxEqRel(p0, want0, 1e12);
        uint160 s1 = k.sqrtPriceX96Of(fw, false, 18, 6);
        // token1 per token0 inverted: the product of the two prices is 1 (both × 2^96)
        uint256 p1 = (uint256(s1) * uint256(s1)) >> 96;
        assertApproxEqRel(p0 * p1 >> 96, 1 << 96, 1e12);
    }

    /// The peg kind: one XAUt0 (6 dp) per EEAU (18 dp): raw price 1e-12.
    function test_fairSqrtPrice_peg() public view {
        uint160 s = k.sqrtPriceX96Of(1e18, true, 18, 6);
        assertApproxEqRel((uint256(s) * uint256(s)) >> 96, (uint256(1) << 96) / 1e12, 1e12);
    }

    function test_onlyManagerAddsPools() public {
        VaultPoolKeeper.Pricing memory pr;
        vm.expectRevert();
        k.addPool(address(1), address(2), 500, pr, _params());
    }

    function test_badParamsRefused() public {
        vm.startPrank(tl);
        k.grantRole(k.MANAGER_ROLE(), tl);
        VaultPoolKeeper.Params memory p = _params();
        p.haltBps = 50; // halt inside the band
        vm.expectRevert(VaultPoolKeeper.BadParams.selector);
        k.setParams(0, p);
        vm.stopPrank();
    }

    function test_sequencerNeedsGrace() public {
        VaultPoolKeeper impl = new VaultPoolKeeper();
        vm.expectRevert();
        new ERC1967Proxy(address(impl), abi.encodeCall(VaultPoolKeeper.initialize, (tl, safe, npm, address(0x5e9), 0)));
    }

    function test_skewAboveHalfRequired() public {
        vm.startPrank(tl);
        k.grantRole(k.MANAGER_ROLE(), tl);
        VaultPoolKeeper.Params memory p = _params();
        p.maxSkewBps = 5000;
        vm.expectRevert(VaultPoolKeeper.BadParams.selector);
        k.setParams(0, p);
        vm.stopPrank();
    }

    function test_pullBoundedHold() public {
        vm.startPrank(tl);
        k.grantRole(k.KEEPER_ROLE(), tl);
        uint256[] memory ids = new uint256[](0);
        vm.expectRevert(VaultPoolKeeper.BadParams.selector);
        k.pull(ids, 2 days, "too long");
        k.pull(ids, 1 hours, "ok");
        vm.stopPrank();
    }

    function test_collectFeesAnyoneNoPools() public {
        uint256[] memory ids = new uint256[](0);
        k.collectFees(ids);
    }

    function test_strangerCannotPokeSeedOrWithdraw() public {
        uint256[] memory ids = new uint256[](0);
        vm.expectRevert();
        k.poke(ids);
        vm.expectRevert();
        k.seed(0, 1, 1, 50);
        vm.expectRevert();
        k.withdrawInventory(0, 1, 1, "x");
    }

    function test_guardianCannotRevokeAdminOrUpgrader() public {
        vm.startPrank(tl);
        k.grantRole(k.GUARDIAN_ROLE(), safe);
        vm.stopPrank();
        bytes32 up = k.UPGRADER_ROLE();
        vm.prank(safe);
        vm.expectRevert();
        k.guardianRevoke(up, tl);
    }

    function test_dueEmptyWithNoPools() public view {
        (uint256[] memory ids,) = k.due();
        assertEq(ids.length, 0);
    }

    // ------------------------------------------------------------------ MetalPushFeed

    function test_push_firstThenBounded() public {
        vm.prank(feeder);
        feed.push(1378_90000000);
        (uint80 r, int256 a,, uint256 u,) = feed.latestRoundData();
        assertEq(r, 1);
        assertEq(a, 1378_90000000);
        assertEq(u, block.timestamp);
        vm.warp(block.timestamp + 61);
        vm.prank(feeder);
        vm.expectRevert(); // more than 5% in one push
        feed.push(1460_00000000);
        vm.prank(feeder);
        feed.push(1440_00000000); // +4.4%
        (, a,,,) = feed.latestRoundData();
        assertEq(a, 1440_00000000);
    }

    function test_push_tooSoonAndRoles() public {
        vm.prank(feeder);
        feed.push(966_50000000);
        vm.prank(feeder);
        vm.expectRevert();
        feed.push(966_60000000);
        vm.prank(address(0xbad));
        vm.expectRevert();
        feed.push(966_60000000);
        bytes32 fr = feed.FEEDER_ROLE();
        vm.prank(safe);
        feed.guardianRevoke(fr, feeder);
        assertFalse(IAccessControl(address(feed)).hasRole(fr, feeder));
    }

    function test_noDataReverts() public {
        vm.expectRevert(MetalPushFeed.NoData.selector);
        feed.latestRoundData();
    }

    function test_resetByAdminOnly() public {
        vm.prank(feeder);
        vm.expectRevert();
        feed.reset(1);
        vm.prank(tl);
        feed.reset(2000_00000000);
        (, int256 a,,,) = feed.latestRoundData();
        assertEq(a, 2000_00000000);
    }
}
