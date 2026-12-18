// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {EigenToken} from "../../src/simple/EigenToken.sol";
import {TravelRuleRegistry} from "../../src/simple/TravelRuleRegistry.sol";
import {VintageTap} from "../../src/exchange/VintageTap.sol";
import {EEAUPriceFeed} from "../../src/oracle/EEAUPriceFeed.sol";
import {ISanctionsOracle} from "../../src/simple/ISimpleToken.sol";

// Base mainnet (8453): addresses from script/config/base.toml and server/config/chainlink_feeds.json (checked on
// chain on 4 Dec 2026 by MAINNET_LAUNCH section 2).
address constant B_XAU_USD = 0x5213eBB69743b85644dbB6E25cdF994aFBb8cF31; // Chainlink XAU / USD, 8 dp
address constant B_SEQUENCER = 0xBCF85224fc0756B9Fa45aA7892530B47e10b6433;
address constant B_USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913; // Circle USDC, 6 dp
address constant B_USDC_USD = 0x7e860098F58bBFC8648a4311b374B1D669a2bc6B; // Chainlink USDC / USD, 8 dp
address constant B_SANCTIONS = 0x3A91A31cB3dC49b4db9Ce721F50a9D076c8D739B; // Chainalysis SanctionsList on Base

/// @notice VintageTap on a Base fork with the real Chainlink XAU/USD (through EEAUPriceFeed and the sequencer feed),
/// the real USDC/USD peg feed, real USDC and the real Chainalysis oracle; a fresh vintage token. Nothing is broadcast.
/// Skips (passes, doing nothing) when BASE_RPC_URL isn't set:
///   BASE_RPC_URL=https://base-rpc.publicnode.com forge test --mc VintageTapBaseFork -vv
contract VintageTapBaseFork is Test {
    uint256 internal constant OZ = 1e18;

    function test_realFeeds_swap() public {
        string memory rpc = vm.envOr("BASE_RPC_URL", string(""));
        if (bytes(rpc).length == 0) return;
        vm.createSelectFork(rpc);
        assertEq(block.chainid, 8453);

        address admin = makeAddr("timelock");
        address safe = makeAddr("safe");
        address buyer = makeAddr("buyer");

        TravelRuleRegistry travel = TravelRuleRegistry(
            address(
                new ERC1967Proxy(
                    address(new TravelRuleRegistry()), abi.encodeCall(TravelRuleRegistry.initialize, (admin, 0, B_SANCTIONS))
                )
            )
        );
        EigenToken v28 = EigenToken(
            address(
                new ERC1967Proxy(
                    address(new EigenToken()),
                    abi.encodeCall(EigenToken.initialize, ("EEAU2028", "EEAU2028", 18, admin, 0, address(travel), false))
                )
            )
        );
        EEAUPriceFeed eeauUsd = new EEAUPriceFeed(B_XAU_USD, B_SEQUENCER, 25 hours, 96 hours, 1 hours);
        VintageTap tap = VintageTap(
            address(
                new ERC1967Proxy(
                    address(new VintageTap()), abi.encodeCall(VintageTap.initialize, (admin, 0, safe, B_SANCTIONS))
                )
            )
        );

        vm.startPrank(admin);
        travel.grantRole(travel.POLICY_ROLE(), admin);
        travel.setPolicy(address(v28), true, OZ / 4);
        travel.setExempt(address(v28), address(tap), true);
        v28.grantRole(v28.MINTER_ROLE(), admin);
        v28.setMintAllowance(admin, 100 * OZ);
        v28.mintWithRef(address(tap), 100 * OZ, "fork-seed");
        tap.grantRole(tap.MANAGER_ROLE(), safe);
        tap.setMetal("XAU", address(eeauUsd), 96 hours, true, "troy oz");
        tap.setSequencerFeed(B_SEQUENCER, 1 hours);
        vm.stopPrank();

        vm.startPrank(safe);
        uint64 due = uint64((block.timestamp / 365 days + 2) * 365 days); // a delivery date ~1 to 2 years out
        tap.setToken(address(v28), "XAU", VintageTap.Kind.Vintage, true, 2500, 100, due, due - 30 days, 500_00000000, 100 * OZ);
        tap.setLimits(250_000e18, 500_000e18, 2_000_000e18);
        vm.stopPrank();
        vm.prank(admin); // accepted stablecoins are the admin's (TAP-01)
        tap.setStable(B_USDC, true, B_USDC_USD, 100, 26 hours);

        // The real sanctions oracle answers, and the tap agrees with it (fail closed on a revert).
        address listed = 0x098B716B8Aaf21512996dC57EB0615e2383E2f96; // Ronin bridge exploiter (OFAC SDN, April 2022)
        bool hit = ISanctionsOracle(B_SANCTIONS).isSanctioned(listed);
        emit log_named_string("Chainalysis lists the Ronin exploiter", hit ? "yes" : "no");
        assertEq(tap.isClear(listed), !hit);
        assertTrue(tap.isClear(buyer));

        deal(B_USDC, buyer, 10_000e6);
        vm.prank(buyer);
        IERC20(B_USDC).approve(address(tap), type(uint256).max);

        bool closed = tap.isMarketClosed(block.timestamp);
        (,,, uint256 updatedAt,) = EEAUPriceFeed(address(eeauUsd)).xauUsd().latestRoundData();
        bool fresh = eeauUsd.marketOpenAge(updatedAt, block.timestamp) <= 25 hours && block.timestamp - updatedAt <= 96 hours;
        if (closed || !fresh) {
            // The weekend close or a stale feed: no trade, as designed.
            vm.prank(buyer);
            vm.expectRevert();
            tap.swapExactIn(B_USDC, address(v28), 1_000e6, 0, buyer, block.timestamp);
            emit log("market closed or feed stale on this block: the tap refused, as designed");
            return;
        }
        (uint256 out, VintageTap.Quote memory q) = tap.quoteExactIn(B_USDC, address(v28), 1_000e6);
        emit log_named_uint("XAU/USD (8 dp)", q.spot);
        emit log_named_uint("days to delivery", q.daysToDelivery);
        emit log_named_uint("price per oz incl. spread (8 dp)", q.price);
        emit log_named_uint("1,000 USDC buys (18 dp)", out);
        assertEq(q.factor, tap.discountFactor(2500, q.daysToDelivery));
        vm.prank(buyer);
        uint256 got = tap.swapExactIn(B_USDC, address(v28), 1_000e6, out, buyer, block.timestamp);
        assertEq(got, out);
        assertEq(v28.balanceOf(buyer), out);
        assertEq(IERC20(B_USDC).balanceOf(safe), 1_000e6);

        // A wallet the oracle lists can never buy (mocked, so the check holds whatever the list says today).
        vm.mockCall(B_SANCTIONS, abi.encodeCall(ISanctionsOracle.isSanctioned, (buyer)), abi.encode(true));
        vm.prank(buyer);
        vm.expectRevert(abi.encodeWithSelector(VintageTap.Sanctioned.selector, buyer));
        tap.swapExactIn(B_USDC, address(v28), 1_000e6, 0, buyer, block.timestamp);
    }
}
