// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";

import {EEAUPriceFeed} from "../../src/oracle/EEAUPriceFeed.sol";
import {AggregatorV3Interface} from "../../src/oracle/AggregatorV3Interface.sol";

// Base mainnet (8453), checked on-chain on 24 Nov 2026.
address constant XAU_USD = 0x5213eBB69743b85644dbB6E25cdF994aFBb8cF31; // Chainlink "XAU / USD", 8 dp
address constant SEQUENCER = 0xBCF85224fc0756B9Fa45aA7892530B47e10b6433; // Base sequencer uptime

/// @notice EEAUPriceFeed over the real Chainlink XAU/USD proxy and sequencer feed on a Base fork.
/// Read only: nothing is broadcast. Skips (passes, doing nothing) when BASE_RPC_URL isn't set:
///   BASE_RPC_URL=https://base-rpc.publicnode.com forge test --mc EEAUPriceFeedBaseFork -vv
contract EEAUPriceFeedBaseFork is Test {
    function test_realFeed() public {
        string memory rpc = vm.envOr("BASE_RPC_URL", string(""));
        if (bytes(rpc).length == 0) return;
        vm.createSelectFork(rpc);
        assertEq(block.chainid, 8453);

        AggregatorV3Interface xau = AggregatorV3Interface(XAU_USD);
        assertEq(xau.description(), "XAU / USD");
        assertEq(xau.decimals(), 8);

        EEAUPriceFeed feed = new EEAUPriceFeed(XAU_USD, SEQUENCER, 25 hours, 96 hours, 1 hours);
        assertEq(feed.decimals(), 8);
        assertEq(feed.description(), "EEAU / USD");

        (uint80 r, int256 a,, uint256 u, uint80 air) = xau.latestRoundData();
        emit log_named_int("XAU/USD (8 dp)", a);
        emit log_named_uint("updatedAt", u);
        emit log_named_uint("market-open age (s)", feed.marketOpenAge(u, block.timestamp));

        // Fresh on the fork's block: the wrapper must give exactly the proxy's round. If the real
        // feed is stale at that block, the wrapper must refuse it.
        if (feed.marketOpenAge(u, block.timestamp) <= 25 hours && block.timestamp - u <= 96 hours) {
            (uint80 r2, int256 a2,, uint256 u2, uint80 air2) = feed.latestRoundData();
            assertEq(r2, r);
            assertEq(a2, a);
            assertEq(u2, u);
            assertEq(air2, air);
            assertGt(a2, 0);
        } else {
            vm.expectRevert();
            feed.latestRoundData();
        }

        // the sequencer is up and past its grace on a normal block
        (, int256 status, uint256 startedAt,,) = AggregatorV3Interface(SEQUENCER).latestRoundData();
        assertEq(status, 0);
        assertGt(block.timestamp - startedAt, 1 hours);
    }
}
