// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

/// @title IAggregatorV3
/// @notice The Chainlink AggregatorV3 read interface: the XAU/USD price feed, the optional
/// stablecoin peg feeds (USDC/USD, USDT/USD) and the L2 sequencer uptime feed all use it.
interface IAggregatorV3 {
    /// @notice Decimals of `answer` (8 for Chainlink USD pairs; never assumed).
    function decimals() external view returns (uint8);

    /// @notice The latest round.
    function latestRoundData()
        external
        view
        returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}
