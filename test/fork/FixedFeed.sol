// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

/// @notice FORK ONLY: a Chainlink-shaped feed with a set answer AND a set update time, so a local anvil fork can stand
/// at "Saturday noon" with a feed last updated at "Friday's close" (scripts/vintage_tap_weekend_fork_test.sh). Its
/// runtime code is put at a real aggregator's address by anvil_setCode; the two values are written by
/// anvil_setStorageAt at slots far from any proxy storage. Never deployed to a public chain (the fork test refuses a
/// non-loopback RPC). As FreshFeed, which always answers "now".
contract FixedFeed {
    /// @dev keccak256("eigengold.fork.FixedFeed.answer")
    bytes32 public constant ANSWER_SLOT = keccak256("eigengold.fork.FixedFeed.answer");
    /// @dev keccak256("eigengold.fork.FixedFeed.updatedAt")
    bytes32 public constant UPDATED_SLOT = keccak256("eigengold.fork.FixedFeed.updatedAt");

    function decimals() external pure returns (uint8) {
        return 8;
    }

    function description() external pure returns (string memory) {
        return "fork-only fixed feed";
    }

    function version() external pure returns (uint256) {
        return 4;
    }

    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80) {
        return _round();
    }

    function getRoundData(uint80) external view returns (uint80, int256, uint256, uint256, uint80) {
        return _round();
    }

    function _round() private view returns (uint80, int256 a, uint256 t, uint256, uint80) {
        bytes32 s = ANSWER_SLOT;
        bytes32 u = UPDATED_SLOT;
        assembly ("memory-safe") {
            a := sload(s)
            t := sload(u)
        }
        return (1, a, t, t, 1);
    }
}
