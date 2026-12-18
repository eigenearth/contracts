// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

/// @notice FORK ONLY: a Chainlink-shaped feed whose answer is always "updated now". scripts/vintage_tap_mainnet_fork_test.sh
/// puts this runtime code (anvil_setCode) at a real feed's address on a LOCAL anvil fork, after it warps 24 hours for
/// the timelock delay, so the real feeds don't look stale there; the answer is the real feed's last answer, written by
/// anvil_setStorageAt at ANSWER_SLOT (far from any proxy storage). Never deployed to a public chain: the fork test
/// refuses a non-loopback RPC, and the real feeds are exercised unchanged by test/fork/VintageTapBase.fork.t.sol.
contract FreshFeed {
    /// @dev keccak256("eigengold.fork.FreshFeed.answer")
    bytes32 public constant ANSWER_SLOT = keccak256("eigengold.fork.FreshFeed.answer");

    function decimals() external pure returns (uint8) {
        return 8;
    }

    function description() external pure returns (string memory) {
        return "fork-only fresh feed";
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

    function latestAnswer() external view returns (int256 a) {
        (, a,,,) = _round();
    }

    function _round() private view returns (uint80, int256 a, uint256, uint256, uint80) {
        bytes32 slot = ANSWER_SLOT;
        assembly ("memory-safe") {
            a := sload(slot)
        }
        return (1, a, block.timestamp, block.timestamp, 1);
    }
}
