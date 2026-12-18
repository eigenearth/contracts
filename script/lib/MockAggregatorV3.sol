// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {IAggregatorV3} from "../../src/exchange/IAggregatorV3.sol";

/// @notice TEST NETWORKS ONLY. A Chainlink-style AggregatorV3 whose answer anyone can set: the
/// local stand-in for the XAU/USD feed, a stablecoin peg feed, or an L2 sequencer uptime feed
/// (answer 0 = up, 1 = down; `startedAt` = when the status last changed). The description says
/// "Mock" so it can never be mistaken for a real feed.
contract MockAggregatorV3 is IAggregatorV3 {
    uint8 public immutable override decimals;
    string public description;
    uint80 public roundId;
    int256 public answer;
    uint256 public startedAt;
    uint256 public updatedAt;
    uint80 public answeredInRound;

    struct Round {
        int256 answer;
        uint256 startedAt;
        uint256 updatedAt;
        uint80 answeredInRound;
    }

    /// @notice Every round set so far, for `getRoundData`.
    mapping(uint80 => Round) internal rounds;

    constructor(uint8 decimals_, string memory description_, int256 answer_) {
        decimals = decimals_;
        description = description_;
        _set(answer_, block.timestamp);
    }

    /// @notice A new round with `answer_`, stamped now.
    function setAnswer(int256 answer_) external {
        _set(answer_, block.timestamp);
    }

    /// @notice A new round with `answer_`, stamped `at` (to test staleness).
    function setAnswerAt(int256 answer_, uint256 at) external {
        _set(answer_, at);
    }

    /// @notice Make the latest round incomplete (answeredInRound < roundId).
    function setIncomplete() external {
        answeredInRound = roundId - 1;
        rounds[roundId].answeredInRound = roundId - 1;
    }

    /// @notice Set every field of the latest round directly (to test bad rounds: a zero
    /// `updatedAt`, an incomplete round, a sequencer status change at a given time).
    function setRoundData(
        uint80 roundId_,
        int256 answer_,
        uint256 startedAt_,
        uint256 updatedAt_,
        uint80 answeredInRound_
    ) external {
        roundId = roundId_;
        answer = answer_;
        startedAt = startedAt_;
        updatedAt = updatedAt_;
        answeredInRound = answeredInRound_;
        rounds[roundId_] = Round(answer_, startedAt_, updatedAt_, answeredInRound_);
    }

    function version() external pure returns (uint256) {
        return 0;
    }

    function latestRoundData() external view override returns (uint80, int256, uint256, uint256, uint80) {
        return (roundId, answer, startedAt, updatedAt, answeredInRound);
    }

    /// @notice A past round; reverts for one never set (as Chainlink proxies do).
    function getRoundData(uint80 id) external view returns (uint80, int256, uint256, uint256, uint80) {
        Round memory r = rounds[id];
        require(r.updatedAt != 0 || r.answer != 0, "No data present");
        return (id, r.answer, r.startedAt, r.updatedAt, r.answeredInRound);
    }

    function _set(int256 answer_, uint256 at) private {
        roundId += 1;
        answer = answer_;
        startedAt = at;
        updatedAt = at;
        answeredInRound = roundId;
        rounds[roundId] = Round(answer_, at, at, roundId);
    }
}
