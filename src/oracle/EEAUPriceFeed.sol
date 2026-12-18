// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {AggregatorV3Interface} from "./AggregatorV3Interface.sol";

/// @title EEAUPriceFeed
/// @notice "EEAU / USD" as a read-only Chainlink `AggregatorV3Interface` (docs/GATEKEEPER_CHECKLIST.md
/// R15, docs/ORACLE_PLAN.md F1). One EEAU is one fine troy ounce in a vault, so its price is the
/// XAU/USD price × 1: this contract passes a configured XAU/USD aggregator through, with its own
/// decimals and round data, and **reverts** whenever the round can't be trusted. It holds no funds,
/// has no admin and no setters: every parameter is immutable, so a change is a new deployment.
///
/// A read reverts (fails closed) when:
/// - on an L2 with a sequencer uptime feed: the sequencer is down (answer ≠ 0), the uptime round is
///   empty (`startedAt` = 0), or it came back up no more than `sequencerGrace` seconds ago;
/// - the answer is zero or negative;
/// - `updatedAt` is 0, or later than the block time;
/// - the round is incomplete (`answeredInRound < roundId`);
/// - the round is stale (the rule below).
///
/// **Staleness rule.** Chainlink's XAU/USD runs on precious-metals market hours: it doesn't update
/// while the market is shut at the weekend, so a plain 24-hour limit fails every weekend. Two
/// limits apply, and both must hold:
/// 1. **Market-open age ≤ `maxAge`.** The age of the round, not counting the weekly closed window
///    **Friday 21:00 UTC to Sunday 23:00 UTC** (50 hours). That window is the union of the US
///    summer close (Fri 21:00 to Sun 22:00 UTC) and the winter close (Fri 22:00 to Sun 23:00 UTC),
///    so at most one hour of open market is ever forgiven.
/// 2. **Wall-clock age ≤ `weekendMaxAge`.** A hard cap on the plain age, whatever the calendar.
///    It must leave room for a whole weekend (≥ `maxAge` + 50 hours) and is at most 7 days.
/// Example (maxAge 25 h, weekendMaxAge 96 h): a round from Friday 20:00 UTC is still good on
/// Monday 20:00 UTC (wall-clock 72 h, market-open 22 h), and stale by Tuesday 00:00 UTC (26 h).
/// Holidays (Good Friday, Christmas) are not in the calendar: the feed then goes stale and reverts,
/// which is the safe state.
///
/// `getRoundData` passes historical rounds through with the answer checks but no staleness or
/// sequencer check (a past round is old by definition).
contract EEAUPriceFeed is AggregatorV3Interface {
    /// @dev Unix time 0 was a Thursday 00:00 UTC.
    uint256 internal constant WEEK = 7 days;
    /// @notice Start of the weekly closed window, from Thursday 00:00 UTC: Friday 21:00 UTC.
    uint256 public constant CLOSE_OFFSET = 1 days + 21 hours;
    /// @notice Length of the weekly closed window: to Sunday 23:00 UTC.
    uint256 public constant CLOSED_LENGTH = 50 hours;
    /// @notice The longest `weekendMaxAge` allowed.
    uint256 public constant MAX_WEEKEND_MAX_AGE = 7 days;

    uint256 internal constant BASE = 8453;
    uint256 internal constant ARBITRUM_ONE = 42161;

    /// @notice The XAU/USD aggregator passed through.
    AggregatorV3Interface public immutable xauUsd;
    /// @notice The L2 sequencer uptime feed (answer 0 = up), or address(0) where there is none.
    AggregatorV3Interface public immutable sequencer;
    /// @notice Longest market-open age of a round, in seconds.
    uint256 public immutable maxAge;
    /// @notice Longest wall-clock age of a round, in seconds.
    uint256 public immutable weekendMaxAge;
    /// @notice Seconds after the sequencer comes back up during which reads still revert.
    uint256 public immutable sequencerGrace;
    /// @notice The decimals of `answer`, read once from `xauUsd` (8 for Chainlink XAU/USD).
    uint8 public immutable override decimals;

    error ZeroAddress();
    error NotAContract(address account);
    error BadMaxAge(uint256 maxAge, uint256 weekendMaxAge);
    error SequencerRequired(uint256 chainId);
    error BadSequencerGrace();
    error NonPositiveAnswer(int256 answer);
    error ZeroUpdatedAt();
    error FutureUpdatedAt(uint256 updatedAt);
    error IncompleteRound(uint80 roundId, uint80 answeredInRound);
    error StaleRound(uint256 updatedAt, uint256 marketOpenAge, uint256 maxAge);
    error TooOld(uint256 updatedAt, uint256 age, uint256 weekendMaxAge);
    error SequencerDown();
    error SequencerRoundInvalid();
    error SequencerGrace(uint256 upSince, uint256 grace);

    /// @param xauUsd_ The XAU/USD AggregatorV3 (Base: Chainlink proxy 0x5213…cF31).
    /// @param sequencer_ The L2 sequencer uptime feed; required on Base (8453) and Arbitrum One
    /// (42161), address(0) elsewhere if there is none.
    /// @param maxAge_ Longest market-open age, seconds (> 0).
    /// @param weekendMaxAge_ Longest wall-clock age, seconds: ≥ maxAge_ + 50 hours, ≤ 7 days.
    /// @param sequencerGrace_ Grace after the sequencer is back up, seconds (> 0 with a sequencer).
    constructor(address xauUsd_, address sequencer_, uint256 maxAge_, uint256 weekendMaxAge_, uint256 sequencerGrace_) {
        if (xauUsd_ == address(0)) revert ZeroAddress();
        if (xauUsd_.code.length == 0) revert NotAContract(xauUsd_);
        if (maxAge_ == 0 || weekendMaxAge_ < maxAge_ + CLOSED_LENGTH || weekendMaxAge_ > MAX_WEEKEND_MAX_AGE) {
            revert BadMaxAge(maxAge_, weekendMaxAge_);
        }
        if (sequencer_ == address(0)) {
            if (block.chainid == BASE || block.chainid == ARBITRUM_ONE) revert SequencerRequired(block.chainid);
            if (sequencerGrace_ != 0) revert BadSequencerGrace();
        } else {
            if (sequencer_.code.length == 0) revert NotAContract(sequencer_);
            if (sequencerGrace_ == 0) revert BadSequencerGrace();
        }
        xauUsd = AggregatorV3Interface(xauUsd_);
        sequencer = AggregatorV3Interface(sequencer_);
        maxAge = maxAge_;
        weekendMaxAge = weekendMaxAge_;
        sequencerGrace = sequencerGrace_;
        decimals = AggregatorV3Interface(xauUsd_).decimals();
    }

    /// @notice "EEAU / USD".
    function description() external pure override returns (string memory) {
        return "EEAU / USD";
    }

    /// @notice This adapter's version.
    function version() external pure override returns (uint256) {
        return 1;
    }

    /// @notice The latest XAU/USD round as EEAU/USD, after every check; reverts otherwise.
    function latestRoundData()
        external
        view
        override
        returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound)
    {
        _checkSequencer();
        (roundId, answer, startedAt, updatedAt, answeredInRound) = xauUsd.latestRoundData();
        _checkAnswer(roundId, answer, updatedAt, answeredInRound);
        uint256 age = block.timestamp - updatedAt;
        if (age > weekendMaxAge) revert TooOld(updatedAt, age, weekendMaxAge);
        uint256 openAge = marketOpenAge(updatedAt, block.timestamp);
        if (openAge > maxAge) revert StaleRound(updatedAt, openAge, maxAge);
    }

    /// @notice A past XAU/USD round as EEAU/USD, with the answer checks only.
    function getRoundData(uint80 roundId_)
        external
        view
        override
        returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound)
    {
        (roundId, answer, startedAt, updatedAt, answeredInRound) = xauUsd.getRoundData(roundId_);
        _checkAnswer(roundId, answer, updatedAt, answeredInRound);
    }

    /// @notice Seconds from `from` to `to` (from ≤ to) outside the weekly closed window.
    function marketOpenAge(uint256 from, uint256 to) public pure returns (uint256) {
        return (to - from) - (_closedBefore(to) - _closedBefore(from));
    }

    /// @notice Whether `t` falls in the weekly closed window (Friday 21:00 to Sunday 23:00 UTC).
    function isMarketClosed(uint256 t) external pure returns (bool) {
        uint256 r = t % WEEK;
        return r >= CLOSE_OFFSET && r < CLOSE_OFFSET + CLOSED_LENGTH;
    }

    /// @dev Closed-window seconds in [0, t).
    function _closedBefore(uint256 t) internal pure returns (uint256) {
        uint256 r = t % WEEK;
        uint256 part = r <= CLOSE_OFFSET ? 0 : r - CLOSE_OFFSET;
        if (part > CLOSED_LENGTH) part = CLOSED_LENGTH;
        return (t / WEEK) * CLOSED_LENGTH + part;
    }

    function _checkAnswer(uint80 roundId, int256 answer, uint256 updatedAt, uint80 answeredInRound) internal view {
        if (answer <= 0) revert NonPositiveAnswer(answer);
        if (updatedAt == 0) revert ZeroUpdatedAt();
        if (updatedAt > block.timestamp) revert FutureUpdatedAt(updatedAt);
        if (answeredInRound < roundId) revert IncompleteRound(roundId, answeredInRound);
    }

    function _checkSequencer() internal view {
        AggregatorV3Interface s = sequencer;
        if (address(s) == address(0)) return;
        (, int256 status, uint256 startedAt,,) = s.latestRoundData();
        if (status != 0) revert SequencerDown();
        if (startedAt == 0 || startedAt > block.timestamp) revert SequencerRoundInvalid();
        if (block.timestamp - startedAt <= sequencerGrace) revert SequencerGrace(startedAt, sequencerGrace);
    }
}
