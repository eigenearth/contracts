// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {AccessControlDefaultAdminRules} from "@openzeppelin/contracts/access/extensions/AccessControlDefaultAdminRules.sol";

import {IAggregatorV3} from "../exchange/IAggregatorV3.sol";

/// @title MetalPushFeed: our server's metal price, on chain, where Chainlink has no push feed
/// @notice docs/VAULT_POOLS_PLAN.md section 4. Chainlink publishes XAU/USD and XAG/USD push feeds on Base and
/// Arbitrum, but none for platinum or palladium (Data Streams only; script/config/metals-base.toml). For XPT and XPD
/// the vault pools' keeper reads this instead: US$ per troy ounce at 8 decimals, pushed by the server's feed key (KMS
/// mn-metal-feed) from the same licensed prices the server quotes from (server/src/prices.*).
///
/// A push is bounded: at most `maxStepBps` away from the last answer (so a stolen feed key moves the price only so
/// far each push) and at least `minInterval` after it. The keeper applies its own staleness rule (VaultPoolKeeper
/// Pricing.maxStaleness), its band, halt and daily caps on top. The guardian revokes the feeder at once; granting is
/// the timelock's (the admin). A pushed price is RCH's own price, not an independent oracle: disclose it.
contract MetalPushFeed is AccessControlDefaultAdminRules, IAggregatorV3 {
    bytes32 public constant FEEDER_ROLE = keccak256("FEEDER_ROLE");
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    uint16 public constant BPS = 10_000;

    string public description;
    uint16 public immutable maxStepBps;
    uint32 public immutable minInterval;

    struct Round {
        int224 answer;
        uint32 updatedAt;
    }

    uint80 public latestRound;
    mapping(uint80 => Round) private _rounds;

    event Pushed(uint80 indexed roundId, int256 answer, uint256 updatedAt, address indexed feeder);

    error BadAnswer(int256 answer);
    error StepTooLarge(int256 last, int256 next, uint16 maxStepBps);
    error TooSoon(uint256 last, uint32 minInterval);
    error NoData();
    error GuardianCannotRevoke(bytes32 role);

    /// @param admin The timelock. @param adminDelay The admin hand-over delay. @param description_ "XPT / USD".
    /// @param maxStepBps_ Largest move per push (e.g. 500 = 5%). @param minInterval_ Seconds between pushes.
    constructor(address admin, uint48 adminDelay, string memory description_, uint16 maxStepBps_, uint32 minInterval_)
        AccessControlDefaultAdminRules(adminDelay, admin)
    {
        require(maxStepBps_ > 0 && maxStepBps_ <= 5_000, "step");
        description = description_;
        maxStepBps = maxStepBps_;
        minInterval = minInterval_;
    }

    function decimals() external pure returns (uint8) {
        return 8;
    }

    function version() external pure returns (uint256) {
        return 1;
    }

    /// @notice A new answer, US$ per ounce at 8 decimals.
    function push(int256 answer) external onlyRole(FEEDER_ROLE) {
        if (answer <= 0 || answer > type(int224).max) revert BadAnswer(answer);
        uint80 r = latestRound;
        if (r != 0) {
            Round memory last = _rounds[r];
            if (block.timestamp < uint256(last.updatedAt) + minInterval) revert TooSoon(last.updatedAt, minInterval);
            int256 l = last.answer;
            int256 d = answer > l ? answer - l : l - answer;
            if (d * int256(uint256(BPS)) > l * int256(uint256(maxStepBps))) revert StepTooLarge(l, answer, maxStepBps);
        }
        r += 1;
        _rounds[r] = Round(int224(answer), uint32(block.timestamp));
        latestRound = r;
        emit Pushed(r, answer, block.timestamp, msg.sender);
    }

    /// @notice The first answer, or a reset after a long gap, beyond the step bound: the timelock only.
    function reset(int256 answer) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (answer <= 0 || answer > type(int224).max) revert BadAnswer(answer);
        uint80 r = latestRound + 1;
        _rounds[r] = Round(int224(answer), uint32(block.timestamp));
        latestRound = r;
        emit Pushed(r, answer, block.timestamp, msg.sender);
    }

    function guardianRevoke(bytes32 role, address account) external onlyRole(GUARDIAN_ROLE) {
        if (role == DEFAULT_ADMIN_ROLE) revert GuardianCannotRevoke(role);
        _revokeRole(role, account);
    }

    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80) {
        uint80 r = latestRound;
        if (r == 0) revert NoData();
        Round memory x = _rounds[r];
        return (r, x.answer, x.updatedAt, x.updatedAt, r);
    }

    function getRoundData(uint80 r) external view returns (uint80, int256, uint256, uint256, uint80) {
        Round memory x = _rounds[r];
        if (x.updatedAt == 0) revert NoData();
        return (r, x.answer, x.updatedAt, x.updatedAt, r);
    }
}
