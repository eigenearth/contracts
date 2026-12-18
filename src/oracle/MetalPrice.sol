// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {IAggregatorV3} from "../exchange/IAggregatorV3.sol";

/// @title MetalPrice
/// @notice EigenGold's standard metal pricing, in one place: the checked feed read, the discount to a delivery date,
/// and the token amounts for a stablecoin amount. It is the maths of EEAUConvertFulfiller (`oraclePrice`,
/// `eeauForStable`) and the server's Buy Now (`factor18`), so every seller quotes the same price for the same token
/// at the same moment: for a vault token (factor 1) `tokensForStable` is exactly the fulfiller's `eeauForStable`
/// (test/VintageTap.t.sol `test_matchesFulfiller`). EEAUConvertFulfiller can call this library at its next upgrade.
///
/// Prices are US$ per unit of metal (a troy ounce for gold, silver, platinum and palladium; a pound for copper, D18)
/// at PRICE_DECIMALS (8).
library MetalPrice {
    uint8 internal constant PRICE_DECIMALS = 8;
    uint16 internal constant BPS = 10_000;
    uint256 internal constant WAD = 1e18;
    uint256 internal constant S36 = 1e36;

    error SequencerDown();
    error SequencerGrace(uint256 startedAt, uint64 grace);
    error BadOracleAnswer();
    error StalePrice(uint256 updatedAt, uint64 maxStaleness);

    /// @notice Reverts unless the L2 sequencer feed (if any) says up, and has been up longer than `grace`.
    function checkSequencer(IAggregatorV3 seq, uint64 grace) internal view {
        if (address(seq) == address(0)) return;
        (, int256 status, uint256 startedAt,,) = seq.latestRoundData();
        if (status != 0) revert SequencerDown();
        if (startedAt == 0 || block.timestamp < startedAt + grace) revert SequencerGrace(startedAt, grace);
    }

    /// @notice The feed's latest answer at PRICE_DECIMALS and its round, after the fulfiller's checks: answer > 0,
    /// `updatedAt` set and not in the future, the round complete, and no older than `maxStaleness`.
    function read(IAggregatorV3 f, uint8 feedDecimals, uint64 maxStaleness)
        internal
        view
        returns (uint256 price, uint80 roundId)
    {
        (uint80 rid, int256 answer,, uint256 updatedAt, uint80 answeredInRound) = f.latestRoundData();
        if (answer <= 0 || updatedAt == 0 || updatedAt > block.timestamp || answeredInRound < rid) {
            revert BadOracleAnswer();
        }
        if (block.timestamp > updatedAt + maxStaleness) revert StalePrice(updatedAt, maxStaleness);
        price = to8(uint256(answer), feedDecimals);
        if (price == 0) revert BadOracleAnswer();
        roundId = rid;
    }

    /// @notice A value at `d` decimals rescaled to PRICE_DECIMALS (the fulfiller's `_to8`).
    function to8(uint256 v, uint8 d) internal pure returns (uint256) {
        if (d == PRICE_DECIMALS) return v;
        if (d > PRICE_DECIMALS) return v / 10 ** (d - PRICE_DECIMALS);
        return v * 10 ** (PRICE_DECIMALS - d);
    }

    /// @notice Tokens for `amountIn` stablecoin units: one floor, in the seller's favour.
    ///   floor( amountIn · 10^(dT+8) · BPS · 10^18 / (10^dS · spot · factor · (BPS + spread)) )
    /// With factor = 10^18 (a vault token) this is EEAUConvertFulfiller.eeauForStable exactly.
    function tokensForStable(uint256 amountIn, uint8 dS, uint8 dT, uint256 spot, uint256 factor, uint16 spreadBps)
        internal
        pure
        returns (uint256)
    {
        if (spot == 0 || factor == 0) revert BadOracleAnswer();
        if (factor == WAD) {
            return Math.mulDiv(
                amountIn, 10 ** (uint256(dT) + PRICE_DECIMALS) * BPS, 10 ** uint256(dS) * spot * (uint256(BPS) + spreadBps)
            );
        }
        return Math.mulDiv(
            amountIn,
            10 ** (uint256(dT) + PRICE_DECIMALS) * BPS * WAD,
            10 ** uint256(dS) * spot * factor * (uint256(BPS) + spreadBps)
        );
    }

    /// @notice Stablecoin units for exactly `amountOut` tokens: one ceiling, in the seller's favour.
    ///   ceil( amountOut · 10^dS · spot · factor · (BPS + spread) / (10^(dT+8) · BPS · 10^18) )
    function stableForTokens(uint256 amountOut, uint8 dS, uint8 dT, uint256 spot, uint256 factor, uint16 spreadBps)
        internal
        pure
        returns (uint256)
    {
        return Math.mulDiv(
            amountOut,
            10 ** uint256(dS) * spot * factor * (uint256(BPS) + spreadBps),
            10 ** (uint256(dT) + PRICE_DECIMALS) * BPS * WAD,
            Math.Rounding.Ceil
        );
    }

    /// @notice The price per unit with the spread, rounded up (display and the floor check).
    function priceWithSpread(uint256 spot, uint256 factor, uint16 spreadBps) internal pure returns (uint256) {
        return Math.mulDiv(spot, factor * (uint256(BPS) + spreadBps), WAD * BPS, Math.Rounding.Ceil);
    }

    /// @notice (1 + irrBps/10_000)^(−days/365), 18 decimals, exactly as server/src/buy_now.cpp factor18:
    /// ln(1+r) = 2·atanh(r/(2+r)) and e^(−y) by their series at 10^36, rounded half up to 10^18.
    function discountFactor(uint256 irrBps, uint256 days_) internal pure returns (uint256) {
        if (days_ == 0 || irrBps == 0) return WAD;
        uint256 y = ln1pBps(irrBps) * days_ / 365;
        uint256 f36 = (S36 * S36) / exp36(y);
        return (f36 + 5e17) / 1e18;
    }

    /// @notice ln(1 + bps/10_000) at 10^36.
    function ln1pBps(uint256 bps) internal pure returns (uint256) {
        uint256 z = S36 * bps / (20_000 + bps);
        uint256 z2 = z * z / S36;
        uint256 sum;
        uint256 term = z;
        for (uint256 k = 1; term != 0 && k < 400; k += 2) {
            sum += term / k;
            term = term * z2 / S36;
        }
        return sum * 2;
    }

    /// @notice e^(y/10^36) at 10^36.
    function exp36(uint256 y) internal pure returns (uint256) {
        uint256 sum = S36;
        uint256 term = S36;
        for (uint256 k = 1; term != 0 && k < 400; ++k) {
            term = term * y / S36 / k;
            sum += term;
        }
        return sum;
    }
}
