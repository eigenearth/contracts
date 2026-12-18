// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {IERC20, IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {IERC3643Token} from "../../interfaces/IERC3643.sol";
import {HoldbackEscrow} from "../../HoldbackEscrow.sol";
import {Terms, Series} from "./CommodityTypes.sol";

/// @title SeriesConfig
/// @notice Listing a vintage series and the MutualPool's holder adjustments, linked into
/// CommodityDeliveryService (DELEGATECALL on its storage), like VaultRoll and Issuance, to keep
/// the service under the EIP-170 size limit. Behaviour, errors and events are unchanged: the
/// errors and events here have the same signatures as the service's, so callers and log
/// readers see the same selectors and topics.
library SeriesConfig {
    uint16 internal constant BPS = 10_000;
    uint256 internal constant MAX_YEARS = 50;

    event SeriesListed(
        uint16 indexed year, bytes32 indexed seriesId, address token, address escrow, address asset, Terms terms
    );
    event HoldersAdjusted(
        uint16 indexed year,
        int256 holderGoldDelta,
        int256 cashDelta,
        uint256 holderGoldAfter,
        uint256 cashPendingAfter,
        bytes32 ref
    );

    error ZeroAddress();
    error BadTerms();
    error TooMany();
    error ExceedsOutstanding(uint256 amount, uint256 outstanding);

    /// @notice List a vintage series (admin checks are the service's).
    function list(
        Series storage s,
        uint16[] storage listed,
        bytes32 commodity,
        uint16 year,
        address token,
        address escrow,
        address asset,
        bytes32 treasuryVintageId,
        Terms calldata t
    ) external {
        if (s.listed) revert BadTerms();
        if (token == address(0) || escrow == address(0) || asset == address(0)) revert ZeroAddress();
        if (
            uint256(t.holdbackBps) + t.commissionBps >= BPS || t.burnCommissionBps > BPS || t.makeWholeBps < BPS
                || t.rollBps < BPS || t.deliveryDate == 0 || t.graceEnd < t.deliveryDate || t.makeWholeDue < t.graceEnd
                || t.topUpDue < t.makeWholeDue || address(HoldbackEscrow(escrow).token()) != token
        ) revert BadTerms();
        if (listed.length >= MAX_YEARS) revert TooMany();
        s.listed = true;
        s.token = IERC3643Token(token);
        s.escrow = HoldbackEscrow(escrow);
        s.asset = IERC20(asset);
        s.one = 10 ** IERC3643Token(token).decimals();
        s.assetOne = 10 ** IERC20Metadata(asset).decimals();
        s.seriesId = keccak256(abi.encode(commodity, year));
        s.treasuryVintageId = treasuryVintageId;
        s.terms = t;
        listed.push(year);
        emit SeriesListed(year, s.seriesId, token, escrow, asset, t);
    }

    /// @notice The MutualPool moves metal between holders' and pending buckets (POOL_ROLE is the service's).
    function adjust(Series storage s, uint16 year, int256 holderGoldDelta, int256 cashDelta, bytes32 ref) external {
        if (holderGoldDelta >= 0) {
            s.holderGold += uint256(holderGoldDelta);
            // Holders can never be owed more than one unit of metal per token.
            uint256 t = s.token.totalSupply() + s.remoteSupply + s.converted;
            if (s.holderGold > t) revert ExceedsOutstanding(s.holderGold, t);
        } else {
            // Metal earmarked for a cross-series swap: from holders' metal first,
            // then from cash and roll proceeds still pending for them.
            uint256 x = uint256(-holderGoldDelta);
            uint256 a = Math.min(x, s.holderGold);
            s.holderGold -= a;
            x -= a;
            a = Math.min(x, s.cashPending);
            s.cashPending -= a;
            s.rollPending -= x - a;
        }
        if (cashDelta >= 0) s.cashPending += uint256(cashDelta);
        else s.cashPending -= uint256(-cashDelta);
        emit HoldersAdjusted(year, holderGoldDelta, cashDelta, s.holderGold, s.cashPending, ref);
    }
}
