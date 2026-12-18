// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {Series, Claim} from "./CommodityTypes.sol";
import {Stage} from "./ICommoditySeries.sol";

interface ICommissionSink {
    function receiveCommission(bytes32 vintageId, address asset, address from, uint256 amount, uint8 kind, bytes32 ref)
        external;
}

/// @title HolderLedger
/// @notice The tokenholder side of a commodity series, linked into
/// CommodityDeliveryService (runs by DELEGATECALL on the service's storage, so
/// events come from the service's address): funding with the settlement asset,
/// conversion at the recovery index, the non-transferable recovery claim
/// (EEAUyyyy-R as a ledger), payouts and the burn commission (D15).
///
/// Recovery index = holderGold / tokensOutstanding (≤ 1). It only rises:
/// holderGold only grows for holders, and tokensOutstanding only falls (Holdback
/// cancellations). A holder who converts `a` tokens is paid `a × index` now and
/// keeps `a` shares; later `shares × index − debt` is claimable. Holders who
/// have not converted lose nothing by waiting.
library HolderLedger {
    using SafeERC20 for IERC20;

    uint16 internal constant BPS = 10_000;

    event Funded(uint16 indexed year, address indexed from, uint256 amount, uint256 fundedAfter);
    event Converted(
        uint16 indexed year,
        address indexed holder,
        uint256 tokens,
        uint256 units,
        uint256 assetPaid,
        uint256 commission
    );
    event RecoveryClaimed(uint16 indexed year, address indexed holder, uint256 units, uint256 assetPaid);
    event PoolPaid(uint16 indexed year, address indexed to, uint256 units, uint256 assetPaid, bytes32 ref);
    event CommissionSwept(uint16 indexed year, address indexed to, uint256 amount);

    error ZeroAmount();
    error WrongStage(uint16 year, Stage stage);
    error Frozen(address holder);
    error Underfunded(uint256 need, uint256 available);

    function fund(Series storage s, uint16 year, uint256 amount) external {
        if (amount == 0) revert ZeroAmount();
        s.asset.safeTransferFrom(msg.sender, address(this), amount);
        s.funded += amount;
        emit Funded(year, msg.sender, amount, s.funded);
    }

    function convert(Series storage s, mapping(address => Claim) storage claims, uint16 year, uint256 amount)
        external
    {
        if (s.stage == Stage.Open) revert WrongStage(year, s.stage);
        if (amount == 0) revert ZeroAmount();
        if (
            s.token.isFrozen(msg.sender) || s.token.balanceOf(msg.sender) - s.token.getFrozenTokens(msg.sender) < amount
        ) {
            revert Frozen(msg.sender);
        }
        uint256 units = Math.mulDiv(amount, s.holderGold, tokensOutstanding(s));
        // The holder's own tokens, at the holder's own request (never anyone else's, D3).
        s.token.burn(msg.sender, amount);
        s.converted += amount;
        Claim storage c = claims[msg.sender];
        c.shares += amount;
        c.debt += units;
        (uint256 paid, uint256 commission) = _pay(s, msg.sender, units, s.terms.burnCommissionBps);
        emit Converted(year, msg.sender, amount, units, paid, commission);
    }

    function claimRecovery(Series storage s, mapping(address => Claim) storage claims, uint16 year) external {
        uint256 owed = claimable(s, claims[msg.sender]);
        if (owed == 0) revert ZeroAmount();
        claims[msg.sender].debt += owed;
        (uint256 paid,) = _pay(s, msg.sender, owed, 0);
        emit RecoveryClaimed(year, msg.sender, owed, paid);
    }

    function poolPay(Series storage s, uint16 year, address to, uint256 units, bytes32 ref) external {
        (uint256 paid,) = _pay(s, to, units, 0);
        emit PoolPaid(year, to, units, paid, ref);
    }

    /// @dev `sink` is the Treasury (uses its commission entry point) or any address.
    function sweepCommission(Series storage s, uint16 year, address to, bool toTreasury) external {
        uint256 a = s.commissionAccrued;
        if (a == 0) revert ZeroAmount();
        s.commissionAccrued = 0;
        if (toTreasury) {
            s.asset.forceApprove(to, a);
            ICommissionSink(to).receiveCommission(
                s.treasuryVintageId, address(s.asset), address(this), a, 1, s.seriesId
            );
        } else {
            s.asset.safeTransfer(to, a);
        }
        emit CommissionSwept(year, to, a);
    }

    // ------------------------------------------------------------- internal

    function tokensOutstanding(Series storage s) internal view returns (uint256) {
        return s.token.totalSupply() + s.remoteSupply + s.converted;
    }

    function claimable(Series storage s, Claim storage c) internal view returns (uint256) {
        if (c.shares == 0) return 0;
        uint256 due = Math.mulDiv(c.shares, s.holderGold, tokensOutstanding(s));
        return due > c.debt ? due - c.debt : 0;
    }

    function _pay(Series storage s, address to, uint256 units, uint16 commissionBps)
        private
        returns (uint256 paid, uint256 commission)
    {
        uint256 gross = Math.mulDiv(units, s.assetOne, s.one);
        uint256 avail = s.funded - s.paidOut;
        if (gross > avail) revert Underfunded(gross, avail);
        s.paidOut += gross;
        commission = Math.mulDiv(gross, commissionBps, BPS);
        s.commissionAccrued += commission;
        paid = gross - commission;
        if (paid > 0) s.asset.safeTransfer(to, paid);
    }
}
