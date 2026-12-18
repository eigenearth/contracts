// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {IEigenService} from "../IEigenService.sol";
import {Series, Position} from "./CommodityTypes.sol";
import {LateDelivery} from "./LateDelivery.sol";

interface IIssuanceTreasury {
    function requireIssuanceCapacity(uint256 oz18) external view;
    function receiveCommission(bytes32 vintageId, address asset, address from, uint256 amount, uint8 kind, bytes32 ref)
        external;
}

interface IAgreementDeliveries {
    function recordDelivery(bytes32 agreementId, uint16 vintage, uint256 amount, bytes32 ref) external;
}

/// @title Issuance
/// @notice Issue on signing (D2, D15) and refiner credits (D1), linked into
/// CommodityDeliveryService (DELEGATECALL on its storage). The service checks
/// roles, stage, cap inputs and cross-default before calling.
library Issuance {
    uint16 internal constant BPS = 10_000;

    event Issued(
        uint16 indexed year,
        uint256 indexed tokenId,
        uint256 total,
        uint256 toMiner,
        uint256 holdback,
        uint256 commission,
        uint256 issuedAfter
    );
    event DeliveryCredited(
        uint16 indexed year,
        uint256 indexed tokenId,
        bytes32 indexed lotId,
        uint256 amount,
        uint256 counted,
        uint64 creditDate,
        bool late,
        uint256 deliveredAfter,
        bytes32 docId
    );

    /// D21(f): metal credited above what is owed (excess, royalty surplus) goes to the Treasury.
    event ExcessForTreasury(
        uint16 indexed year, uint256 indexed tokenId, bytes32 indexed lotId, uint256 amount, uint256 pendingAfter
    );

    error ZeroAmount();
    error NotAdmitted(uint256 tokenId);
    error TooLate();
    error TooEarly();
    error CapExceeded(uint256 requested, uint256 room);

    /// @notice Mint `amount` on signing: Holdback (rounded up, G15) to the
    /// escrow and credited; commission out of the miner's share
    /// to the Treasury; the rest to the miner.
    function issue(
        Series storage s,
        Position storage p,
        address treasury,
        bool checkCapacity,
        uint16 year,
        uint256 tokenId,
        uint256 amount,
        uint256 cap,
        bytes32 ref
    ) external {
        if (!p.admitted) revert NotAdmitted(tokenId);
        if (amount == 0) revert ZeroAmount();
        if (block.timestamp >= s.terms.deliveryDate) revert TooLate();
        uint256 used = p.issued + p.remoteIssued;
        if (used + amount > cap) revert CapExceeded(amount, cap > used ? cap - used : 0);

        uint256 holdback = Math.mulDiv(amount, s.terms.holdbackBps, BPS, Math.Rounding.Ceil);
        uint256 commission = Math.mulDiv(amount, s.terms.commissionBps, BPS);
        uint256 toMiner = amount - holdback - commission;
        p.issued += amount;
        p.holdback += holdback;
        p.commission += commission;
        s.issued += amount;

        if (toMiner > 0) s.token.mint(p.wallet, toMiner);
        if (holdback > 0) {
            // A series listed with no Holdback (holdbackBps 0) mints none and leaves the escrow empty.
            s.token.mint(address(s.escrow), holdback);
            s.escrow.credit(bytes32(tokenId), holdback);
        }
        if (commission > 0) {
            s.token.mint(address(this), commission);
            if (treasury != address(0)) {
                s.token.approve(treasury, commission);
                IIssuanceTreasury(treasury).receiveCommission(
                    s.treasuryVintageId, address(s.token), address(this), commission, 0, ref
                );
            }
        }
        if (checkCapacity && treasury != address(0)) IIssuanceTreasury(treasury).requireIssuanceCapacity(0);
        emit Issued(year, tokenId, amount, toMiner, holdback, commission, p.issued);
        emit IEigenService.ObligationSet(tokenId, s.seriesId, amount, LateDelivery.outstanding(p), ref);
    }

    /// @notice A refiner credit. Counted up to what is still owed; the rest is
    /// excess (G16). The credit date governs (R-10).
    function recordDelivery(
        Series storage s,
        Position storage p,
        address agreements,
        uint16 year,
        uint256 tokenId,
        bytes32 lotId,
        uint256 amount,
        uint64 creditDate,
        bytes32 docId
    ) external {
        if (!p.admitted) revert NotAdmitted(tokenId);
        if (amount == 0) revert ZeroAmount();
        if (creditDate > block.timestamp) revert TooEarly();
        LateDelivery.requireNotSanctioned(p, tokenId);
        uint256 counted = Math.min(amount, LateDelivery.outstanding(p));
        p.delivered += counted;
        uint256 excess = amount - counted;
        if (excess > 0) {
            p.excess += excess;
            s.excessForTreasury += excess;
            emit ExcessForTreasury(year, tokenId, lotId, excess, s.excessForTreasury);
        }
        s.holderGold += counted;
        IAgreementDeliveries(agreements).recordDelivery(p.agreementId, year, Math.mulDiv(amount, 1e18, s.one), lotId);
        bool late = creditDate > LateDelivery.cutOff(s, p);
        emit DeliveryCredited(year, tokenId, lotId, amount, counted, creditDate, late, p.delivered, docId);
        emit IEigenService.Performed(tokenId, s.seriesId, counted, LateDelivery.outstanding(p), docId);
    }
}
