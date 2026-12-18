// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {DocumentRegistry} from "../../DocumentRegistry.sol";
import {IEigenService} from "../IEigenService.sol";
import {Series, Position, DefaultReason, FmCause} from "./CommodityTypes.sol";

/// @title LateDelivery
/// @notice Force majeure, the cash make-whole, the roll and the four defaults
/// (D5), linked into CommodityDeliveryService (DELEGATECALL on its storage).
/// The service checks roles and the stage before calling.
library LateDelivery {
    uint16 internal constant BPS = 10_000;
    uint256 internal constant FIXING_LOOKBACK_DAYS = 7; // G1: previous business day

    event ForceMajeureAccepted(
        uint16 indexed year, uint256 indexed tokenId, FmCause cause, uint16 days_, uint16 fmDaysAfter, bytes32 docId
    );
    event MakeWholePaid(
        uint16 indexed year,
        uint256 indexed tokenId,
        uint256 oz,
        bytes32 currency,
        uint256 amount,
        uint256 price,
        bytes32 docId
    );
    event RollApproved(
        uint16 indexed year, uint256 indexed tokenId, uint16 toYear, uint256 oz, uint256 rolledNext, bytes32 docId
    );

    error ZeroAmount();
    error NotAdmitted(uint256 tokenId);
    error TooLate();
    error TooEarly();
    error BadTerms();
    error FmCapExceeded(uint16 total, uint16 cap);
    error NoFixing(bytes32 currency);
    error Underpaid(uint256 paid, uint256 required);
    error ExceedsOutstanding(uint256 amount, uint256 outstanding);
    error Sanctioned(uint256 tokenId);
    error InvalidDocument(bytes32 docId);
    error NotAllowed();

    /// @notice Record accepted force majeure, capped at `fmCapDays` per vintage.
    /// It moves this mine's own cut-off, so no make-whole or UnpaidMakeWhole
    /// default arises inside the extension. It never delays settlement (D21(d)):
    /// ounces still undelivered at settlement are a shortfall like any other,
    /// and the mine's later metal or cash flows as recoveries in D4 order.
    function acceptForceMajeure(
        Series storage s,
        Position storage p,
        address documents,
        uint16 year,
        uint256 tokenId,
        FmCause cause,
        uint16 days_,
        bytes32 docId
    ) external {
        if (!p.admitted) revert NotAdmitted(tokenId);
        if (days_ == 0) revert ZeroAmount();
        if (block.timestamp > cutOff(s, p)) revert TooLate();
        requireValidDoc(documents, docId);
        uint16 total = p.fmDays + days_;
        if (total > s.terms.fmCapDays) revert FmCapExceeded(total, s.terms.fmCapDays);
        p.fmDays = total;
        if (total > s.maxFmDays) s.maxFmDays = total;
        emit ForceMajeureAccepted(year, tokenId, cause, days_, total, docId);
    }

    /// @notice Cash make-whole received: ounces × fixing on the cut-off × 1.05 (D5).
    function recordMakeWhole(
        Series storage s,
        Position storage p,
        mapping(uint256 => uint256) storage fixings,
        uint16 year,
        uint256 tokenId,
        uint256 oz,
        uint256 amount,
        bytes32 currency,
        bytes32 docId
    ) external {
        uint64 c = cutOff(s, p);
        if (block.timestamp <= c) revert TooEarly();
        requireNotSanctioned(p, tokenId);
        uint256 out = outstanding(p);
        if (oz == 0 || oz > out) revert ExceedsOutstanding(oz, out);
        uint256 price = fixingAt(fixings, currency, c);
        uint256 required = Math.mulDiv(oz * price, s.terms.makeWholeBps, s.one * BPS, Math.Rounding.Ceil);
        if (amount < required) revert Underpaid(amount, required);
        p.makeWholeOz += oz;
        s.cashPending += oz;
        emit MakeWholePaid(year, tokenId, oz, currency, amount, price, docId);
        emit IEigenService.Performed(tokenId, s.seriesId, oz, outstanding(p), docId);
    }

    /// @notice Roll with consent: the mine owes `oz × rollBps` in `toYear`
    /// (added to its cap there). holders here are owed the rolled ounces
    /// until the roll proceeds are recorded.
    function approveRoll(
        Series storage s,
        Position storage p,
        mapping(uint256 => uint256) storage nextCredit,
        address documents,
        uint16 year,
        uint256 tokenId,
        uint256 oz,
        uint16 toYear,
        bytes32 docId
    ) external {
        if (block.timestamp < s.terms.deliveryDate) revert TooEarly();
        if (toYear <= year) revert BadTerms();
        requireValidDoc(documents, docId);
        uint256 out = outstanding(p);
        if (oz == 0 || oz > out) revert ExceedsOutstanding(oz, out);
        uint256 next = Math.mulDiv(oz, s.terms.rollBps, BPS);
        p.rolledOz += oz;
        s.rollPending += oz;
        nextCredit[tokenId] += next;
        emit RollApproved(year, tokenId, toYear, oz, next, docId);
        emit IEigenService.Performed(tokenId, s.seriesId, oz, outstanding(p), docId);
    }

    /// @notice One of the four defaults (D5). UnpaidMakeWhole is permissionless
    /// once the make-whole date passes with ounces unpaid; Misreporting needs an
    /// Invalid document of this mine; the others need the operator. Status only
    /// (ipso facto, R-38).
    function markDefault(
        Series storage s,
        Position storage p,
        address documents,
        bool isOperator,
        uint256 tokenId,
        DefaultReason reason,
        bytes32 docId
    ) external {
        if (!p.admitted || reason == DefaultReason.None) revert NotAdmitted(tokenId);
        if (reason == DefaultReason.UnpaidMakeWhole) {
            if (block.timestamp <= s.terms.makeWholeDue + uint64(p.fmDays) * 1 days) revert TooEarly();
            if (outstanding(p) == 0) revert NotAllowed();
        } else if (reason == DefaultReason.Misreporting) {
            DocumentRegistry d = DocumentRegistry(documents);
            if (
                documents == address(0) || d.statusOf(docId) != DocumentRegistry.Status.Invalid
                    || d.mineOf(docId) != bytes32(tokenId)
            ) revert InvalidDocument(docId);
        } else if (!isOperator) {
            revert NotAllowed();
        }
        p.defaults |= uint8(1 << uint8(reason));
        emit IEigenService.DefaultRecorded(tokenId, s.seriesId, uint8(reason), docId);
    }

    // ------------------------------------------------------------- internal

    function outstanding(Position storage p) internal view returns (uint256) {
        uint256 done = p.delivered + p.makeWholeOz + p.rolledOz;
        return p.issued > done ? p.issued - done : 0;
    }

    function cutOff(Series storage s, Position storage p) internal view returns (uint64) {
        return s.terms.graceEnd + uint64(p.fmDays) * 1 days;
    }

    function fixingAt(mapping(uint256 => uint256) storage fixings, bytes32 currency, uint256 timestamp)
        internal
        view
        returns (uint256 price)
    {
        uint256 day = timestamp / 1 days;
        for (uint256 i; i <= FIXING_LOOKBACK_DAYS && i <= day; ++i) {
            price = fixings[day - i];
            if (price != 0) return price;
        }
        revert NoFixing(currency);
    }

    function requireValidDoc(address documents, bytes32 docId) internal view {
        if (documents != address(0) && docId != 0 && !DocumentRegistry(documents).isValid(docId)) {
            revert InvalidDocument(docId);
        }
    }

    function requireNotSanctioned(Position storage p, uint256 tokenId) internal view {
        if (p.defaults & uint8(1 << uint8(DefaultReason.Sanctions)) != 0) revert Sanctioned(tokenId);
    }
}
