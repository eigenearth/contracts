// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

/// @title DeliveryAgreementRegistry
/// @notice Records each miner agreement and turns it into per-vintage
/// obligations, so the same vintage tokens can be backed by different kinds
/// of agreement (docs/ROYALTY_ANALYSIS.md):
///   - FixedOunces: a fixed number of ounces per vintage (the Gold Delivery Letter);
///   - RoyaltyInKind: a share of production, paid in metal, over a term of
///     vintages; each vintage's obligation is set from the attested
///     (conservative, e.g. P90) production forecast, so one agreement rolls
///     into successive vintages;
///   - StreamWithPrice: as royalty, plus an ongoing price per unit paid on delivery.
/// Commodity-neutral (D17): amounts are in the commodity's base unit × 1e18.
///
/// @dev EigenGoldService (planned) reads `issuanceCap` before minting and
/// `shortfall`/`surplus` at settlement. Every state change emits an event for
/// the triple reconciliation.
contract DeliveryAgreementRegistry is Initializable, AccessControlUpgradeable, UUPSUpgradeable {
    bytes32 public constant AGREEMENT_ADMIN_ROLE = keccak256("AGREEMENT_ADMIN_ROLE");
    bytes32 public constant FORECAST_ROLE = keccak256("FORECAST_ROLE"); // attested production forecasts
    bytes32 public constant PRODUCTION_REPORTER_ROLE = keccak256("PRODUCTION_REPORTER_ROLE");
    bytes32 public constant DELIVERY_RECORDER_ROLE = keccak256("DELIVERY_RECORDER_ROLE"); // DeliveryRegistry / settler
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    uint16 public constant BPS = 10_000;

    enum Kind {
        FixedOunces,
        RoyaltyInKind,
        StreamWithPrice
    }

    struct Agreement {
        bool exists;
        bool active;
        Kind kind;
        bytes32 mineId;
        bytes32 commodity; // e.g. "gold", "silver"
        uint16 firstVintage; // e.g. 2028
        uint16 lastVintage;
        uint256 fixedPerVintage; // FixedOunces: units per vintage (1e18)
        uint32 royaltyBps; // Royalty/Stream: share of production
        uint256 minPerVintage; // Royalty/Stream: optional floor per vintage (1e18)
        uint256 pricePerUnitUsd18; // Stream: ongoing price per unit delivered
        bytes32 documentHash; // the signed agreement, registered in DocumentRegistry
    }

    struct VintageTerms {
        bool set;
        uint256 forecastProduction; // attested forecast for the vintage year (1e18)
        uint256 obligation; // what the vintage is issued against (1e18)
        uint256 produced; // reported production (1e18)
        uint256 royaltyDue; // Royalty/Stream: produced × rate (1e18)
        uint256 delivered; // credited at the refiner against this vintage (1e18)
        bytes32 forecastRef;
    }

    /// D1 eligibility: contracted ≤ this share of forecast production (default 60%).
    uint16 public maxShareOfForecastBps;

    mapping(bytes32 agreementId => Agreement) private _agreements;
    mapping(bytes32 agreementId => mapping(uint16 vintage => VintageTerms)) private _terms;
    bytes32[] private _agreementIds;
    /// D19: the current agreement for a (mine, commodity), so one mine NFT can
    /// carry a gold agreement and a copper agreement at once. mineId = bytes32(NFT tokenId).
    mapping(bytes32 mineId => mapping(bytes32 commodity => bytes32 agreementId)) public agreementOf;

    event AgreementRegistered(
        bytes32 indexed agreementId,
        bytes32 indexed mineId,
        Kind kind,
        bytes32 commodity,
        uint16 firstVintage,
        uint16 lastVintage,
        uint256 fixedPerVintage,
        uint32 royaltyBps,
        uint256 minPerVintage,
        uint256 pricePerUnitUsd18,
        bytes32 documentHash
    );
    event AgreementActive(bytes32 indexed agreementId, bool active);
    event VintageObligationSet(
        bytes32 indexed agreementId,
        uint16 indexed vintage,
        uint256 forecastProduction,
        uint256 obligation,
        bytes32 forecastRef
    );
    event ProductionReported(
        bytes32 indexed agreementId,
        uint16 indexed vintage,
        uint256 amount,
        uint256 producedAfter,
        uint256 royaltyDueAfter,
        bytes32 ref
    );
    event DeliveryRecorded(
        bytes32 indexed agreementId, uint16 indexed vintage, uint256 amount, uint256 deliveredAfter, bytes32 ref
    );
    event MaxShareOfForecastSet(uint16 bps);

    error ZeroValue();
    error AgreementExists(bytes32 agreementId);
    error UnknownAgreement(bytes32 agreementId);
    error Inactive(bytes32 agreementId);
    error OutsideTerm(bytes32 agreementId, uint16 vintage);
    error BadTerms();
    error ExceedsForecastShare(uint256 obligation, uint256 maxAllowed);
    error ObligationNotSet(bytes32 agreementId, uint16 vintage);
    error BadBps(uint32 bps);
    error ActiveAgreementExists(bytes32 agreementId);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin) external initializer {
        if (admin == address(0)) revert ZeroValue();
        __AccessControl_init();
        maxShareOfForecastBps = 6_000;
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
    }

    function setMaxShareOfForecast(uint16 bps) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (bps == 0 || bps > BPS) revert BadBps(bps);
        maxShareOfForecastBps = bps;
        emit MaxShareOfForecastSet(bps);
    }

    // ------------------------------------------------------------ agreements

    function registerAgreement(bytes32 agreementId, Agreement calldata a) external onlyRole(AGREEMENT_ADMIN_ROLE) {
        if (agreementId == 0 || a.mineId == 0 || a.commodity == 0 || a.documentHash == 0) revert ZeroValue();
        if (_agreements[agreementId].exists) revert AgreementExists(agreementId);
        bytes32 current = agreementOf[a.mineId][a.commodity];
        if (current != 0 && _agreements[current].active) revert ActiveAgreementExists(current);
        if (a.firstVintage == 0 || a.lastVintage < a.firstVintage) revert BadTerms();
        if (a.kind == Kind.FixedOunces) {
            if (a.fixedPerVintage == 0 || a.royaltyBps != 0 || a.pricePerUnitUsd18 != 0) revert BadTerms();
        } else {
            if (a.royaltyBps == 0 || a.royaltyBps > BPS || a.fixedPerVintage != 0) revert BadTerms();
            if (a.kind == Kind.RoyaltyInKind && a.pricePerUnitUsd18 != 0) revert BadTerms();
        }
        Agreement storage s = _agreements[agreementId];
        s.exists = true;
        s.active = true;
        s.kind = a.kind;
        s.mineId = a.mineId;
        s.commodity = a.commodity;
        s.firstVintage = a.firstVintage;
        s.lastVintage = a.lastVintage;
        s.fixedPerVintage = a.fixedPerVintage;
        s.royaltyBps = a.royaltyBps;
        s.minPerVintage = a.minPerVintage;
        s.pricePerUnitUsd18 = a.pricePerUnitUsd18;
        s.documentHash = a.documentHash;
        _agreementIds.push(agreementId);
        agreementOf[a.mineId][a.commodity] = agreementId;
        emit AgreementRegistered(
            agreementId,
            a.mineId,
            a.kind,
            a.commodity,
            a.firstVintage,
            a.lastVintage,
            a.fixedPerVintage,
            a.royaltyBps,
            a.minPerVintage,
            a.pricePerUnitUsd18,
            a.documentHash
        );
    }

    function setActive(bytes32 agreementId, bool active) external onlyRole(AGREEMENT_ADMIN_ROLE) {
        _require(agreementId).active = active;
        emit AgreementActive(agreementId, active);
    }

    // --------------------------------------------------- vintage obligations

    /// @notice Set a vintage's obligation from the attested production forecast
    /// (for royalties, a conservative forecast such as P90). Fixed-ounce
    /// agreements use their fixed amount; royalties use forecast × rate with the
    /// floor. Either way the obligation must respect the forecast-share rule (D1).
    function setVintageObligation(bytes32 agreementId, uint16 vintage, uint256 forecastProduction, bytes32 forecastRef)
        external
        onlyRole(FORECAST_ROLE)
    {
        Agreement storage a = _require(agreementId);
        if (!a.active) revert Inactive(agreementId);
        if (vintage < a.firstVintage || vintage > a.lastVintage) revert OutsideTerm(agreementId, vintage);
        if (forecastProduction == 0) revert ZeroValue();

        uint256 obligation = a.kind == Kind.FixedOunces
            ? a.fixedPerVintage
            : Math.max(Math.mulDiv(forecastProduction, a.royaltyBps, BPS), a.minPerVintage);
        uint256 maxAllowed = Math.mulDiv(forecastProduction, maxShareOfForecastBps, BPS);
        if (obligation > maxAllowed) revert ExceedsForecastShare(obligation, maxAllowed);

        VintageTerms storage t = _terms[agreementId][vintage];
        t.set = true;
        t.forecastProduction = forecastProduction;
        t.obligation = obligation;
        t.forecastRef = forecastRef;
        emit VintageObligationSet(agreementId, vintage, forecastProduction, obligation, forecastRef);
    }

    /// @notice Report production for a vintage year (from attested monthly reports).
    function reportProduction(bytes32 agreementId, uint16 vintage, uint256 amount, bytes32 ref)
        external
        onlyRole(PRODUCTION_REPORTER_ROLE)
    {
        Agreement storage a = _require(agreementId);
        VintageTerms storage t = _requireSet(agreementId, vintage);
        if (amount == 0) revert ZeroValue();
        t.produced += amount;
        if (a.kind != Kind.FixedOunces) t.royaltyDue += Math.mulDiv(amount, a.royaltyBps, BPS);
        emit ProductionReported(agreementId, vintage, amount, t.produced, t.royaltyDue, ref);
    }

    /// @notice Record metal credited at the refiner against a vintage (D1 "Delivered").
    function recordDelivery(bytes32 agreementId, uint16 vintage, uint256 amount, bytes32 ref)
        external
        onlyRole(DELIVERY_RECORDER_ROLE)
    {
        _require(agreementId);
        VintageTerms storage t = _requireSet(agreementId, vintage);
        if (amount == 0) revert ZeroValue();
        t.delivered += amount;
        emit DeliveryRecorded(agreementId, vintage, amount, t.delivered, ref);
    }

    // ----------------------------------------------------------------- views

    /// @notice Maximum the vintage may be issued against for this agreement.
    function issuanceCap(bytes32 agreementId, uint16 vintage) external view returns (uint256) {
        VintageTerms storage t = _terms[agreementId][vintage];
        return t.set && _agreements[agreementId].active ? t.obligation : 0;
    }

    /// @notice Amount still to deliver against the vintage obligation.
    function shortfall(bytes32 agreementId, uint16 vintage) external view returns (uint256) {
        VintageTerms storage t = _terms[agreementId][vintage];
        return t.obligation > t.delivered ? t.obligation - t.delivered : 0;
    }

    /// @notice Amount delivered above the obligation (e.g. royalty above forecast),
    /// to roll into the next vintage or the Treasury.
    function surplus(bytes32 agreementId, uint16 vintage) external view returns (uint256) {
        VintageTerms storage t = _terms[agreementId][vintage];
        return t.delivered > t.obligation ? t.delivered - t.obligation : 0;
    }

    /// @notice Stream only: ongoing price owed for what has been delivered (US$ 1e18).
    function streamPriceOwed(bytes32 agreementId, uint16 vintage) external view returns (uint256) {
        Agreement storage a = _agreements[agreementId];
        if (a.kind != Kind.StreamWithPrice) return 0;
        return Math.mulDiv(_terms[agreementId][vintage].delivered, a.pricePerUnitUsd18, 1e18);
    }

    function getAgreement(bytes32 agreementId) external view returns (Agreement memory) {
        return _agreements[agreementId];
    }

    function getVintageTerms(bytes32 agreementId, uint16 vintage) external view returns (VintageTerms memory) {
        return _terms[agreementId][vintage];
    }

    function agreements() external view returns (bytes32[] memory) {
        return _agreementIds;
    }

    // -------------------------------------------------------------- internal

    function _require(bytes32 agreementId) private view returns (Agreement storage a) {
        a = _agreements[agreementId];
        if (!a.exists) revert UnknownAgreement(agreementId);
    }

    function _requireSet(bytes32 agreementId, uint16 vintage) private view returns (VintageTerms storage t) {
        t = _terms[agreementId][vintage];
        if (!t.set) revert ObligationNotSet(agreementId, vintage);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    uint256[45] private __gap;
}
