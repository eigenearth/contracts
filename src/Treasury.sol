// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {IERC20, IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

/// @notice What the Treasury reads from a vintage's HoldbackEscrow.
interface IHoldbackLedger {
    function totalHeld() external view returns (uint256);
}

/// @notice Chainlink-style price feed (AggregatorV3).
interface IPriceFeed {
    function decimals() external view returns (uint8);
    function latestRoundData()
        external
        view
        returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}

/// @title EigenGoldTreasury
/// @notice Holds the pooled **first-loss reserve** (the "OC", target 12% of
/// outstanding delivery obligations across all vintages) on-chain, so its
/// size, cover, hard/soft split and every use are public.
///
/// Loss order (proposed D15; the reserve never excuses or delays a Top-Up):
///   own Holdback → other Holdbacks → Top-Up (called whenever another miner's
///   default leaves a shortfall) → THIS RESERVE → tokenholders.
///
/// Application order, enforced here:
///   1. make tokenholders whole (may draw on the hard first loss; that is its purpose);
///   2. general treasury purposes (FX/rate swaps, working capital, regulatory
///      capital, collateral for the treasury loan) — only from the excess above
///      the hard first loss (i.e. the soft first loss and any excess), and only
///      while no holder deficit is outstanding;
///   3. reimburse non-defaulting miners (Top-Ups, Holdback draws) — only once
///      holders are whole;
///   4. reimburse a defaulting miner — last.
///
/// Issuance capacity: outstanding obligations may not exceed gold reserve ÷
/// target. The board may change the target from time to time: lowering it
/// (say 12% → 8%) lets the same reserve support more issuance; raising it
/// tightens capacity. The minting contract must call {requireIssuanceCapacity}
/// before every issuance.
///
/// Risk-weighted first loss (Basel standardised approach):
///   requirement = base rate (`targetBps`, board, default 12%) × risk-weighted
///   obligations, where each mine's outstanding oz carries the risk weight the
///   credit committee assigns under the board-approved methodology (e.g. 50%
///   for a strong producer in a safe jurisdiction → 6%; 200% for a high-risk
///   junior → 24%). Obligations not yet attributed to a mine weigh 100%. Strong
///   miners therefore don't subsidise weak ones.
///   - HARD first loss: `hardBps` of each mine's requirement (board-set share),
///     held in gold only, never tokenised, pledged, swapped or sold;
///   - SOFT first loss: the rest of the requirement, which may
///     be tokenised for treasury purposes: held as gold or as other collateral
///     (stablecoins such as USDT, USDC, AUDD; swap and hedge collateral);
///   - excess above the target: any purpose.
/// Off-chain soft assets: fiat at banks, collateral posted with banks and
/// prime brokers, Top-Up and make-whole receivables and other receivables may
/// form part of the SOFT first loss (never the hard). An independent attestor
/// reports each category's US$ value with a document hash; it converts to
/// ounces at the XAU/USD price after the category's haircut, and counts as zero
/// once stale. Every category, value, haircut, reference and date is public.
///
/// Derivatives (swaps, futures, forwards, options): the attestor reports gains
/// and losses after collateral separately (per counterparty, never netted
/// across counterparties). Gains count in the soft first loss at
/// `derivativeHaircutBps`; losses are liabilities, deducted in full from the
/// reserve value even when stale. The hard layer is a physical gold test.
///
/// Market making: EigenEarth is the first market maker in its own products,
/// through a separate market-making company that is an approved counterparty
/// with a board-set limit per asset. It draws only on the soft first loss and
/// excess, never the hard layer; its trading P&L moves the soft layer.
///
/// Collateral for banks and prime brokers (ISDA/CSA margin, prime brokerage)
/// is delivered from the soft first loss and excess to approved counterparties
/// even while a holder deficit is outstanding: a missed margin call means a
/// default and close-out, which is in no one's interest. The hard first loss is
/// never delivered. Posted collateral is tracked per counterparty and stops
/// counting towards cover until it is returned.
/// The Issuer board sets the base rate and the hard share (e.g. 12% base, half
/// hard) so the Issuer can manage its liquidity; every change is an event.
/// Stablecoins count at a haircut, converted to ounces with the XAU/USD feed;
/// with no fresh price they count as zero.
///   - target, cover and issuance capacity use the whole portfolio value;
///   - holders and miners are paid in gold only (stablecoins are converted
///     to gold first).
/// Commission tokens (D21(e)): the 2% commission is issued to the Treasury at
/// issuance in the vintage token itself, fully fungible. They count as SOFT
/// first loss at 100% of value (asset kind `Vintage`, D22), never as hard; the
/// board may set a haircut.
///
/// Rehypothecation (D22): everything the Treasury owns (commission tokens, the
/// soft layer, excess) may be pledged, lent or posted as collateral through
/// {deliverCollateral} to approved counterparties within board limits. Never
/// encumbered: the hard first loss (checked after every delivery), miners'
/// Holdbacks (held in HoldbackEscrow, which this contract cannot move) and the
/// gold backing EEAU (held in EEAUFacility, likewise out of reach). Impaired
/// assets become `Pending` and stop counting.
///
/// Holdbacks (D15: first loss 12% = the miners' 10% Holdback + the 2%
/// commission): each vintage's HoldbackEscrow balance counts towards the
/// reserve. Holdback tokens are different from commission tokens: they are
/// cancelled first when a mine falls short, so they absorb losses rather than
/// claim on the pool. `holdbackHardBps` (board, default 6000 = 6 of the 10
/// points) of the Holdback counts in the HARD layer (locked in escrow, never
/// tokenised); the rest is soft.
///
/// Units: ounces at 1e-18 ("oz18"). Each asset's amounts are scaled from its
/// own decimals, read on listing.
///
/// @dev The treasury must be a verified identity on every ERC-3643 token it
/// holds.
contract EigenGoldTreasury is Initializable, AccessControlUpgradeable, UUPSUpgradeable, ReentrancyGuardTransient {
    using SafeERC20 for IERC20;

    bytes32 public constant BOARD_ROLE = keccak256("BOARD_ROLE"); // Issuer board: target and hard/soft split (Safe + timelock)
    bytes32 public constant MANAGER_ROLE = keccak256("MANAGER_ROLE"); // general treasury use of the excess
    bytes32 public constant APPLIER_ROLE = keccak256("APPLIER_ROLE"); // holders whole; miner reimbursements
    bytes32 public constant SETTLER_ROLE = keccak256("SETTLER_ROLE"); // records each vintage's settlement result
    bytes32 public constant RECONCILER_ROLE = keccak256("RECONCILER_ROLE"); // attests supply on other chains
    bytes32 public constant COLLECTOR_ROLE = keccak256("COLLECTOR_ROLE"); // pulls in commissions
    bytes32 public constant COLLATERAL_ROLE = keccak256("COLLATERAL_ROLE"); // delivers margin to banks / prime brokers
    bytes32 public constant ATTESTOR_ROLE = keccak256("ATTESTOR_ROLE"); // administrator / auditor: off-chain soft assets
    bytes32 public constant CREDIT_ROLE = keccak256("CREDIT_ROLE"); // credit committee: per-mine risk weights
    bytes32 public constant OBLIGATION_ROLE = keccak256("OBLIGATION_ROLE"); // reports each mine's outstanding oz
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice The guardian (the owner's Safe; owner, 4 December 2026): revokes an operational role at once, without
    /// the timelock. It can't grant, upgrade or touch the admin; granting stays the timelock's (its delay).
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @notice The guardian may not revoke this role (the admin's and the upgrader's stay with the timelock).
    error GuardianCannotRevoke(bytes32 role);

    uint16 public constant BPS = 10_000;
    uint256 public constant MAX_ASSETS = 20;
    uint256 public constant MAX_VINTAGES = 50;

    enum CommissionKind {
        Issue,
        Burn
    }

    enum Kind {
        Gold, // EEAU / eligible gold token: one fine ounce per whole token
        Stable, // USDT / USDC / AUDD: valued via the price feeds, at a haircut
        Pending, // impaired: no longer counts towards cover
        Vintage // vintage tokens held (the 2% commission): soft first loss (D21(e))

    }

    struct Asset {
        bool listed;
        Kind kind;
        uint16 haircutBps; // Stable only
        address usdFeed; // Stable only: USD per token (required; e.g. USDT/USD, AUD/USD for AUDD)
        uint256 scale; // to 1e18 units (oz18 for gold; USD18 for stablecoins before conversion)
    }

    struct Vintage {
        bool listed;
        bool active; // counts towards outstanding obligations
        IERC20 token; // the vintage token on this chain
        uint256 scale; // oz18 per token unit
        uint256 remoteSupply; // oz18 outstanding on other chains (attested)
        uint64 remoteAt;
        uint256 holderDeficit; // oz18 still owed to holders after Top-Ups
        uint256 nonDefaultingOwed; // oz18 owed to non-defaulting miners
        uint256 defaultingOwed; // oz18 owed to the defaulting miner(s)
    }

    mapping(address token => Asset) private _assets;
    address[] private _assetList;
    mapping(bytes32 vintageId => Vintage) private _vintages;
    bytes32[] private _vintageList;

    uint16 public targetBps; // base rate at a 100% risk weight, default 1200 = 12%
    uint16 public hardBps; // hard share of each requirement: gold only, never tokenised (board), e.g. 5000 = half
    uint256 public totalHolderDeficit;

    struct OffChainAsset {
        bool listed;
        uint16 haircutBps;
        uint256 usd18; // attested US$ value, 1e18
        bytes32 ref; // hash of the bank statement / confirmation / ledger extract
        uint64 attestedAt;
    }

    mapping(bytes32 category => OffChainAsset) private _offChain;
    bytes32[] private _offChainList;
    uint64 public maxAttestationAge;
    uint256 public derivativesGainsUsd18; // Σ positive MTM after collateral, per counterparty, US$ 1e18
    uint256 public derivativesLossesUsd18; // Σ negative MTM after collateral (as a positive number)
    bytes32 public derivativesRef;
    uint64 public derivativesAt;
    uint16 public derivativeHaircutBps;

    struct MineRisk {
        bool listed;
        bytes32 vintageId;
        uint32 riskWeightBps; // 10_000 = 100%; e.g. 5_000 (50%) to 25_000 (250%)
        uint16 holdbackBps; // recorded for transparency (escrowed in HoldbackEscrow)
        uint16 commissionBps; // recorded for transparency
        bytes32 rating; // e.g. "BBB", "unrated"
        uint16 country; // ISO 3166 numeric, e.g. 36 Australia, 288 Ghana
        bytes32 ratingRef; // hash of the rating memo
        uint256 obligationOz; // outstanding oz18 attributed to this mine
    }

    uint256 public constant MAX_MINES = 200;
    uint32 public constant MAX_RISK_WEIGHT_BPS = 100_000; // 1000%
    mapping(bytes32 mineId => MineRisk) private _mines;
    bytes32[] private _mineList;
    uint256 public attributedObligations; // Σ mine obligationOz
    uint256 private _weightedSum; // Σ obligationOz × riskWeightBps
    mapping(address counterparty => bool) public approvedCounterparty;
    mapping(address counterparty => mapping(address asset => uint256)) public collateralPosted;
    /// Board cap on what each counterparty (bank, prime broker, the market maker) may hold, per asset.
    /// Zero means nothing may be delivered: every allocation needs an explicit board limit.
    mapping(address counterparty => mapping(address asset => uint256)) public counterpartyLimit;
    IPriceFeed public xauUsdFeed; // USD per troy ounce
    uint64 public maxPriceAge;
    /// D15: each vintage's HoldbackEscrow, whose balance counts towards the first loss.
    mapping(bytes32 vintageId => address) public holdbackEscrowOf;
    /// Share of the Holdback counted in the hard layer (board), e.g. 6000 = 60% (6 of 10 points).
    uint16 public holdbackHardBps;

    event AssetListed(address indexed token, Kind kind, uint16 haircutBps, address usdFeed, uint256 scale);
    event PriceFeedSet(address indexed xauUsdFeed, uint64 maxPriceAge);
    event AssetImpaired(address indexed token, bytes32 ref);
    event AssetHaircutSet(address indexed token, uint16 haircutBps);
    event CounterpartySet(address indexed counterparty, bool approved, string label);
    event CounterpartyLimitSet(address indexed counterparty, address indexed asset, uint256 limit);
    event MineRiskSet(
        bytes32 indexed mineId,
        bytes32 indexed vintageId,
        uint32 riskWeightBps,
        uint16 holdbackBps,
        uint16 commissionBps,
        bytes32 rating,
        uint16 country,
        bytes32 ratingRef
    );
    event MineObligationSet(bytes32 indexed mineId, uint256 oz18, uint256 attributedAfter, bytes32 ref);
    event OffChainCategorySet(bytes32 indexed category, uint16 haircutBps);
    event OffChainAttested(bytes32 indexed category, uint256 usd18, bytes32 indexed ref, uint64 at);
    event MaxAttestationAgeSet(uint64 maxAge);
    event DerivativesAttested(uint256 gainsUsd18, uint256 lossesUsd18, bytes32 indexed ref, uint64 at);
    event DerivativeHaircutSet(uint16 haircutBps);
    event CollateralDelivered(
        address indexed counterparty,
        address indexed asset,
        uint256 amount,
        uint256 postedAfter,
        uint256 reserveAfter,
        bytes32 ref
    );
    event CollateralReturned(
        address indexed counterparty,
        address indexed asset,
        uint256 amount,
        uint256 postedAfter,
        uint256 reserveAfter,
        bytes32 ref
    );
    event VintageListed(bytes32 indexed vintageId, address indexed token, uint256 scale);
    event VintageActive(bytes32 indexed vintageId, bool active);
    event PolicySet(uint16 targetBps, uint16 hardBps);
    event HoldbackEscrowSet(bytes32 indexed vintageId, address indexed escrow);
    event HoldbackHardShareSet(uint16 bps);
    event RemoteSupplyAttested(bytes32 indexed vintageId, uint256 oz18, bytes32 indexed ref, uint64 at);
    event CommissionReceived(
        bytes32 indexed vintageId,
        address indexed asset,
        address indexed from,
        CommissionKind kind,
        uint256 amount,
        uint256 reserveAfter,
        uint256 pendingAfter,
        bytes32 ref
    );
    event SettlementRecorded(
        bytes32 indexed vintageId, uint256 holderDeficit, uint256 nonDefaultingOwed, uint256 defaultingOwed, bytes32 ref
    );
    event HoldersMadeWhole(
        bytes32 indexed vintageId,
        address indexed asset,
        address indexed to,
        uint256 amount,
        uint256 deficitAfter,
        uint256 reserveAfter,
        bytes32 ref
    );
    event ExcessUsed(
        address indexed asset,
        address indexed to,
        bytes32 indexed purpose,
        uint256 amount,
        uint256 reserveAfter,
        uint256 hardRequired,
        bytes32 ref
    );
    event MinerReimbursed(
        bytes32 indexed vintageId,
        address indexed asset,
        address indexed to,
        bool defaulting,
        uint256 amount,
        uint256 owedAfter,
        uint256 reserveAfter,
        bytes32 ref
    );

    error ZeroAddress();
    error ZeroAmount();
    error CommissionFromNotCaller(address from, address caller);
    error BadDecimals(address token, uint8 decimals);
    error AlreadyListed(bytes32 key);
    error UnknownAsset(address token);
    error UnknownVintage(bytes32 vintageId);
    error TooMany();
    error BadBps(uint16 bps);
    error HoldersNotWhole(uint256 totalHolderDeficit);
    error NonDefaultingStillOwed(bytes32 vintageId, uint256 owed);
    error ExceedsOwed(uint256 amount, uint256 owed);
    error NotGold(address token);
    error IssuanceCapacityExceeded(uint256 requested, uint256 headroom);
    error HardFirstLossBreached(uint256 goldOz, uint256 hardRequired);
    error NotApprovedCounterparty(address counterparty);
    error UnknownMine(bytes32 mineId);
    error BadRiskWeight(uint32 riskWeightBps);
    error ExceedsPosted(uint256 amount, uint256 posted);
    error CounterpartyLimitExceeded(address counterparty, address asset, uint256 postedAfter, uint256 limit);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin, uint16 targetBps_, uint16 hardBps_) external initializer {
        if (admin == address(0)) revert ZeroAddress();
        __AccessControl_init();
        _setPolicy(targetBps_, hardBps_);
        maxPriceAge = 1 days;
        maxAttestationAge = 7 days;
        holdbackHardBps = 6_000;
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
        _grantRole(BOARD_ROLE, admin);
    }

    // ---------------------------------------------------------------- admin

    function listAsset(address token, Kind kind, uint16 haircutBps, address usdFeed)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (token == address(0)) revert ZeroAddress();
        if (_assets[token].listed) revert AlreadyListed(bytes32(uint256(uint160(token))));
        if (_assetList.length >= MAX_ASSETS) revert TooMany();
        if (haircutBps > BPS) revert BadBps(haircutBps);
        if (kind == Kind.Stable && usdFeed == address(0)) revert ZeroAddress(); // never assume US$1
        uint256 scale = _scale(token);
        _assets[token] = Asset({listed: true, kind: kind, haircutBps: haircutBps, usdFeed: usdFeed, scale: scale});
        _assetList.push(token);
        emit AssetListed(token, kind, haircutBps, usdFeed, scale);
    }

    /// @notice Stop counting an impaired asset (frozen by its issuer, de-pegged):
    /// it becomes Pending and no longer counts towards cover.
    function impairAsset(address token, bytes32 ref) external onlyRole(BOARD_ROLE) {
        Asset storage a = _requireAsset(token);
        a.kind = Kind.Pending;
        emit AssetImpaired(token, ref);
    }

    /// @notice Board decision: an asset's haircut.
    function setAssetHaircut(address token, uint16 haircutBps) external onlyRole(BOARD_ROLE) {
        if (haircutBps > BPS) revert BadBps(haircutBps);
        _requireAsset(token).haircutBps = haircutBps;
        emit AssetHaircutSet(token, haircutBps);
    }

    function setPriceFeed(address xauUsdFeed_, uint64 maxPriceAge_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        xauUsdFeed = IPriceFeed(xauUsdFeed_);
        maxPriceAge = maxPriceAge_;
        emit PriceFeedSet(xauUsdFeed_, maxPriceAge_);
    }

    /// @notice Register a vintage whose supply counts as an obligation. Its
    /// token is also listed as a `Vintage` asset (soft first loss) for commissions.
    function listVintage(bytes32 vintageId, address token) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (token == address(0)) revert ZeroAddress();
        if (_vintages[vintageId].listed) revert AlreadyListed(vintageId);
        if (_vintageList.length >= MAX_VINTAGES) revert TooMany();
        uint256 scale = _scale(token);
        Vintage storage v = _vintages[vintageId];
        v.listed = true;
        v.active = true;
        v.token = IERC20(token);
        v.scale = scale;
        _vintageList.push(vintageId);
        if (!_assets[token].listed) {
            if (_assetList.length >= MAX_ASSETS) revert TooMany();
            // D22: commission tokens count at 100% of value (haircut 0); the board may set one.
            _assets[token] = Asset({listed: true, kind: Kind.Vintage, haircutBps: 0, usdFeed: address(0), scale: scale});
            _assetList.push(token);
            emit AssetListed(token, Kind.Vintage, 0, address(0), scale);
        }
        emit VintageListed(vintageId, token, scale);
        emit VintageActive(vintageId, true);
    }

    /// @notice D15: count this vintage's Holdback escrow towards the first loss.
    function setHoldbackEscrow(bytes32 vintageId, address escrow) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _requireVintage(vintageId);
        holdbackEscrowOf[vintageId] = escrow;
        emit HoldbackEscrowSet(vintageId, escrow);
    }

    /// @notice Board decision: the share of the Holdback counted in the hard layer.
    function setHoldbackHardShare(uint16 bps) external onlyRole(BOARD_ROLE) {
        if (bps > BPS) revert BadBps(bps);
        holdbackHardBps = bps;
        emit HoldbackHardShareSet(bps);
    }

    /// @notice Stop counting a settled vintage as an obligation.
    function setVintageActive(bytes32 vintageId, bool active) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _requireVintage(vintageId).active = active;
        emit VintageActive(vintageId, active);
    }

    /// @notice Board decision: the base rate (requirement at a 100% risk
    /// weight) and the hard share of each requirement (soft = the rest).
    function setPolicy(uint16 targetBps_, uint16 hardBps_) external onlyRole(BOARD_ROLE) {
        _setPolicy(targetBps_, hardBps_);
    }

    // ------------------------------------------------------------- inflows

    /// @notice Pull a commission (2% on issuance or on vintage burn) into the
    /// treasury. `from` must have approved this contract.
    function receiveCommission(
        bytes32 vintageId,
        address asset,
        address from,
        uint256 amount,
        CommissionKind kind,
        bytes32 ref
    ) external onlyRole(COLLECTOR_ROLE) nonReentrant {
        // A collector pulls only its own commission, never from another address that has approved the
        // Treasury (audit KNOWN_ISSUES §1.10, Slither arbitrary-send-erc20).
        if (from != msg.sender) revert CommissionFromNotCaller(from, msg.sender);
        _requireVintage(vintageId);
        _requireAsset(asset);
        if (amount == 0) revert ZeroAmount();
        IERC20(asset).safeTransferFrom(from, address(this), amount);
        emit CommissionReceived(vintageId, asset, from, kind, amount, goldReserve(), pendingReserve(), ref);
    }

    /// @notice Record supply of a vintage outstanding on other chains (from reconciliation).
    function attestRemoteSupply(bytes32 vintageId, uint256 oz18, bytes32 ref) external onlyRole(RECONCILER_ROLE) {
        Vintage storage v = _requireVintage(vintageId);
        v.remoteSupply = oz18;
        v.remoteAt = uint64(block.timestamp);
        emit RemoteSupplyAttested(vintageId, oz18, ref, v.remoteAt);
    }

    /// @notice Record a vintage's settlement result after Holdbacks and Top-Ups:
    /// what holders are still owed, then what miners are owed (D4 order).
    function recordSettlement(
        bytes32 vintageId,
        uint256 holderDeficit,
        uint256 nonDefaultingOwed,
        uint256 defaultingOwed,
        bytes32 ref
    ) external onlyRole(SETTLER_ROLE) {
        Vintage storage v = _requireVintage(vintageId);
        totalHolderDeficit = totalHolderDeficit - v.holderDeficit + holderDeficit;
        v.holderDeficit = holderDeficit;
        v.nonDefaultingOwed = nonDefaultingOwed;
        v.defaultingOwed = defaultingOwed;
        emit SettlementRecorded(vintageId, holderDeficit, nonDefaultingOwed, defaultingOwed, ref);
    }

    // ---------------------------------------------------------- 1. holders

    /// @notice Use the reserve to make a vintage's holders whole. May draw below
    /// the hard first loss. `to` is the settlement or recovery distributor.
    function makeHoldersWhole(bytes32 vintageId, address asset, address to, uint256 amount, bytes32 ref)
        external
        onlyRole(APPLIER_ROLE)
        nonReentrant
    {
        Vintage storage v = _requireVintage(vintageId);
        uint256 oz = _goldOz(asset, amount);
        if (oz > v.holderDeficit) revert ExceedsOwed(oz, v.holderDeficit);
        v.holderDeficit -= oz;
        totalHolderDeficit -= oz;
        _send(asset, to, amount);
        emit HoldersMadeWhole(vintageId, asset, to, amount, v.holderDeficit, goldReserve(), ref);
    }

    // ------------------------------------------------- 2. treasury purposes

    /// @notice Use the soft first loss and any excess for treasury purposes (FX or
    /// rate swaps, working capital, regulatory capital, loan collateral).
    /// Blocked while any holder deficit is outstanding.
    function useExcess(address asset, address to, uint256 amount, bytes32 purpose, bytes32 ref)
        external
        onlyRole(MANAGER_ROLE)
        nonReentrant
    {
        if (totalHolderDeficit != 0) revert HoldersNotWhole(totalHolderDeficit);
        _requireAsset(asset);
        _send(asset, to, amount);
        uint256 reserveAfter = reserveValue();
        uint256 hard = hardFirstLossRequired();
        uint256 gold = hardEligible();
        if (gold < hard) revert HardFirstLossBreached(gold, hard);
        emit ExcessUsed(asset, to, purpose, amount, reserveAfter, hard, ref);
    }

    // ------------------------------------------------------- per-mine risk

    /// @notice Credit committee: set a mine's risk weight under the board-approved
    /// methodology, and record its Holdback, commission, rating and country.
    function setMineRisk(
        bytes32 mineId,
        bytes32 vintageId,
        uint32 riskWeightBps,
        uint16 holdbackBps,
        uint16 commissionBps,
        bytes32 rating,
        uint16 country,
        bytes32 ratingRef
    ) external onlyRole(CREDIT_ROLE) {
        if (riskWeightBps == 0 || riskWeightBps > MAX_RISK_WEIGHT_BPS) revert BadRiskWeight(riskWeightBps);
        if (holdbackBps > BPS) revert BadBps(holdbackBps);
        if (commissionBps > BPS) revert BadBps(commissionBps);
        MineRisk storage m = _mines[mineId];
        if (!m.listed) {
            if (_mineList.length >= MAX_MINES) revert TooMany();
            m.listed = true;
            _mineList.push(mineId);
        }
        _weightedSum = _weightedSum - m.obligationOz * m.riskWeightBps + m.obligationOz * riskWeightBps;
        m.vintageId = vintageId;
        m.riskWeightBps = riskWeightBps;
        m.holdbackBps = holdbackBps;
        m.commissionBps = commissionBps;
        m.rating = rating;
        m.country = country;
        m.ratingRef = ratingRef;
        emit MineRiskSet(mineId, vintageId, riskWeightBps, holdbackBps, commissionBps, rating, country, ratingRef);
    }

    /// @notice Report a mine's outstanding delivery obligation (contracted −
    /// delivered − cancelled), oz18.
    function setMineObligation(bytes32 mineId, uint256 oz18, bytes32 ref) external onlyRole(OBLIGATION_ROLE) {
        MineRisk storage m = _mines[mineId];
        if (!m.listed) revert UnknownMine(mineId);
        attributedObligations = attributedObligations - m.obligationOz + oz18;
        _weightedSum = _weightedSum - m.obligationOz * m.riskWeightBps + oz18 * m.riskWeightBps;
        m.obligationOz = oz18;
        emit MineObligationSet(mineId, oz18, attributedObligations, ref);
    }

    // ------------------------------------------------ off-chain soft assets

    /// @notice List or re-price an off-chain category, e.g. "FIAT_BANK",
    /// "COLLATERAL_POSTED", "TOPUP_RECEIVABLE", "MAKEWHOLE_RECEIVABLE".
    function setOffChainCategory(bytes32 category, uint16 haircutBps) external onlyRole(BOARD_ROLE) {
        if (category == 0) revert ZeroAddress();
        if (haircutBps > BPS) revert BadBps(haircutBps);
        OffChainAsset storage o = _offChain[category];
        if (!o.listed) {
            if (_offChainList.length >= MAX_ASSETS) revert TooMany();
            o.listed = true;
            _offChainList.push(category);
        }
        o.haircutBps = haircutBps;
        emit OffChainCategorySet(category, haircutBps);
    }

    function setMaxAttestationAge(uint64 maxAge) external onlyRole(DEFAULT_ADMIN_ROLE) {
        maxAttestationAge = maxAge;
        emit MaxAttestationAgeSet(maxAge);
    }

    /// @notice Attest a category's US$ value (1e18) with the document hash.
    function attestOffChain(bytes32 category, uint256 usd18, bytes32 ref) external onlyRole(ATTESTOR_ROLE) {
        OffChainAsset storage o = _offChain[category];
        if (!o.listed) revert UnknownVintage(category);
        o.usd18 = usd18;
        o.ref = ref;
        o.attestedAt = uint64(block.timestamp);
        emit OffChainAttested(category, usd18, ref, o.attestedAt);
    }

    function setDerivativeHaircut(uint16 haircutBps) external onlyRole(BOARD_ROLE) {
        if (haircutBps > BPS) revert BadBps(haircutBps);
        derivativeHaircutBps = haircutBps;
        emit DerivativeHaircutSet(haircutBps);
    }

    /// @notice Attest derivatives after collateral, per counterparty summed
    /// separately: gains (counterparties owing us) and losses (owed by us), so a
    /// gain with one counterparty never hides a loss with another. US$ 1e18.
    function attestDerivatives(uint256 gainsUsd18, uint256 lossesUsd18, bytes32 ref) external onlyRole(ATTESTOR_ROLE) {
        derivativesGainsUsd18 = gainsUsd18;
        derivativesLossesUsd18 = lossesUsd18;
        derivativesRef = ref;
        derivativesAt = uint64(block.timestamp);
        emit DerivativesAttested(gainsUsd18, lossesUsd18, ref, derivativesAt);
    }

    // ----------------------------------------------- collateral (banks, PBs)

    function setCounterparty(address counterparty, bool approved, string calldata label)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (counterparty == address(0)) revert ZeroAddress();
        approvedCounterparty[counterparty] = approved;
        emit CounterpartySet(counterparty, approved, label);
    }

    /// @notice Board decision: cap what a counterparty may hold of an asset
    /// (e.g. the market-making company's allocation of the soft first loss).
    function setCounterpartyLimit(address counterparty, address asset, uint256 limit) external onlyRole(BOARD_ROLE) {
        counterpartyLimit[counterparty][asset] = limit;
        emit CounterpartyLimitSet(counterparty, asset, limit);
    }

    /// @notice Deliver margin / collateral to an approved bank or prime broker
    /// from the soft first loss and excess. Allowed while holders are owed; the
    /// hard first loss is never delivered.
    function deliverCollateral(address asset, address counterparty, uint256 amount, bytes32 ref)
        external
        onlyRole(COLLATERAL_ROLE)
        nonReentrant
    {
        if (!approvedCounterparty[counterparty]) revert NotApprovedCounterparty(counterparty);
        _requireAsset(asset);
        _send(asset, counterparty, amount);
        uint256 hard = hardFirstLossRequired();
        uint256 gold = hardEligible();
        if (gold < hard) revert HardFirstLossBreached(gold, hard);
        uint256 posted = collateralPosted[counterparty][asset] += amount;
        uint256 cap = counterpartyLimit[counterparty][asset];
        if (posted > cap) revert CounterpartyLimitExceeded(counterparty, asset, posted, cap);
        emit CollateralDelivered(counterparty, asset, amount, posted, reserveValue(), ref);
    }

    /// @notice Record collateral a counterparty has returned to this contract.
    function recordCollateralReturn(address asset, address counterparty, uint256 amount, bytes32 ref)
        external
        onlyRole(COLLATERAL_ROLE)
    {
        uint256 posted = collateralPosted[counterparty][asset];
        if (amount == 0) revert ZeroAmount();
        if (amount > posted) revert ExceedsPosted(amount, posted);
        posted = collateralPosted[counterparty][asset] = posted - amount;
        emit CollateralReturned(counterparty, asset, amount, posted, reserveValue(), ref);
    }

    // ------------------------------------------------------ 3./4. miners

    /// @notice Reimburse miners once holders are whole: non-defaulting miners
    /// first, the defaulting miner last.
    function reimburseMiner(bytes32 vintageId, address asset, address to, uint256 amount, bool defaulting, bytes32 ref)
        external
        onlyRole(APPLIER_ROLE)
        nonReentrant
    {
        Vintage storage v = _requireVintage(vintageId);
        if (v.holderDeficit != 0) revert HoldersNotWhole(v.holderDeficit);
        uint256 oz = _goldOz(asset, amount);
        uint256 owedAfter;
        if (defaulting) {
            if (v.nonDefaultingOwed != 0) revert NonDefaultingStillOwed(vintageId, v.nonDefaultingOwed);
            if (oz > v.defaultingOwed) revert ExceedsOwed(oz, v.defaultingOwed);
            owedAfter = v.defaultingOwed -= oz;
        } else {
            if (oz > v.nonDefaultingOwed) revert ExceedsOwed(oz, v.nonDefaultingOwed);
            owedAfter = v.nonDefaultingOwed -= oz;
        }
        _send(asset, to, amount);
        emit MinerReimbursed(vintageId, asset, to, defaulting, amount, owedAfter, goldReserve(), ref);
    }

    // ----------------------------------------------------------------- views

    /// @notice Gold in the reserve, oz18 (EEAU and eligible gold tokens only).
    function goldReserve() public view returns (uint256 total) {
        uint256 n = _assetList.length;
        for (uint256 i; i < n; ++i) {
            address t = _assetList[i];
            Asset storage a = _assets[t];
            if (a.kind == Kind.Gold) total += IERC20(t).balanceOf(address(this)) * a.scale;
        }
    }

    /// @notice Stablecoins held, valued in oz18 at the XAU/USD price, after
    /// haircuts. Zero if the gold price is missing or stale.
    function stableReserveOz() public view returns (uint256 total) {
        uint256 usdPerOz = _price(xauUsdFeed);
        if (usdPerOz == 0) return 0;
        uint256 n = _assetList.length;
        for (uint256 i; i < n; ++i) {
            address t = _assetList[i];
            Asset storage a = _assets[t];
            if (a.kind != Kind.Stable) continue;
            uint256 usdPerToken = _price(IPriceFeed(a.usdFeed));
            if (usdPerToken == 0) continue;
            uint256 usd18 = Math.mulDiv(IERC20(t).balanceOf(address(this)) * a.scale, usdPerToken, 1e18);
            uint256 oz18 = Math.mulDiv(usd18, 1e18, usdPerOz);
            total += Math.mulDiv(oz18, BPS - a.haircutBps, BPS);
        }
    }

    /// @notice Attested off-chain soft assets in oz18, after haircuts; stale
    /// attestations and a missing gold price count as zero.
    function offChainReserveOz() public view returns (uint256 total) {
        uint256 usdPerOz = _price(xauUsdFeed);
        if (usdPerOz == 0) return 0;
        uint256 n = _offChainList.length;
        for (uint256 i; i < n; ++i) {
            OffChainAsset storage o = _offChain[_offChainList[i]];
            if (block.timestamp > uint256(o.attestedAt) + maxAttestationAge) continue;
            uint256 oz18 = Math.mulDiv(o.usd18, 1e18, usdPerOz);
            total += Math.mulDiv(oz18, BPS - o.haircutBps, BPS);
        }
    }

    /// @notice Net derivatives position in oz18 (signed). Positive counts at the
    /// haircut and only while fresh; negative counts in full even when stale,
    /// and a missing gold price blocks positive value only.
    function derivativesOz() public view returns (int256 total) {
        uint256 usdPerOz = _price(xauUsdFeed);
        uint256 losses = derivativesLossesUsd18;
        if (losses != 0) {
            // Liabilities always count, even when stale; with no price, cover is treated as exhausted.
            if (usdPerOz == 0) return type(int256).min / 2;
            total -= int256(Math.mulDiv(losses, 1e18, usdPerOz, Math.Rounding.Ceil));
        }
        uint256 gains = derivativesGainsUsd18;
        if (gains != 0 && usdPerOz != 0 && block.timestamp <= uint256(derivativesAt) + maxAttestationAge) {
            uint256 oz18 = Math.mulDiv(gains, 1e18, usdPerOz);
            total += int256(Math.mulDiv(oz18, BPS - derivativeHaircutBps, BPS));
        }
    }

    /// @notice Vintage tokens the Treasury holds (the 2% commission), oz18,
    /// at 100% of value unless the board sets a haircut (`setAssetHaircut`):
    /// soft first loss only, never hard (D21(e), D22).
    function vintageReserve() public view returns (uint256 total) {
        uint256 n = _assetList.length;
        for (uint256 i; i < n; ++i) {
            address t = _assetList[i];
            Asset storage a = _assets[t];
            if (a.kind == Kind.Vintage) {
                total += Math.mulDiv(IERC20(t).balanceOf(address(this)) * a.scale, BPS - a.haircutBps, BPS);
            }
        }
    }

    /// @notice Holdback tokens held in the active vintages' escrows, oz18 (D15).
    function holdbackReserve() public view returns (uint256 total) {
        uint256 n = _vintageList.length;
        for (uint256 i; i < n; ++i) {
            bytes32 id = _vintageList[i];
            Vintage storage v = _vintages[id];
            address e = holdbackEscrowOf[id];
            if (v.active && e != address(0)) total += IHoldbackLedger(e).totalHeld() * v.scale;
        }
    }

    /// @notice The hard and soft parts of the Holdback, oz18.
    function holdbackSplit() public view returns (uint256 hard, uint256 soft) {
        uint256 h = holdbackReserve();
        hard = Math.mulDiv(h, holdbackHardBps, BPS);
        soft = h - hard;
    }

    /// @notice What may count in the hard layer, oz18: gold plus the hard part of the Holdback.
    function hardEligible() public view returns (uint256) {
        (uint256 hard,) = holdbackSplit();
        return goldReserve() + hard;
    }

    /// @notice The whole reserve in oz18: gold, Holdbacks (D15), stablecoins,
    /// attested off-chain soft assets and net derivatives (a negative MTM is deducted in full).
    function reserveValue() public view returns (uint256) {
        int256 total = int256(
            goldReserve() + holdbackReserve() + vintageReserve() + stableReserveOz() + offChainReserveOz()
        ) + derivativesOz();
        return total > 0 ? uint256(total) : 0;
    }

    /// @notice What the soft first loss is made of, in oz18 (before capping at
    /// the soft requirement): gold above the hard layer, stablecoins, off-chain.
    function softComposition() external view returns (uint256 goldAboveHard, uint256 stableOz, uint256 offChainOz) {
        uint256 gold = hardEligible();
        uint256 hard = hardFirstLossRequired();
        goldAboveHard = gold > hard ? gold - hard : 0;
        stableOz = stableReserveOz();
        offChainOz = offChainReserveOz();
    }

    function offChainCategories() external view returns (bytes32[] memory) {
        return _offChainList;
    }

    function offChainAsset(bytes32 category) external view returns (OffChainAsset memory) {
        return _offChain[category];
    }

    /// @notice Vintage tokens held (e.g. issuance commissions), oz18. Not gold yet.
    function pendingReserve() public view returns (uint256 total) {
        uint256 n = _assetList.length;
        for (uint256 i; i < n; ++i) {
            address t = _assetList[i];
            Asset storage a = _assets[t];
            if (a.kind == Kind.Pending) total += IERC20(t).balanceOf(address(this)) * a.scale;
        }
    }

    /// @notice Outstanding delivery obligations, oz18: active vintages' supply
    /// on this chain plus attested supply on other chains.
    function outstandingObligations() public view returns (uint256 total) {
        uint256 n = _vintageList.length;
        for (uint256 i; i < n; ++i) {
            Vintage storage v = _vintages[_vintageList[i]];
            if (v.active) total += v.token.totalSupply() * v.scale + v.remoteSupply;
        }
    }

    /// @notice Reserve as a share of obligations, in basis points.
    function coverBps() public view returns (uint256) {
        uint256 o = outstandingObligations();
        return o == 0 ? type(uint256).max : Math.mulDiv(reserveValue(), BPS, o);
    }

    /// @notice Obligations not yet attributed to a mine (weighted 100%).
    function unattributedObligations() public view returns (uint256) {
        uint256 o = outstandingObligations();
        return o > attributedObligations ? o - attributedObligations : 0;
    }

    /// @notice Risk-weighted obligations, oz18 (like risk-weighted assets).
    function riskWeightedObligations() public view returns (uint256) {
        return (_weightedSum + unattributedObligations() * BPS) / BPS;
    }

    /// @notice First-loss requirement, oz18: base rate × risk-weighted obligations.
    function target() public view returns (uint256) {
        return Math.ceilDiv((_weightedSum + unattributedObligations() * BPS) * targetBps, uint256(BPS) * BPS);
    }

    /// @notice A mine's own requirement and its hard and soft parts, oz18.
    function mineRequirement(bytes32 mineId) public view returns (uint256 total, uint256 hard, uint256 soft) {
        MineRisk storage m = _mines[mineId];
        if (!m.listed) revert UnknownMine(mineId);
        total = Math.ceilDiv(m.obligationOz * m.riskWeightBps * targetBps, uint256(BPS) * BPS);
        hard = Math.ceilDiv(total * hardBps, BPS);
        soft = total - hard;
    }

    /// @notice Hard first loss required, oz18: gold only, never tokenised.
    function hardFirstLossRequired() public view returns (uint256) {
        return Math.ceilDiv(target() * hardBps, BPS);
    }

    /// @notice Soft first loss required, oz18: target − hard; may be held as
    /// gold or other collateral.
    function softFirstLossRequired() public view returns (uint256) {
        uint256 t = target();
        uint256 h = hardFirstLossRequired();
        return t > h ? t - h : 0;
    }

    /// @notice Hard first loss held: gold plus the hard part of the Holdback, up to the requirement.
    function hardFirstLossHeld() public view returns (uint256) {
        return Math.min(hardEligible(), hardFirstLossRequired());
    }

    /// @notice Soft first loss held: everything else in the reserve (gold above
    /// the hard layer plus stablecoins at a haircut), up to the requirement.
    function softFirstLossHeld() public view returns (uint256) {
        uint256 r = reserveValue();
        uint256 h = hardFirstLossHeld();
        return Math.min(r > h ? r - h : 0, softFirstLossRequired());
    }

    /// @notice Transparent split of the first-loss reserve, all in oz18.
    function firstLossSplit()
        external
        view
        returns (
            uint256 hardRequired,
            uint256 hardHeld,
            uint256 softRequired,
            uint256 softHeld,
            uint256 goldOz,
            uint256 stableOz,
            uint256 excessOz
        )
    {
        hardRequired = hardFirstLossRequired();
        hardHeld = hardFirstLossHeld();
        softRequired = softFirstLossRequired();
        softHeld = softFirstLossHeld();
        goldOz = goldReserve();
        stableOz = stableReserveOz();
        excessOz = excess();
    }

    /// @notice Reserve above the 12% target, oz18: free for any purpose.
    function excess() public view returns (uint256) {
        uint256 r = reserveValue();
        uint256 t = target();
        return r > t ? r - t : 0;
    }

    /// @notice Further obligations (oz18) the reserve can support at a 100%
    /// risk weight: (reserve − requirement) ÷ base rate.
    function issuanceHeadroom() public view returns (uint256) {
        return _headroomAt(BPS);
    }

    /// @notice Further obligations (oz18) a given mine could add at its own risk weight.
    function mineIssuanceHeadroom(bytes32 mineId) public view returns (uint256) {
        MineRisk storage m = _mines[mineId];
        if (!m.listed) revert UnknownMine(mineId);
        return _headroomAt(m.riskWeightBps);
    }

    /// @notice Reverts unless issuing `oz18` more at a 100% risk weight keeps the
    /// reserve at or above the requirement.
    function requireIssuanceCapacity(uint256 oz18) external view {
        uint256 h = issuanceHeadroom();
        if (oz18 > h) revert IssuanceCapacityExceeded(oz18, h);
    }

    /// @notice As above, for a mine at its own risk weight.
    function requireMineIssuanceCapacity(bytes32 mineId, uint256 oz18) external view {
        uint256 h = mineIssuanceHeadroom(mineId);
        if (oz18 > h) revert IssuanceCapacityExceeded(oz18, h);
    }

    function getMineRisk(bytes32 mineId) external view returns (MineRisk memory) {
        return _mines[mineId];
    }

    function mines() external view returns (bytes32[] memory) {
        return _mineList;
    }

    function getVintage(bytes32 vintageId) external view returns (Vintage memory) {
        return _vintages[vintageId];
    }

    function vintages() external view returns (bytes32[] memory) {
        return _vintageList;
    }

    function assets() external view returns (address[] memory) {
        return _assetList;
    }

    function assetInfo(address token) external view returns (Asset memory) {
        return _assets[token];
    }

    // -------------------------------------------------------------- internal

    function _setPolicy(uint16 targetBps_, uint16 hardBps_) private {
        if (targetBps_ > BPS) revert BadBps(targetBps_);
        if (hardBps_ > BPS) revert BadBps(hardBps_);
        targetBps = targetBps_;
        hardBps = hardBps_;
        emit PolicySet(targetBps_, hardBps_);
    }

    function _headroomAt(uint256 riskWeightBps) private view returns (uint256) {
        if (targetBps == 0) return type(uint256).max;
        uint256 r = reserveValue();
        uint256 t = target();
        return r > t ? Math.mulDiv(r - t, uint256(BPS) * BPS, uint256(targetBps) * riskWeightBps) : 0;
    }

    /// @dev Price scaled to 1e18; zero if missing, non-positive or stale.
    function _price(IPriceFeed feed) private view returns (uint256) {
        if (address(feed) == address(0)) return 0;
        (, int256 answer,, uint256 updatedAt,) = feed.latestRoundData();
        if (answer <= 0 || block.timestamp > updatedAt + maxPriceAge) return 0;
        return uint256(answer) * 10 ** (18 - feed.decimals());
    }

    function _scale(address token) private view returns (uint256) {
        uint8 d = IERC20Metadata(token).decimals();
        if (d > 18) revert BadDecimals(token, d);
        return 10 ** (18 - d);
    }

    function _goldOz(address asset, uint256 amount) private view returns (uint256) {
        if (amount == 0) revert ZeroAmount();
        Asset storage a = _requireAsset(asset);
        if (a.kind != Kind.Gold) revert NotGold(asset);
        return amount * a.scale;
    }

    function _send(address asset, address to, uint256 amount) private {
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        IERC20(asset).safeTransfer(to, amount);
    }

    function _requireAsset(address token) private view returns (Asset storage a) {
        a = _assets[token];
        if (!a.listed) revert UnknownAsset(token);
    }

    function _requireVintage(bytes32 vintageId) private view returns (Vintage storage v) {
        v = _vintages[vintageId];
        if (!v.listed) revert UnknownVintage(vintageId);
    }

    /// @notice The guardian's instant revoke of `role` from `account` (never DEFAULT_ADMIN_ROLE or UPGRADER_ROLE).
    /// Granting is not the guardian's: it goes through the timelock.
    function guardianRevoke(bytes32 role, address account) external onlyRole(GUARDIAN_ROLE) {
        if (role == DEFAULT_ADMIN_ROLE || role == UPGRADER_ROLE) revert GuardianCannotRevoke(role);
        _revokeRole(role, account);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    uint256[26] private __gap;
}
