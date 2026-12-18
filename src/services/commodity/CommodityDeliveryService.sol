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

import {IERC3643Token} from "../../interfaces/IERC3643.sol";
import {HoldbackEscrow} from "../../HoldbackEscrow.sol";
import {DeliveryAgreementRegistry} from "../../DeliveryAgreementRegistry.sol";
import {DocumentRegistry} from "../../DocumentRegistry.sol";
import {IEigenService, ServiceKind, ObligationKind} from "../IEigenService.sol";
import {ICommoditySeries, IMutualPoolView, Stage} from "./ICommoditySeries.sol";
import {
    Terms,
    Series,
    Position,
    Claim,
    Election,
    DefaultReason,
    FmCause,
    RollRound,
    VaultReceipt,
    VaultQuorum,
    ForceProposal
} from "./CommodityTypes.sol";
import {HolderLedger} from "./HolderLedger.sol";
import {LateDelivery} from "./LateDelivery.sol";
import {Issuance} from "./Issuance.sol";
import {VaultRoll} from "./VaultRoll.sol";
import {SeriesConfig} from "./SeriesConfig.sol";

interface IServiceRegistryView {
    function isAttached(uint256 tokenId, address service) external view returns (bool);
    function crossDefaulted(uint256 tokenId, address service) external view returns (bool);
}

interface IEarthGate {
    function isVerified(uint256 tokenId) external view returns (bool);
}

interface ITreasuryHooks {
    function requireIssuanceCapacity(uint256 oz18) external view;
    function receiveCommission(bytes32 vintageId, address asset, address from, uint256 amount, uint8 kind, bytes32 ref)
        external;
}

/// @title CommodityDeliveryService
/// @notice The generic metal delivery service (D19): one deployment per metal,
/// parameterised by commodity and unit. EigenGold is the gold instance; silver,
/// platinum, palladium and copper are more instances of the same code. Each
/// instance runs one **series** per vintage year (its own ERC-3643 token,
/// HoldbackEscrow and settlement asset), keyed by the mine's EigenEarth NFT
/// token ID. One mine can hold a gold and a copper agreement at once.
///
/// Life cycle of a series (LEGAL_COVERAGE.md §1, D1–D5):
///   issue (on signing: 90% miner, 10% Holdback, 2% commission out of the
///   miner's share, D2/D15) → deliver (refiner credits, D1) → grace to the
///   cut-off (D5) → make-whole at LBMA PM × 1.05 or roll at 110% → settlement
///   by the MutualPool (D3 loss order across metals, D19) → Top-Ups by 31 Dec →
///   recoveries (D4, investors first).
///
/// D24 (3 Nov 2026): once metal is delivered AND the vault confirms receipt by a
/// signed EIP-712 receipt, every eligible holder's tokens roll pro rata, 1:1 less
/// the burn commission, into the settlement asset (VaultRoll.sol). Otherwise
/// tokenholders are never burned (D3). At settlement they keep their tokens;
/// each converts its own tokens to the settlement asset (EEAU for gold) at the
/// recovery index `holderGold / tokensOutstanding` (≤ 1) and keeps a
/// non-transferable **recovery claim** for the rest, paid as Top-Ups and
/// recoveries raise the index. That claim is the recovery token (EEAUyyyy-R)
/// held as a ledger: no snapshot of holders is needed.
///
/// Units: token base units throughout (`one = 10 ** token.decimals()`);
/// obligations reported to other contracts in 1e18. Never hard-coded decimals.
contract CommodityDeliveryService is
    Initializable,
    AccessControlUpgradeable,
    UUPSUpgradeable,
    ReentrancyGuardTransient,
    IEigenService,
    ICommoditySeries
{
    using SafeERC20 for IERC20;

    bytes32 public constant ADMISSION_ROLE = keccak256("ADMISSION_ROLE"); // credit committee
    bytes32 public constant ISSUER_ROLE = keccak256("ISSUER_ROLE");
    bytes32 public constant ATTESTOR_ROLE = keccak256("ATTESTOR_ROLE"); // refiner credit attestor
    bytes32 public constant OPERATOR_ROLE = keccak256("OPERATOR_ROLE"); // FM, rolls, defaults
    bytes32 public constant TREASURY_ROLE = keccak256("TREASURY_ROLE"); // cash receipts, gold purchases
    bytes32 public constant PRICE_ROLE = keccak256("PRICE_ROLE"); // attested fixings (no oracle yet)
    bytes32 public constant RECONCILER_ROLE = keccak256("RECONCILER_ROLE"); // other-chain supply
    bytes32 public constant POOL_ROLE = keccak256("POOL_ROLE"); // the MutualPool
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    bytes32 public constant ROLL_OPERATOR_ROLE = keccak256("ROLL_OPERATOR_ROLE"); // maker/checker force-finish

    uint16 public constant BPS = 10_000;
    uint256 public constant MAX_MINES = 100;

    IServiceRegistryView public registry;
    IEarthGate public earth;
    DeliveryAgreementRegistry public agreements;
    DocumentRegistry public documents; // optional
    ITreasuryHooks public treasury; // optional
    IMutualPoolView public pool;
    bytes32 public commodity;
    bytes32 public unitCode;
    uint256 public refPriceUsd18; // US$ per whole unit × 1e18, for `exposure`
    bool public checkTreasuryCapacity;

    mapping(uint16 year => Series) private _series;
    uint16[] private _years;
    mapping(uint16 year => mapping(uint256 tokenId => Position)) private _pos;
    mapping(uint16 year => uint256[]) private _mines;
    mapping(uint16 year => mapping(uint256 tokenId => uint256)) public rollCredit; // extra cap from rolls
    mapping(uint256 tokenId => bool) public attached;
    mapping(uint256 tokenId => bool) public barred; // unpaid Top-Up: no new vintage (DL 5.5(b))
    mapping(bytes32 lotId => bool) public lotUsed;
    mapping(bytes32 currency => mapping(uint256 day => uint256)) public fixing; // per whole unit, 1e18
    mapping(uint16 year => mapping(address holder => Claim)) private _claims;
    // D24 automatic roll (VaultRoll.sol)
    mapping(address signer => bool) private _vaultSignerUnused; // retired 18 Nov 2026: signers live in the VaultLedger
    mapping(bytes32 lotKey => uint256) private _lotCounted; // metal a refiner credit counted, per (year, mine, lot)
    mapping(bytes32 lotKey => uint256) private _lotVaulted; // of which the vault has confirmed
    mapping(bytes32 digest => bool) private _receiptUsed;
    mapping(address holder => bool) private _rollExcluded;
    address[] private _rollExcludedList;
    mapping(uint16 year => mapping(address holder => uint64)) private _rolledIn;
    mapping(uint16 year => mapping(address holder => uint256)) private _rollClaim;
    mapping(uint16 year => mapping(address holder => uint256)) private _rollHeld;
    // D24 as amended 18 Nov 2026: k-of-m vault signatures and maker/checker force-finish
    VaultQuorum private _vaultQuorum;
    mapping(uint16 year => ForceProposal) private _forceProposal;

    event SeriesListed(
        uint16 indexed year, bytes32 indexed seriesId, address token, address escrow, address asset, Terms terms
    );
    event MineAdmitted(
        uint16 indexed year,
        uint256 indexed tokenId,
        bytes32 agreementId,
        address wallet,
        uint256 cap,
        bytes32 letterDocId
    );
    event LateOptionElected(uint16 indexed year, uint256 indexed tokenId, Election election);
    event FixingSet(bytes32 indexed currency, uint256 indexed day, uint256 price, bytes32 ref);
    event GoldPurchased(
        uint16 indexed year, uint256 oz, bytes32 currency, uint256 cost, uint256 cashPendingAfter, bytes32 docId
    );
    event RollProceeds(uint16 indexed year, uint256 oz, uint256 rollPendingAfter, bytes32 docId);
    event DefaultCleared(uint16 indexed year, uint256 indexed tokenId, DefaultReason reason, bytes32 docId);
    event RemoteSupplyAttested(uint16 indexed year, uint256 supply, bytes32 ref);
    event RemoteIssuedAttested(uint16 indexed year, uint256 indexed tokenId, uint256 issued, bytes32 ref);
    event HoldersAdjusted(
        uint16 indexed year,
        int256 holderGoldDelta,
        int256 cashDelta,
        uint256 holderGoldAfter,
        uint256 cashAfter,
        bytes32 ref
    );
    event StageChanged(uint16 indexed year, Stage from, Stage to);
    event BarSet(uint256 indexed tokenId, bool barred);
    event TreasuryVintageSet(uint16 indexed year, bytes32 vintageId);
    event ExcessTransferred(
        uint16 indexed year, uint256 oz, uint256 pendingAfter, uint256 transferredAfter, bytes32 docId
    );
    event ConfigSet(address pool, address treasury, address documents, bool checkCapacity, uint256 refPriceUsd18);

    error ZeroAddress();
    error ZeroAmount();
    error BadTerms();
    error UnknownSeries(uint16 year);
    error WrongStage(uint16 year, Stage stage);
    error NotAttachedHere(uint256 tokenId);
    error NotVerified(uint256 tokenId);
    error NoAgreement(uint256 tokenId);
    error NotAdmitted(uint256 tokenId);
    error Barred(uint256 tokenId);
    error InDefault(uint256 tokenId);
    error CapExceeded(uint256 requested, uint256 room);
    error TooLate();
    error TooEarly();
    error LotUsed(bytes32 lotId);
    error InvalidDocument(bytes32 docId);
    error FmCapExceeded(uint16 total, uint16 cap);
    error NoFixing(bytes32 currency);
    error Underpaid(uint256 paid, uint256 required);
    error ExceedsOutstanding(uint256 amount, uint256 outstanding);
    error NotAllowed();
    error Sanctioned(uint256 tokenId);
    error BadIndex();
    error OnlyRegistry();
    error TooMany();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(
        address admin,
        bytes32 commodity_,
        bytes32 unit_,
        address registry_,
        address earth_,
        address agreements_
    ) external initializer {
        if (admin == address(0) || registry_ == address(0) || earth_ == address(0) || agreements_ == address(0)) {
            revert ZeroAddress();
        }
        if (commodity_ == 0 || unit_ == 0) revert BadTerms();
        __AccessControl_init();
        commodity = commodity_;
        unitCode = unit_;
        registry = IServiceRegistryView(registry_);
        earth = IEarthGate(earth_);
        agreements = DeliveryAgreementRegistry(agreements_);
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
    }

    // ================================================================ admin

    function setConfig(address pool_, address treasury_, address documents_, bool checkCapacity, uint256 refPrice)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        pool = IMutualPoolView(pool_);
        treasury = ITreasuryHooks(treasury_);
        documents = DocumentRegistry(documents_);
        checkTreasuryCapacity = checkCapacity;
        refPriceUsd18 = refPrice;
        emit ConfigSet(pool_, treasury_, documents_, checkCapacity, refPrice);
    }

    /// @notice List a vintage series. Terms are fixed here for good.
    function listSeries(
        uint16 year,
        address token,
        address escrow,
        address asset,
        bytes32 treasuryVintageId,
        Terms calldata t
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        SeriesConfig.list(_series[year], _years, commodity, year, token, escrow, asset, treasuryVintageId, t);
    }

    /// @notice Link the series to its Treasury vintage (commission and settlement
    /// reports), while the series is open.
    function setTreasuryVintageId(uint16 year, bytes32 vintageId) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _requireStage(year, Stage.Open).treasuryVintageId = vintageId;
        emit TreasuryVintageSet(year, vintageId);
    }

    /// @notice D21(f): excess and royalty surplus moved to the Treasury's metal
    /// account (attested by the refiner or vault statement `docId`).
    function transferExcessToTreasury(uint16 year, uint256 oz, bytes32 docId) external onlyRole(TREASURY_ROLE) {
        Series storage s = _requireSeries(year);
        if (oz == 0 || oz > s.excessForTreasury) revert ExceedsOutstanding(oz, s.excessForTreasury);
        s.excessForTreasury -= oz;
        s.excessTransferred += oz;
        emit ExcessTransferred(year, oz, s.excessForTreasury, s.excessTransferred, docId);
    }

    function setRefPrice(uint256 usd18) external onlyRole(PRICE_ROLE) {
        refPriceUsd18 = usd18;
        emit ConfigSet(address(pool), address(treasury), address(documents), checkTreasuryCapacity, usd18);
    }

    /// @notice Attested fixing (e.g. LBMA Gold Price PM) for a UTC day, per
    /// whole unit, 1e18. Stand-in for the planned PriceFixingRegistry.
    function setFixing(bytes32 currency, uint256 day, uint256 price, bytes32 ref) external onlyRole(PRICE_ROLE) {
        if (price == 0) revert ZeroAmount();
        fixing[currency][day] = price;
        emit FixingSet(currency, day, price, ref);
    }

    /// @notice D12: supply of this series bridged to the other chain (from reconciliation).
    function attestRemoteSupply(uint16 year, uint256 supply, bytes32 ref) external onlyRole(RECONCILER_ROLE) {
        _requireSeries(year).remoteSupply = supply;
        emit RemoteSupplyAttested(year, supply, ref);
    }

    /// @notice D12: tokens issued for a mine by a twin service on another chain,
    /// so one cap covers both chains.
    function attestRemoteIssued(uint16 year, uint256 tokenId, uint256 issued, bytes32 ref)
        external
        onlyRole(RECONCILER_ROLE)
    {
        _requireSeries(year);
        Position storage p = _pos[year][tokenId];
        if (p.issued + issued > capOf(year, tokenId)) revert CapExceeded(issued, capOf(year, tokenId) - p.issued);
        p.remoteIssued = issued;
        emit RemoteIssuedAttested(year, tokenId, issued, ref);
    }

    // ===================================================== admission, issue

    function admit(uint16 year, uint256 tokenId, address wallet, bytes32 letterDocId)
        external
        onlyRole(ADMISSION_ROLE)
    {
        _requireStage(year, Stage.Open);
        if (wallet == address(0)) revert ZeroAddress();
        if (!attached[tokenId] || !registry.isAttached(tokenId, address(this))) revert NotAttachedHere(tokenId);
        if (!earth.isVerified(tokenId)) revert NotVerified(tokenId);
        if (barred[tokenId]) revert Barred(tokenId);
        _requireValidDoc(letterDocId);
        bytes32 agreementId = agreements.agreementOf(bytes32(tokenId), commodity);
        if (agreementId == 0) revert NoAgreement(tokenId);
        Position storage p = _pos[year][tokenId];
        if (!p.admitted) {
            if (_mines[year].length >= MAX_MINES) revert TooMany();
            _mines[year].push(tokenId);
        }
        p.admitted = true;
        p.wallet = wallet;
        p.agreementId = agreementId;
        emit MineAdmitted(year, tokenId, agreementId, wallet, capOf(year, tokenId), letterDocId);
    }

    /// @notice Mint `amount` against the mine's agreement on signing (D2).
    function issue(uint16 year, uint256 tokenId, uint256 amount, bytes32 ref) external onlyRole(ISSUER_ROLE) {
        Series storage s = _requireStage(year, Stage.Open);
        if (s.round.active) revert VaultRoll.RoundActive(year); // the round's fraction is fixed on its supply
        Position storage p = _pos[year][tokenId];
        if (barred[tokenId]) revert Barred(tokenId);
        if (p.defaults != 0 || registry.crossDefaulted(tokenId, address(this))) revert InDefault(tokenId);
        Issuance.issue(s, p, address(treasury), checkTreasuryCapacity, year, tokenId, amount, capOf(year, tokenId), ref);
    }

    // ============================================================= delivery

    /// @notice A refiner credit (D1 "Delivered"). The credit date governs, not
    /// block time (R-10). Credits after the cut-off are still taken until
    /// settlement (late gold in place of cash); after settlement Top-Up and
    /// recovery gold goes through the MutualPool.
    function recordDelivery(
        uint16 year,
        uint256 tokenId,
        bytes32 lotId,
        uint256 amount,
        uint64 creditDate,
        bytes32 docId
    ) external onlyRole(ATTESTOR_ROLE) {
        if (lotUsed[lotId] || lotId == 0) revert LotUsed(lotId);
        _requireValidDoc(docId);
        lotUsed[lotId] = true;
        // What the credit counts against the obligation is what the vault may later confirm (D24).
        _lotCounted[VaultRoll.lotKey(year, tokenId, lotId)] = Math.min(amount, outstandingOf(year, tokenId));
        Issuance.recordDelivery(
            _requireStage(year, Stage.Open),
            _pos[year][tokenId],
            address(agreements),
            year,
            tokenId,
            lotId,
            amount,
            creditDate,
            docId
        );
    }

    // =================================================== D24 automatic roll

    /// @notice Submit the vault's signed receipt (anyone may: keeper, vault, us).
    /// @param signers Distinct registered vault signers, strictly ascending by address (k of m).
    /// @param sigs Their EIP-712 signatures over the receipt, in the same order.
    function confirmVaultReceipt(VaultReceipt calldata r, address[] calldata signers, bytes[] calldata sigs)
        external
        nonReentrant
    {
        VaultRoll.confirm(
            _requireSeries(r.vintage),
            _vaultQuorum,
            _lotCounted,
            _lotVaulted,
            _receiptUsed,
            _rollExcluded,
            _rollExcludedList,
            commodity,
            r,
            signers,
            sigs
        );
    }

    function rollHolders(uint16 year, address[] calldata holders) external nonReentrant {
        VaultRoll.rollBatch(
            _requireSeries(year),
            _rolledIn[year],
            _rollExcluded,
            _rollExcludedList,
            _rollClaim[year],
            _rollHeld[year],
            year,
            holders
        );
    }

    /// @notice Finish a complete round (anyone). An incomplete round needs two roll operators.
    function finishRoll(uint16 year, bytes32 ref) external {
        VaultRoll.finish(_requireSeries(year), year, ref);
    }

    /// @notice Maker: propose forcing the current incomplete round (needs a different approver).
    function proposeForceFinish(uint16 year, bytes32 ref) external onlyRole(ROLL_OPERATOR_ROLE) returns (bytes32) {
        return VaultRoll.proposeForce(_requireSeries(year), _forceProposal[year], year, ref, msg.sender);
    }

    /// @notice Checker: a different roll operator approves within 24 hours, and the round is forced.
    function approveForceFinish(uint16 year, bytes32 id) external onlyRole(ROLL_OPERATOR_ROLE) {
        VaultRoll.approveForce(_requireSeries(year), _forceProposal[year], year, id, msg.sender);
    }

    /// @notice The VaultLedger: the one vault-signer registry, EIP-712 domain, lot book and threshold.
    /// Signature kept for callers (DeployStack): signers and k are read from the ledger itself, so
    /// the first two values are 0 here.
    function vaultQuorum() external view returns (uint32 signers, uint256 threshold, address ledger) {
        return (0, 0, _vaultQuorum.ledger);
    }

    /// @notice The open force-finish proposal for a vintage, if any.
    function forceProposal(uint16 year) external view returns (ForceProposal memory) {
        return _forceProposal[year];
    }

    function claimRoll(uint16 year) external nonReentrant {
        VaultRoll.claim(_requireSeries(year), _rollClaim[year], year);
    }

    /// @notice Release a frozen holder's roll proceeds (to it, or as enforcement directs).
    function releaseHeldRoll(uint16 year, address holder, address to, bytes32 docId)
        external
        onlyRole(OPERATOR_ROLE)
        nonReentrant
    {
        VaultRoll.releaseHeld(_requireSeries(year), _rollHeld[year], year, holder, to, docId);
    }

    /// @notice what 1: excluded from rolls (e.g. a pool) · 2: the series' minter (unused for receipts) ·
    /// 3: the VaultLedger, the one vault-signer registry (required before any receipt). what 0 (vault
    /// signer) is retired: signers and k live in the VaultLedger.
    function setRollConfig(uint8 what, address who, bool on, uint16 year) external onlyRole(DEFAULT_ADMIN_ROLE) {
        VaultRoll.configure(_series[year], _vaultQuorum, _rollExcluded, _rollExcludedList, what, who, on, year);
    }

    // ======================================================= force majeure

    /// @notice Accept a force majeure claim: extends this mine's own cut-off by
    /// `days_`, capped at 90 days per vintage (D5). It never delays settlement
    /// (D21(d)); see LateDelivery.acceptForceMajeure.
    function acceptForceMajeure(uint16 year, uint256 tokenId, FmCause cause, uint16 days_, bytes32 docId)
        external
        onlyRole(OPERATOR_ROLE)
    {
        LateDelivery.acceptForceMajeure(
            _requireStage(year, Stage.Open), _pos[year][tokenId], address(documents), year, tokenId, cause, days_, docId
        );
    }

    // =========================================== late delivery (D5): cash or roll

    function elect(uint16 year, uint256 tokenId, Election e) external {
        _requireStage(year, Stage.Open);
        Position storage p = _pos[year][tokenId];
        if (msg.sender != p.wallet && !hasRole(OPERATOR_ROLE, msg.sender)) revert NotAllowed();
        p.election = e;
        emit LateOptionElected(year, tokenId, e);
    }

    /// @notice Cash make-whole received (wire or stablecoin; the money is off
    /// chain or with the Treasury): ounces × fixing on the cut-off × 1.05.
    function recordMakeWhole(uint16 year, uint256 tokenId, uint256 oz, uint256 amount, bytes32 currency, bytes32 docId)
        external
        onlyRole(TREASURY_ROLE)
    {
        LateDelivery.recordMakeWhole(
            _requireStage(year, Stage.Open),
            _pos[year][tokenId],
            fixing[currency],
            year,
            tokenId,
            oz,
            amount,
            currency,
            docId
        );
    }

    /// @notice Cash turned into metal for this series' holders (G8: the 5%
    /// premium and any price move stay with the series).
    function recordGoldPurchase(uint16 year, uint256 oz, bytes32 currency, uint256 cost, bytes32 docId)
        external
        onlyRole(TREASURY_ROLE)
    {
        Series storage s = _requireSeries(year);
        if (oz == 0 || oz > s.cashPending) revert ExceedsOutstanding(oz, s.cashPending);
        s.cashPending -= oz;
        _creditHolders(s, oz);
        emit GoldPurchased(year, oz, currency, cost, s.cashPending, docId);
    }

    /// @notice Roll with the Issuer's consent: the mine owes `oz × 110%` in
    /// `toYear` (added to its cap there). this series' holders are owed the
    /// rolled ounces until {recordRollProceeds}.
    function approveRoll(uint16 year, uint256 tokenId, uint256 oz, uint16 toYear, bytes32 docId)
        external
        onlyRole(OPERATOR_ROLE)
    {
        LateDelivery.approveRoll(
            _requireStage(year, Stage.Open),
            _pos[year][tokenId],
            rollCredit[toYear],
            address(documents),
            year,
            tokenId,
            oz,
            toYear,
            docId
        );
    }

    function recordRollProceeds(uint16 year, uint256 oz, bytes32 docId) external onlyRole(OPERATOR_ROLE) {
        Series storage s = _requireSeries(year);
        if (oz == 0 || oz > s.rollPending) revert ExceedsOutstanding(oz, s.rollPending);
        s.rollPending -= oz;
        _creditHolders(s, oz);
        emit RollProceeds(year, oz, s.rollPending, docId);
    }

    // ============================================================= defaults

    /// @notice Record one of the four defaults (D5). UnpaidMakeWhole is
    /// permissionless once the make-whole date passes with ounces unpaid;
    /// Misreporting needs an Invalid document of this mine. Status only: no
    /// cancellation, burn or freeze is keyed to it (ipso facto, R-38).
    function markDefault(uint16 year, uint256 tokenId, DefaultReason reason, bytes32 docId) external {
        LateDelivery.markDefault(
            _requireSeries(year),
            _pos[year][tokenId],
            address(documents),
            hasRole(OPERATOR_ROLE, msg.sender),
            tokenId,
            reason,
            docId
        );
    }

    /// @notice Clear a default status (e.g. sanctions lifted), with evidence.
    function clearDefault(uint16 year, uint256 tokenId, DefaultReason reason, bytes32 docId)
        external
        onlyRole(OPERATOR_ROLE)
    {
        _pos[year][tokenId].defaults &= ~uint8(1 << uint8(reason));
        emit DefaultCleared(year, tokenId, reason, docId);
    }

    // ===================================================== Holdback release

    /// @notice Release a mine's remaining Holdback to its wallet (DL 4.3). Before
    /// the Top-Ups close, only the part above its Top-Up still due (DL 5.5(a)).
    /// Never to a sanctioned mine.
    function releaseHoldback(uint16 year, uint256 tokenId, uint256 amount) external {
        Series storage s = _requireSeries(year);
        if (s.stage == Stage.Open) revert WrongStage(year, s.stage);
        Position storage p = _pos[year][tokenId];
        if (msg.sender != p.wallet && !hasRole(OPERATOR_ROLE, msg.sender)) revert NotAllowed();
        _requireNotSanctioned(p, tokenId);
        uint256 bal = s.escrow.holdbackOf(bytes32(tokenId)).balance;
        uint256 locked =
            s.stage == Stage.Settled ? Math.min(bal, pool.topUpOutstanding(address(this), year, tokenId)) : 0;
        if (amount == 0 || amount > bal - locked) revert ExceedsOutstanding(amount, bal - locked);
        s.escrow.release(bytes32(tokenId), p.wallet, amount);
    }

    // ===================================================== holders (conversion)

    /// @notice Settlement asset (e.g. EEAU minted against allocated bars) paid in.
    function fund(uint16 year, uint256 amount) external nonReentrant {
        HolderLedger.fund(_requireSeries(year), year, amount);
    }

    /// @notice Convert your own vintage tokens at the recovery index; the rest
    /// of their value stays as your recovery claim.
    function convert(uint16 year, uint256 amount) external nonReentrant {
        HolderLedger.convert(_requireSeries(year), _claims[year], year, amount);
    }

    /// @notice Collect what Top-Ups and recoveries have added to your claim.
    function claimRecovery(uint16 year) external nonReentrant {
        HolderLedger.claimRecovery(_requireSeries(year), _claims[year], year);
    }

    /// @notice Burn commission collected in the settlement asset, to the Treasury.
    function sweepCommission(uint16 year, address to) external onlyRole(DEFAULT_ADMIN_ROLE) nonReentrant {
        bool toTreasury = address(treasury) != address(0) && to == address(treasury);
        HolderLedger.sweepCommission(_requireSeries(year), year, to, toTreasury);
    }

    // ======================================================== MutualPool hooks

    function poolSettle(uint16 year, uint256[] calldata tokenIds, uint256[] calldata shortfalls, bytes32 ref)
        external
        onlyRole(POOL_ROLE)
    {
        Series storage s = _requireStage(year, Stage.Open);
        if (s.round.active) revert VaultRoll.RoundActive(year);
        for (uint256 i; i < tokenIds.length; ++i) {
            _pos[year][tokenIds[i]].shortfall = shortfalls[i];
            if (shortfalls[i] > 0) emit ShortfallRecorded(tokenIds[i], s.seriesId, shortfalls[i], ref);
        }
        _setStage(year, s, Stage.Settled);
    }

    function poolAdjust(uint16 year, int256 holderGoldDelta, int256 cashDelta, bytes32 ref)
        external
        onlyRole(POOL_ROLE)
    {
        SeriesConfig.adjust(_requireSeries(year), year, holderGoldDelta, cashDelta, ref);
    }

    function poolPay(uint16 year, address to, uint256 units, bytes32 ref) external onlyRole(POOL_ROLE) nonReentrant {
        HolderLedger.poolPay(_requireSeries(year), year, to, units, ref);
    }

    function poolStage(uint16 year, Stage stage) external onlyRole(POOL_ROLE) {
        Series storage s = _requireSeries(year);
        if (uint8(stage) != uint8(s.stage) + 1) revert WrongStage(year, s.stage);
        _setStage(year, s, stage);
    }

    function poolBar(uint256 tokenId, bool barred_) external onlyRole(POOL_ROLE) {
        barred[tokenId] = barred_;
        emit BarSet(tokenId, barred_);
    }

    function poolRecovered(uint16 year, uint256 tokenId, uint256 units, bytes32 ref) external onlyRole(POOL_ROLE) {
        emit Recovered(tokenId, _requireSeries(year).seriesId, units, ref);
    }

    // ========================================================= IEigenService

    function serviceKind() external pure returns (ServiceKind) {
        return ServiceKind.Commodity;
    }

    function obligationKind() external pure returns (ObligationKind) {
        return ObligationKind.Metal;
    }

    function obligationAsset() external view returns (bytes32, bytes32, uint8) {
        return (commodity, unitCode, 18);
    }

    /// @notice Before settlement: metal still to deliver; after: Top-Up still
    /// due plus Holdback still held (both block detaching). 1e18 units.
    function obligationsOutstanding(uint256 tokenId) public view returns (uint256 total) {
        for (uint256 i; i < _years.length; ++i) {
            uint16 y = _years[i];
            Series storage s = _series[y];
            if (!_pos[y][tokenId].admitted) continue;
            uint256 units;
            if (s.stage == Stage.Open) {
                units = outstandingOf(y, tokenId);
            } else {
                units = s.escrow.holdbackOf(bytes32(tokenId)).balance;
                if (address(pool) != address(0)) units += pool.topUpOutstanding(address(this), y, tokenId);
            }
            total += Math.mulDiv(units, 1e18, s.one);
        }
    }

    function exposure(uint256 tokenId) external view returns (uint256) {
        return Math.mulDiv(obligationsOutstanding(tokenId), refPriceUsd18, 1e18);
    }

    function inDefault(uint256 tokenId) external view returns (bool) {
        for (uint256 i; i < _years.length; ++i) {
            if (_pos[_years[i]][tokenId].defaults != 0) return true;
        }
        return false;
    }

    function onAttach(uint256 tokenId) external {
        if (msg.sender != address(registry)) revert OnlyRegistry();
        attached[tokenId] = true;
        emit ServiceAttached(tokenId);
    }

    function onDetach(uint256 tokenId) external {
        if (msg.sender != address(registry)) revert OnlyRegistry();
        attached[tokenId] = false;
        emit ServiceDetached(tokenId);
    }

    // ================================================================ views

    /// @notice Issuance cap: the agreement's obligation for the vintage (1e18,
    /// scaled to token units) plus ounces rolled in from an earlier vintage.
    function capOf(uint16 year, uint256 tokenId) public view returns (uint256) {
        Position storage p = _pos[year][tokenId];
        uint256 cap18 = p.agreementId == 0 ? 0 : agreements.issuanceCap(p.agreementId, year);
        return Math.mulDiv(cap18, _series[year].one, 1e18) + rollCredit[year][tokenId];
    }

    /// @notice Metal still owed: issued − delivered − made whole − rolled.
    function outstandingOf(uint16 year, uint256 tokenId) public view returns (uint256) {
        return LateDelivery.outstanding(_pos[year][tokenId]);
    }

    /// @notice Claims on the series' metal: supply on every chain plus tokens
    /// already converted (their claims live on).
    function tokensOutstanding(uint16 year) public view returns (uint256) {
        Series storage s = _series[year];
        return s.token.totalSupply() + s.remoteSupply + s.converted;
    }

    /// @notice Recovery index × 1e18 (≤ 1e18): metal per token for holders.
    function recoveryIndex(uint16 year) external view returns (uint256) {
        uint256 t = tokensOutstanding(year);
        return t == 0 ? 0 : Math.mulDiv(_series[year].holderGold, 1e18, t);
    }

    function claimable(uint16 year, address holder) external view returns (uint256) {
        return HolderLedger.claimable(_series[year], _claims[year][holder]);
    }

    function claimOf(uint16 year, address holder) external view returns (Claim memory) {
        return _claims[year][holder];
    }

    /// @notice Phase from the clock and the stage: 0 Open, 1 Grace, 2 make-whole
    /// window, 3 Settled (Top-Up window), 4 Top-Ups closed, 5 Closed.
    function phase(uint16 year) external view returns (uint8) {
        Series storage s = _series[year];
        if (s.stage != Stage.Open) return uint8(s.stage) + 2;
        if (block.timestamp <= s.terms.deliveryDate) return 0;
        if (block.timestamp <= s.terms.graceEnd) return 1;
        return 2;
    }

    function fixingAt(bytes32 currency, uint256 timestamp) public view returns (uint256) {
        return LateDelivery.fixingAt(fixing[currency], currency, timestamp);
    }

    function seriesView(uint16 year) external view returns (SeriesView memory v) {
        Series storage s = _series[year];
        v = SeriesView({
            token: address(s.token),
            escrow: address(s.escrow),
            one: s.one,
            makeWholeDue: s.terms.makeWholeDue,
            topUpDue: s.terms.topUpDue,
            maxFmDays: s.maxFmDays,
            stage: s.stage,
            seriesId: s.seriesId,
            treasuryVintageId: s.treasuryVintageId
        });
    }

    /// @notice The series books: issued, holderGold, rollPending, cashPending,
    /// converted, funded, paidOut, commissionAccrued.
    function books(uint16 year) external view returns (uint256[8] memory b) {
        Series storage s = _series[year];
        b = [
            s.issued,
            s.holderGold,
            s.rollPending,
            s.cashPending,
            s.converted,
            s.funded,
            s.paidOut,
            s.commissionAccrued
        ];
    }

    /// @notice D24 roll books: active, round, metal, eligible supply, burned, vaulted, rolled, and the
    /// holder's unclaimed and held proceeds (settlement asset units).
    function rollBooks(uint16 year, address holder) external view returns (uint256[9] memory b) {
        Series storage s = _series[year];
        RollRound storage r = s.round;
        b = [
            r.active ? 1 : 0,
            r.id,
            r.num,
            r.den,
            r.burned,
            s.vaulted,
            s.rolled,
            _rollClaim[year][holder],
            _rollHeld[year][holder]
        ];
    }

    /// @notice D21(f): excess owed on to the Treasury, and moved so far.
    function excessBooks(uint16 year) external view returns (uint256 pending, uint256 transferred) {
        Series storage s = _series[year];
        return (s.excessForTreasury, s.excessTransferred);
    }

    function getPosition(uint16 year, uint256 tokenId) external view returns (Position memory) {
        return _pos[year][tokenId];
    }

    function positionBrief(uint16 year, uint256 tokenId)
        external
        view
        returns (uint256 issued, uint256 shortfall, uint8 defaults, address wallet)
    {
        Position storage p = _pos[year][tokenId];
        return (p.issued, outstandingOf(year, tokenId), p.defaults, p.wallet);
    }

    function minesOf(uint16 year) external view returns (uint256[] memory) {
        return _mines[year];
    }

    function seriesYears() external view returns (uint16[] memory) {
        return _years;
    }

    // ============================================================= internal

    function _creditHolders(Series storage s, uint256 units) private {
        s.holderGold += units;
        // Holders can never be owed more than one unit of metal per token.
        uint256 t = s.token.totalSupply() + s.remoteSupply + s.converted;
        if (s.holderGold > t) revert ExceedsOutstanding(s.holderGold, t);
    }

    function _setStage(uint16 year, Series storage s, Stage to) private {
        emit StageChanged(year, s.stage, to);
        s.stage = to;
    }

    function _requireSeries(uint16 year) private view returns (Series storage s) {
        s = _series[year];
        if (!s.listed) revert UnknownSeries(year);
    }

    function _requireStage(uint16 year, Stage stage) private view returns (Series storage s) {
        s = _requireSeries(year);
        if (s.stage != stage) revert WrongStage(year, s.stage);
    }

    function _requireValidDoc(bytes32 docId) private view {
        LateDelivery.requireValidDoc(address(documents), docId);
    }

    function _requireNotSanctioned(Position storage p, uint256 tokenId) private view {
        LateDelivery.requireNotSanctioned(p, tokenId);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    uint256[19] private __gap; // 30 − 9 slots for D24 − 2 for the vault quorum and force proposals
}
