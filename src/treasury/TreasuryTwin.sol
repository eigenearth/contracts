// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

import {IEigenService, ServiceKind, ObligationKind} from "../services/IEigenService.sol";

/// @notice What the twin calls on a vintage token (`EigenToken`, D27).
interface ITwinToken {
    function mintWithRef(address to, uint256 amount, bytes32 ref) external;
    function burnWithRef(address account, uint256 amount, bytes32 ref) external;
    function balanceOf(address account) external view returns (uint256);
    function mintAllowance(address minter) external view returns (uint256);
}

/// @notice What the twin reads from EigenEarth (the mine and Treasury twin registry).
interface ITwinEarth {
    function isTreasury(uint256 tokenId) external view returns (bool);
    function isVerified(uint256 tokenId) external view returns (bool);
}

/// @notice What the twin reads from the DocumentRegistry (board resolutions, mine agreements).
interface ITwinDocuments {
    function isValid(bytes32 docId) external view returns (bool);
}

/// @notice The DocumentRegistry's record of a document, as `DocumentRegistry.getDocument` returns it (field order and
/// types exactly as `DocumentRegistry.Document`). The twin reads `registeredBy` only.
struct TwinDocumentRecord {
    bytes32 namespace_;
    bytes32 docType;
    uint8 status;
    uint64 registeredAt;
    uint64 statusAt;
    address registeredBy;
    bytes32 supersededBy;
    bytes32 caseId;
    string uri;
}

/// @notice Who registered a document (compromise hardening, 9 December 2026).
interface ITwinDocumentRecords {
    function getDocument(bytes32 docId) external view returns (TwinDocumentRecord memory);
}

/// @notice What the twin reads from the TimelockController (OpenZeppelin v5).
interface ITwinTimelock {
    function hashOperationBatch(
        address[] calldata targets,
        uint256[] calldata values,
        bytes[] calldata payloads,
        bytes32 predecessor,
        bytes32 salt
    ) external pure returns (bytes32);
    function isOperationPending(bytes32 id) external view returns (bool);
    function getTimestamp(bytes32 id) external view returns (uint256);
}

/// @notice What the twin reads from the VaultLedger (a lot of bought bars naming the twin).
interface ITwinVaultLedger {
    function lotKey(bytes32 commodity, uint16 vintage, uint256 mineTokenId, bytes32 lotId)
        external
        pure
        returns (bytes32);
    function lot(bytes32 k) external view returns (uint256 cap, uint256 received, uint256 released);
}

/// @notice What the twin reads from the Treasury (the hard first loss it holds).
interface ITwinTreasury {
    function hardEligible() external view returns (uint256);
}

/// @title TreasuryTwin
/// @notice The **Treasury twin** (D36, docs/TREASURY_NFT.md): the gold delivery service attached to RCH's Treasury
/// NFT in EigenEarth (interest `Treasury`, soulbound, located at RCH's registered office in Nevis). Through it RCH
/// issues **Treasury ounces**: vintage tokens minted to RCH's own inventory before any mine has signed, within a hard
/// cap. A Treasury ounce is RCH's own obligation; no mine, delivery letter or miner's Holdback stands behind it.
///
/// Roles (the owner's question of 4 December 2026, "do we need a TREASURY_ROLE?": yes, and a separate cap admin):
///   - TREASURY_ROLE: issues Treasury ounces within the cap; **lowers** a cap at once (the safe direction; never below
///     what is issued); records substitutions, buy-backs, deliveries, the Treasury Holdback and the standby facility.
///     Holders: the owner's Safe and the server's KMS key `mn-treasury` (contract-call policy: `issue` and
///     `decreaseCap` only, with a daily limit).
///   - TREASURY_CAP_ADMIN: **raises** a cap and raises the per-call limit. Held by the timelock only
///     (the Safe proposes; the change lands after the delay). A compromised issuing key can never raise its own limit,
///     and no account may hold both roles.
///   - DEFAULT_ADMIN_ROLE (the timelock): lists vintages, sets addresses, imports what the interim minter issued.
///   - PAUSER_ROLE: stops new Treasury issuance only (transfers are the token's business).
///   - UPGRADER_ROLE (the timelock).
///
/// **No sunset** (owner, 4 December 2026: "No sunset on the Treasury twin - we need it forever"): Treasury issuance
/// is limited only by the caps (raised through the timelock, lowered by TREASURY_ROLE, never below what is issued).
///
/// Caps, in token units (1e18 = one fine oz): `chainCap` for every vintage on this chain together, and one cap per
/// vintage. Both count every Treasury ounce **ever issued** on this chain (inventory included): room freed by a
/// substitution, buy-back or delivery is not reused without a new decision (TREASURY_NFT decision 4). The programme
/// cap across chains (10,000 oz, D12) is configuration, reconciled off chain by the server against each chain's
/// figures; each chain enforces its own share here.
///
/// The twin never draws on miners' Holdbacks, the Top-Up or the mutual pool, mints no Holdback and no commission
/// tokens (§4.3), and records the 12% Treasury Holdback in gold as a reference only (the gold sits in the Treasury's
/// hard layer; nothing here moves it). The standby facility is a record that no reserve figure reads.
contract TreasuryTwin is Initializable, AccessControlUpgradeable, UUPSUpgradeable, IEigenService {
    // ------------------------------------------------------------------ roles

    /// @notice Issues within the cap; lowers caps; records substitutions, buy-backs, deliveries.
    bytes32 public constant TREASURY_ROLE = keccak256("TREASURY_ROLE");
    /// @notice Raises caps (the timelock only).
    bytes32 public constant TREASURY_CAP_ADMIN = keccak256("TREASURY_CAP_ADMIN");
    /// @notice Pauses new Treasury issuance.
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    /// @notice Authorises upgrades (the timelock).
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice The guardian (the owner's Safe; owner, 4 December 2026): revokes an operational role at once, without
    /// the timelock. It can't grant, upgrade or touch the admin; granting stays the timelock's (its delay).
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @notice The guardian may not revoke this role (the admin's and the upgrader's stay with the timelock).
    error GuardianCannotRevoke(bytes32 role);

    uint16 internal constant BPS = 10_000;
    uint8 internal constant FACILITY_STATUS_MAX = 4; // 0 intended, 1 signed, 2 available, 3 drawn, 4 terminated

    // ---------------------------------------------------------------- storage

    /// @notice One vintage's Treasury book on this chain (token units).
    struct Vintage {
        bool listed;
        uint16 year; // the delivery year (30 June), e.g. 2027
        uint64 coverBy; // by when every Treasury ounce of it must be covered (config; the server alarms)
        uint256 cap; // Treasury ounces this vintage may ever issue on this chain
        uint256 issued; // ever issued (minted to RCH's inventory, or imported from the interim minter)
        uint256 substituted; // moved onto mine positions (no tokens minted or burned)
        uint256 boughtBack; // bought back into the inventory and burned
        uint256 delivered; // delivered from bought, vault-confirmed bars naming the twin
    }

    /// @notice The USDT standby facility (a record only; never cash, reserve, cover or issuance capacity).
    struct Facility {
        uint256 limitUsd18;
        uint256 drawnUsd18;
        uint8 status; // 0 intended, 1 signed, 2 available, 3 drawn, 4 terminated
        bytes32 agreementDocId; // the facility agreement's hash (0 = not yet evidenced)
        uint64 updatedAt;
    }

    /// @notice Everything `initialize` takes.
    struct Init {
        address admin; // the timelock: DEFAULT_ADMIN, TREASURY_CAP_ADMIN, UPGRADER
        address[] treasuryOperators; // TREASURY_ROLE: the Safe, and the server's KMS key
        address[] pausers;
        address[] guardians; // GUARDIAN_ROLE: the Safe (instant revoke only)
        address earth;
        uint256 twinTokenId;
        address serviceRegistry;
        address documents; // 0 = no registry: resolutions need only be non-zero references
        address vaultLedger;
        bytes32 commodity; // the ledger's commodity code ("gold")
        address treasury; // the Treasury contract (hard first loss), 0 = none
        address inventory; // RCH's vintage inventory wallet
        uint256 chainCap;
        uint256 maxPerIssue; // per call (0 = none)
        uint16 holdbackBps; // the Treasury Holdback, 1200 = 12%
        address[] vintageTokens;
        uint16[] vintageYears;
        uint256[] vintageCaps;
        uint64[] vintageCoverBy;
    }

    ITwinEarth public earth;
    uint256 public twinTokenId;
    address public serviceRegistry;
    ITwinDocuments public documents;
    ITwinVaultLedger public vaultLedger;
    bytes32 public commodity;
    ITwinTreasury public treasury;
    address public timelock;
    address public inventory;

    uint256 public chainCap;
    uint256 public issuedTotal;
    uint256 public substitutedTotal;
    uint256 public boughtBackTotal;
    uint256 public deliveredTotal;
    bool public issuancePaused;
    uint16 public holdbackBps;
    uint256 public maxPerIssue;
    uint256 public holdbackEarmarked;
    bytes32 public holdbackRef;
    Facility internal _facility;

    address[] internal _vintageList;
    mapping(address token => Vintage) internal _vintages;
    mapping(bytes32 lotKey => uint256) public deliveredFromLot;
    mapping(uint256 mineTokenId => uint256) public substitutedToMine;
    mapping(address token => bool) public imported;

    // ----------------------------------------------------------------- events

    event TreasuryIssued(
        address indexed vintage,
        uint256 amount,
        uint256 issuedAfter,
        uint256 outstandingAfter,
        bytes32 indexed resolutionDocId,
        address indexed by
    );
    /// @notice A cap lowered (vintage 0 = the chain cap). Immediate.
    event TreasuryCapDecreased(address indexed vintage, uint256 previous, uint256 current, bytes32 ref, address indexed by);
    /// @notice An increase found pending on the timelock (anyone may report it; the contract checks the timelock).
    event TreasuryCapIncreaseScheduled(
        bytes32 indexed operationId,
        address indexed vintage,
        uint256 current,
        uint256 proposed,
        bytes32 resolutionDocId,
        uint256 readyAt
    );
    /// @notice A cap raised by the timelock after its delay.
    event TreasuryCapIncreaseExecuted(address indexed vintage, uint256 previous, uint256 current, bytes32 resolutionDocId);
    event TreasurySubstituted(
        address indexed vintage,
        uint256 indexed mineTokenId,
        uint256 amount,
        bytes32 indexed agreementDocId,
        uint256 outstandingAfter
    );
    /// @notice A substitution proposed (TWIN-01): nothing moves until a different TREASURY_ROLE key approves it.
    event SubstitutionProposed(
        bytes32 indexed id,
        address indexed vintage,
        uint256 indexed mineTokenId,
        uint256 amount,
        bytes32 agreementDocId,
        address proposer,
        uint64 expiresAt
    );
    /// @notice A pending substitution approved (and recorded) or cancelled.
    event SubstitutionApproved(bytes32 indexed id, address indexed approver);
    event SubstitutionCancelled(bytes32 indexed id, address indexed by);
    event TreasuryBoughtBack(address indexed vintage, uint256 amount, bytes32 indexed ref, uint256 outstandingAfter);
    event TreasuryDelivered(address indexed vintage, bytes32 indexed lotId, uint256 amount, uint256 outstandingAfter);
    /// @notice The Treasury Holdback (gold in the hard layer) as recorded: a reference only.
    event TreasuryHoldbackRecorded(uint256 earmarkedOz18, uint256 requiredOz18, bytes32 ref);
    event StandbyFacilitySet(uint256 limitUsd18, uint256 drawnUsd18, uint8 status, bytes32 agreementDocId);
    /// @notice Treasury ounces issued before the twin (by the interim vintage minter) brought into its books.
    event TreasuryImported(address indexed vintage, uint256 amount, address indexed interimMinter, bytes32 ref);
    event VintageListed(address indexed vintage, uint16 year, uint256 cap, uint64 coverBy);
    event CoverBySet(address indexed vintage, uint64 coverBy);
    event MaxPerIssueSet(uint256 previous, uint256 current);
    event IssuancePaused(bool paused, address indexed by);
    event AddressSet(bytes32 indexed what, address indexed value);

    // ----------------------------------------------------------------- errors

    error ZeroValue();
    error NotTreasuryTwin(uint256 tokenId);
    error TwinNotActive(uint256 tokenId);
    error UnknownVintage(address vintage);
    error VintageExists(address vintage);
    error CapExceeded(address vintage, uint256 cap, uint256 needed);
    error ChainCapExceeded(uint256 cap, uint256 needed);
    error PerIssueExceeded(uint256 limit, uint256 amount);
    error NotADecrease(uint256 current, uint256 proposed);
    error NotAnIncrease(uint256 current, uint256 proposed);
    error BelowIssued(uint256 issued, uint256 proposed);
    error IssuancePausedError();
    error InvalidDocument(bytes32 docId);
    error ExceedsOutstanding(uint256 outstanding, uint256 amount);
    error ExceedsInventory(uint256 balance, uint256 amount);
    error ExceedsLot(bytes32 lotKey, uint256 room, uint256 amount);
    error NotAMine(uint256 tokenId);
    error NotPending(bytes32 operationId);
    error NoCapIncreaseInBatch();
    error RoleConflict(bytes32 role, address account);
    error AlreadyImported(address vintage);
    error OnlyServiceRegistry();
    error ObligationsOutstanding(uint256 outstanding);
    error BadFacility();
    error LengthMismatch();
    error NoVaultLedger();
    error Unauthorized();
    /// @notice A substitution is approved by a different key from the one that proposed it (TWIN-01).
    error SameApprover(address account);
    /// @notice No such pending substitution, or it has expired or been used.
    error NoSubstitution(bytes32 id);
    /// @notice The document was used to issue or raise a cap (a board resolution), so it is not a mine agreement.
    error ResolutionNotAgreement(bytes32 docId);

    // ------------------------------------------------------------ construction

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice Set up the twin. The admin (the timelock) holds DEFAULT_ADMIN, TREASURY_CAP_ADMIN and UPGRADER from the
    /// start; the deployer holds nothing.
    function initialize(Init calldata p) external initializer {
        if (p.admin == address(0) || p.earth == address(0) || p.inventory == address(0) || p.chainCap == 0) {
            revert ZeroValue();
        }
        if (!ITwinEarth(p.earth).isTreasury(p.twinTokenId)) revert NotTreasuryTwin(p.twinTokenId);
        if (p.holdbackBps > BPS) revert ZeroValue();
        __AccessControl_init();
        _grantRole(DEFAULT_ADMIN_ROLE, p.admin);
        _grantRole(TREASURY_CAP_ADMIN, p.admin);
        _grantRole(UPGRADER_ROLE, p.admin);
        for (uint256 i; i < p.treasuryOperators.length; ++i) {
            _grantRole(TREASURY_ROLE, p.treasuryOperators[i]);
        }
        for (uint256 i; i < p.pausers.length; ++i) {
            _grantRole(PAUSER_ROLE, p.pausers[i]);
        }
        for (uint256 i; i < p.guardians.length; ++i) {
            _grantRole(GUARDIAN_ROLE, p.guardians[i]);
        }
        earth = ITwinEarth(p.earth);
        twinTokenId = p.twinTokenId;
        serviceRegistry = p.serviceRegistry;
        documents = ITwinDocuments(p.documents);
        vaultLedger = ITwinVaultLedger(p.vaultLedger);
        commodity = p.commodity;
        treasury = ITwinTreasury(p.treasury);
        timelock = p.admin;
        inventory = p.inventory;
        chainCap = p.chainCap;
        maxPerIssue = p.maxPerIssue;
        holdbackBps = p.holdbackBps;
        uint256 n = p.vintageTokens.length;
        if (p.vintageYears.length != n || p.vintageCaps.length != n || p.vintageCoverBy.length != n) {
            revert LengthMismatch();
        }
        for (uint256 i; i < n; ++i) {
            _listVintage(p.vintageTokens[i], p.vintageYears[i], p.vintageCaps[i], p.vintageCoverBy[i]);
        }
    }

    // ------------------------------------------------------------------ issue

    /// @notice Issue `amount` Treasury ounces of `vintage` to RCH's inventory, under a board resolution.
    /// @param vintage The vintage token.
    /// @param amount Token units (1e18 = one fine oz).
    /// @param resolutionDocId The board resolution for this tranche (valid in the DocumentRegistry).
    function issue(address vintage, uint256 amount, bytes32 resolutionDocId) external onlyRole(TREASURY_ROLE) {
        if (amount == 0) revert ZeroValue();
        if (issuancePaused) revert IssuancePausedError();
        if (!earth.isVerified(twinTokenId)) revert TwinNotActive(twinTokenId);
        if (maxPerIssue != 0 && amount > maxPerIssue) revert PerIssueExceeded(maxPerIssue, amount);
        _requireResolution(resolutionDocId);
        resolutionUsed[resolutionDocId] = true;
        _countToday(amount);
        Vintage storage v = _vintage(vintage);
        if (v.issued + amount > v.cap) revert CapExceeded(vintage, v.cap, v.issued + amount);
        if (issuedTotal + amount > chainCap) revert ChainCapExceeded(chainCap, issuedTotal + amount);
        v.issued += amount;
        issuedTotal += amount;
        ITwinToken(vintage).mintWithRef(inventory, amount, resolutionDocId);
        emit TreasuryIssued(vintage, amount, v.issued, outstandingTotal(), resolutionDocId, msg.sender);
    }

    // ------------------------------------------------------------------- caps

    /// @notice Lower a cap at once (the safe direction). `vintage` 0 lowers the chain cap. Never below what is issued.
    /// @param ref Why (e.g. the board minute or a ticket), for the record.
    function decreaseCap(address vintage, uint256 newCap, bytes32 ref) external {
        if (!hasRole(TREASURY_ROLE, msg.sender) && !hasRole(TREASURY_CAP_ADMIN, msg.sender)) revert Unauthorized();
        if (vintage == address(0)) {
            uint256 prev = chainCap;
            if (newCap >= prev) revert NotADecrease(prev, newCap);
            if (newCap < issuedTotal) revert BelowIssued(issuedTotal, newCap);
            chainCap = newCap;
            emit TreasuryCapDecreased(address(0), prev, newCap, ref, msg.sender);
        } else {
            Vintage storage v = _vintage(vintage);
            uint256 prev = v.cap;
            if (newCap >= prev) revert NotADecrease(prev, newCap);
            if (newCap < v.issued) revert BelowIssued(v.issued, newCap);
            v.cap = newCap;
            emit TreasuryCapDecreased(vintage, prev, newCap, ref, msg.sender);
        }
    }

    /// @notice Raise a cap (the timelock, after its delay). `vintage` 0 raises the chain cap.
    function increaseCap(address vintage, uint256 newCap, bytes32 resolutionDocId)
        external
        onlyRole(TREASURY_CAP_ADMIN)
    {
        _requireResolution(resolutionDocId);
        resolutionUsed[resolutionDocId] = true;
        uint256 prev;
        if (vintage == address(0)) {
            prev = chainCap;
            if (newCap <= prev) revert NotAnIncrease(prev, newCap);
            chainCap = newCap;
        } else {
            Vintage storage v = _vintage(vintage);
            prev = v.cap;
            if (newCap <= prev) revert NotAnIncrease(prev, newCap);
            v.cap = newCap;
        }
        emit TreasuryCapIncreaseExecuted(vintage, prev, newCap, resolutionDocId);
    }

    /// @notice Report a cap increase pending on the timelock (anyone): the contract recomputes the batch's operation
    /// id, checks the timelock holds it pending, and emits {TreasuryCapIncreaseScheduled} for each `increaseCap` call
    /// on this contract in it, with when it becomes executable. Nothing changes until the timelock executes it.
    /// @return id The timelock operation id.
    function noteCapIncreaseScheduled(
        address[] calldata targets,
        uint256[] calldata values,
        bytes[] calldata payloads,
        bytes32 predecessor,
        bytes32 salt
    ) external returns (bytes32 id) {
        id = ITwinTimelock(timelock).hashOperationBatch(targets, values, payloads, predecessor, salt);
        if (!ITwinTimelock(timelock).isOperationPending(id)) revert NotPending(id);
        uint256 readyAt = ITwinTimelock(timelock).getTimestamp(id);
        bool found;
        for (uint256 i; i < targets.length; ++i) {
            if (targets[i] != address(this) || payloads[i].length < 4 || bytes4(payloads[i][:4]) != this.increaseCap.selector) {
                continue;
            }
            (address vintage, uint256 proposed, bytes32 docId) = abi.decode(payloads[i][4:], (address, uint256, bytes32));
            uint256 current = vintage == address(0) ? chainCap : _vintage(vintage).cap;
            emit TreasuryCapIncreaseScheduled(id, vintage, current, proposed, docId, readyAt);
            found = true;
        }
        if (!found) revert NoCapIncreaseInBatch();
    }

    /// @notice Lower the per-call limit (TREASURY_ROLE or the cap admin) or raise it (the cap admin only; 0 = none).
    function setMaxPerIssue(uint256 newMax) external {
        bool lower = newMax != 0 && (maxPerIssue == 0 || newMax < maxPerIssue);
        if (!lower && !hasRole(TREASURY_CAP_ADMIN, msg.sender)) revert Unauthorized();
        if (lower && !hasRole(TREASURY_ROLE, msg.sender) && !hasRole(TREASURY_CAP_ADMIN, msg.sender)) {
            revert Unauthorized();
        }
        emit MaxPerIssueSet(maxPerIssue, newMax);
        maxPerIssue = newMax;
    }

    /// @notice A vintage's cover-by date (configuration; the server alarms from it).
    function setCoverBy(address vintage, uint64 coverBy) external onlyRole(TREASURY_CAP_ADMIN) {
        _vintage(vintage).coverBy = coverBy;
        emit CoverBySet(vintage, coverBy);
    }

    // -------------------------------------------------- retiring Treasury ounces

    /// @notice PROPOSE that a mine has signed for `vintage`: `amount` Treasury ounces move onto its position (no
    /// tokens minted or burned; from then on the mine's Holdback and Top-Up stand behind them). Needs the mine twin
    /// verified and its agreement valid in the DocumentRegistry, and the agreement must not be a document used to issue
    /// or raise a cap. Since the security review of 8 December 2026 (TWIN-01) this only proposes: a DIFFERENT
    /// TREASURY_ROLE key (or the admin) records it with {approveSubstitution} within SUBSTITUTION_TTL. The selector
    /// is unchanged, so the server's call proposes.
    /// @return id The proposal's id (also in {SubstitutionProposed}).
    function recordSubstitution(address vintage, uint256 mineTokenId, uint256 amount, bytes32 agreementDocId)
        external
        onlyRole(TREASURY_ROLE)
        returns (bytes32 id)
    {
        _checkSubstitution(vintage, mineTokenId, amount, agreementDocId);
        id = keccak256(abi.encode(vintage, mineTokenId, amount, agreementDocId, msg.sender, ++substitutionNonce));
        uint64 expiresAt = uint64(block.timestamp + SUBSTITUTION_TTL);
        _substitutions[id] = Substitution(vintage, mineTokenId, amount, agreementDocId, msg.sender, expiresAt);
        emit SubstitutionProposed(id, vintage, mineTokenId, amount, agreementDocId, msg.sender, expiresAt);
    }

    /// @notice Record a proposed substitution: a TREASURY_ROLE key other than the proposer, or the admin. Every check
    /// is made again now (the mine still verified, the agreement still valid, the ounces still outstanding).
    function approveSubstitution(bytes32 id) external {
        if (!hasRole(TREASURY_ROLE, msg.sender) && !hasRole(DEFAULT_ADMIN_ROLE, msg.sender)) revert Unauthorized();
        Substitution memory p = _substitutions[id];
        if (p.proposer == address(0) || block.timestamp > p.expiresAt) revert NoSubstitution(id);
        if (p.proposer == msg.sender) revert SameApprover(msg.sender);
        delete _substitutions[id];
        _checkSubstitution(p.vintage, p.mineTokenId, p.amount, p.agreementDocId);
        Vintage storage v = _vintage(p.vintage);
        uint256 out = _outstanding(v);
        v.substituted += p.amount;
        substitutedTotal += p.amount;
        substitutedToMine[p.mineTokenId] += p.amount;
        emit SubstitutionApproved(id, msg.sender);
        emit TreasurySubstituted(p.vintage, p.mineTokenId, p.amount, p.agreementDocId, out - p.amount);
    }

    /// @notice Withdraw a pending substitution (its proposer, any TREASURY_ROLE key, or the admin).
    function cancelSubstitution(bytes32 id) external {
        if (!hasRole(TREASURY_ROLE, msg.sender) && !hasRole(DEFAULT_ADMIN_ROLE, msg.sender)) revert Unauthorized();
        if (_substitutions[id].proposer == address(0)) revert NoSubstitution(id);
        delete _substitutions[id];
        emit SubstitutionCancelled(id, msg.sender);
    }

    /// @notice A pending substitution (proposer 0 = none).
    function substitution(bytes32 id) external view returns (Substitution memory) {
        return _substitutions[id];
    }

    function _checkSubstitution(address vintage, uint256 mineTokenId, uint256 amount, bytes32 agreementDocId)
        private
        view
    {
        if (amount == 0) revert ZeroValue();
        if (mineTokenId == twinTokenId || earth.isTreasury(mineTokenId) || !earth.isVerified(mineTokenId)) {
            revert NotAMine(mineTokenId);
        }
        _requireDocument(agreementDocId);
        if (resolutionUsed[agreementDocId]) revert ResolutionNotAgreement(agreementDocId);
        uint256 out = _outstanding(_vintage(vintage));
        if (amount > out) revert ExceedsOutstanding(out, amount);
    }

    /// @notice RCH bought `amount` tokens of `vintage` back into its inventory: burn them there against the Treasury
    /// position. The twin burns only from the inventory wallet (it holds BURNER on the token for this alone).
    function buyBack(address vintage, uint256 amount, bytes32 ref) external onlyRole(TREASURY_ROLE) {
        if (amount == 0) revert ZeroValue();
        Vintage storage v = _vintage(vintage);
        uint256 out = _outstanding(v);
        if (amount > out) revert ExceedsOutstanding(out, amount);
        uint256 bal = ITwinToken(vintage).balanceOf(inventory);
        if (amount > bal) revert ExceedsInventory(bal, amount);
        v.boughtBack += amount;
        boughtBackTotal += amount;
        ITwinToken(vintage).burnWithRef(inventory, amount, ref);
        emit TreasuryBoughtBack(vintage, amount, ref, out - amount);
    }

    /// @notice Treasury ounces delivered from bars RCH bought: the vault-confirmed lot must name the twin as its
    /// source (`mineTokenId` = the twin) and this vintage's year, and hold at least what is recorded against it.
    function recordDelivered(address vintage, uint256 amount, bytes32 lotId) external onlyRole(TREASURY_ROLE) {
        if (amount == 0) revert ZeroValue();
        if (address(vaultLedger) == address(0)) revert NoVaultLedger();
        Vintage storage v = _vintage(vintage);
        uint256 out = _outstanding(v);
        if (amount > out) revert ExceedsOutstanding(out, amount);
        bytes32 k = vaultLedger.lotKey(commodity, v.year, twinTokenId, lotId);
        (, uint256 received,) = vaultLedger.lot(k);
        uint256 used = deliveredFromLot[k];
        uint256 room = received > used ? received - used : 0;
        if (amount > room) revert ExceedsLot(k, room, amount);
        deliveredFromLot[k] = used + amount;
        v.delivered += amount;
        deliveredTotal += amount;
        emit TreasuryDelivered(vintage, lotId, amount, out - amount);
    }

    // -------------------------------------------------------- the references

    /// @notice Record the Treasury Holdback: gold earmarked to the twin in the Treasury's hard layer. A reference only:
    /// nothing moves, and {holdbackBook} shows it against the 12% required and the hard layer actually held.
    function setTreasuryHoldback(uint256 earmarkedOz18, bytes32 ref) external onlyRole(TREASURY_ROLE) {
        holdbackEarmarked = earmarkedOz18;
        holdbackRef = ref;
        emit TreasuryHoldbackRecorded(earmarkedOz18, holdbackRequired(), ref);
    }

    /// @notice Record the USDT standby facility (contingent): never cash, reserve, cover or issuance capacity.
    function setStandbyFacility(uint256 limitUsd18, uint256 drawnUsd18, uint8 status, bytes32 agreementDocId)
        external
        onlyRole(TREASURY_ROLE)
    {
        if (status > FACILITY_STATUS_MAX || drawnUsd18 > limitUsd18) revert BadFacility();
        _facility = Facility(limitUsd18, drawnUsd18, status, agreementDocId, uint64(block.timestamp));
        emit StandbyFacilitySet(limitUsd18, drawnUsd18, status, agreementDocId);
    }

    // ------------------------------------------------------------------ admin

    /// @notice List a vintage (the timelock).
    function addVintage(address token, uint16 year, uint256 cap, uint64 coverBy) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _listVintage(token, year, cap, coverBy);
    }

    /// @notice Bring Treasury ounces issued before the twin into its books (the timelock, in the migration batch):
    /// what the interim minter has minted = its original allowance less what it has left, read at execution.
    function importFromInterim(address vintage, address interimMinter, uint256 originalAllowance, bytes32 ref)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        uint256 left = ITwinToken(vintage).mintAllowance(interimMinter);
        uint256 amount = originalAllowance > left ? originalAllowance - left : 0;
        _import(vintage, amount, interimMinter, ref);
    }

    /// @notice Bring a known amount of earlier Treasury ounces into the books (the timelock; e.g. a testnet seed).
    function importIssued(address vintage, uint256 amount, bytes32 ref) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _import(vintage, amount, address(0), ref);
    }

    function setInventory(address inventory_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (inventory_ == address(0)) revert ZeroValue();
        inventory = inventory_;
        emit AddressSet("inventory", inventory_);
    }

    function setDocuments(address documents_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        documents = ITwinDocuments(documents_);
        emit AddressSet("documents", documents_);
    }

    function setVaultLedger(address vaultLedger_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        vaultLedger = ITwinVaultLedger(vaultLedger_);
        emit AddressSet("vaultLedger", vaultLedger_);
    }

    function setTreasury(address treasury_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        treasury = ITwinTreasury(treasury_);
        emit AddressSet("treasury", treasury_);
    }

    function setServiceRegistry(address registry_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        serviceRegistry = registry_;
        emit AddressSet("serviceRegistry", registry_);
    }

    /// @notice The timelock the cap increases are checked against (the TREASURY_CAP_ADMIN holder).
    function setTimelock(address timelock_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (timelock_ == address(0)) revert ZeroValue();
        timelock = timelock_;
        emit AddressSet("timelock", timelock_);
    }

    /// @notice Stop new Treasury issuance (any pauser).
    function pauseIssuance() external onlyRole(PAUSER_ROLE) {
        issuancePaused = true;
        emit IssuancePaused(true, msg.sender);
    }

    /// @notice Resume it (a pauser or the cap admin).
    function unpauseIssuance() external {
        if (!hasRole(PAUSER_ROLE, msg.sender) && !hasRole(TREASURY_CAP_ADMIN, msg.sender)) revert Unauthorized();
        issuancePaused = false;
        emit IssuancePaused(false, msg.sender);
    }

    // ------------------------------------------------------------------ views

    /// @notice Treasury ounces of `vintage` still owed by RCH on this chain.
    function outstanding(address vintage) external view returns (uint256) {
        return _outstanding(_vintage(vintage));
    }

    /// @notice Treasury ounces still owed on this chain, all vintages.
    function outstandingTotal() public view returns (uint256) {
        return issuedTotal - substitutedTotal - boughtBackTotal - deliveredTotal;
    }

    /// @notice What may still be issued of `vintage` now (the lower of its room and the chain's).
    function room(address vintage) external view returns (uint256) {
        Vintage storage v = _vintage(vintage);
        uint256 a = v.cap > v.issued ? v.cap - v.issued : 0;
        uint256 b = chainCap > issuedTotal ? chainCap - issuedTotal : 0;
        return a < b ? a : b;
    }

    function vintageCount() external view returns (uint256) {
        return _vintageList.length;
    }

    function vintageAt(uint256 i) external view returns (address) {
        return _vintageList[i];
    }

    /// @notice One vintage's book, as fixed words (the server and the admin panel read this).
    function vintageBook(address vintage)
        external
        view
        returns (
            uint16 year,
            uint64 coverBy,
            uint256 cap,
            uint256 issued,
            uint256 substituted,
            uint256 boughtBack,
            uint256 delivered,
            uint256 outstanding_,
            uint256 inventoryBalance
        )
    {
        Vintage storage v = _vintage(vintage);
        return (
            v.year,
            v.coverBy,
            v.cap,
            v.issued,
            v.substituted,
            v.boughtBack,
            v.delivered,
            _outstanding(v),
            ITwinToken(vintage).balanceOf(inventory)
        );
    }

    /// @notice The chain's book, as fixed words.
    function chainBook()
        external
        view
        returns (
            uint256 cap,
            uint256 issued,
            uint256 substituted,
            uint256 boughtBack,
            uint256 delivered,
            uint256 outstanding_,
            uint256 maxPerIssue_,
            bool paused,
            uint256 tokenId
        )
    {
        return (
            chainCap,
            issuedTotal,
            substitutedTotal,
            boughtBackTotal,
            deliveredTotal,
            outstandingTotal(),
            maxPerIssue,
            issuancePaused,
            twinTokenId
        );
    }

    /// @notice The Treasury Holdback (12% of outstanding, in gold): required, recorded as earmarked, and the hard
    /// layer the Treasury actually holds (0 if no Treasury is set).
    function holdbackBook()
        external
        view
        returns (uint16 bps, uint256 required, uint256 earmarked, uint256 hardHeld, bytes32 ref)
    {
        uint256 hard;
        if (address(treasury) != address(0)) {
            try treasury.hardEligible() returns (uint256 h) {
                hard = h;
            } catch {}
        }
        return (holdbackBps, holdbackRequired(), holdbackEarmarked, hard, holdbackRef);
    }

    /// @notice 12% (holdbackBps) of what is outstanding.
    function holdbackRequired() public view returns (uint256) {
        return outstandingTotal() * holdbackBps / BPS;
    }

    /// @notice The standby facility as recorded (contingent).
    function facilityBook()
        external
        view
        returns (uint256 limitUsd18, uint256 drawnUsd18, uint8 status, bytes32 agreementDocId, uint64 updatedAt)
    {
        Facility storage f = _facility;
        return (f.limitUsd18, f.drawnUsd18, f.status, f.agreementDocId, f.updatedAt);
    }

    // ------------------------------------------------------- IEigenService (D19)

    function serviceKind() external pure returns (ServiceKind) {
        return ServiceKind.Commodity;
    }

    function obligationKind() external pure returns (ObligationKind) {
        return ObligationKind.Metal;
    }

    /// @notice The metal this twin's Treasury ounces are owed in: its own `commodity` (one twin per metal, D19;
    /// owner, 6 December 2026), in troy ounces at 18 places; copper in pounds (COMEX HG, D18).
    function obligationAsset() external view returns (bytes32 asset, bytes32 unit, uint8 decimals) {
        return (commodity, commodity == bytes32("copper") ? bytes32("lb") : bytes32("ozt"), 18);
    }

    /// @notice What the Treasury owes through this service: its outstanding Treasury ounces (the twin only).
    function obligationsOutstanding(uint256 tokenId) external view returns (uint256) {
        return tokenId == twinTokenId ? outstandingTotal() : 0;
    }

    /// @notice Exposure in US$ × 1e18: not priced here.
    function exposure(uint256) external pure returns (uint256) {
        return 0;
    }

    /// @notice Never "in default" on chain: a shortfall at 30 September is settled off this contract (§4.2).
    function inDefault(uint256) external pure returns (bool) {
        return false;
    }

    function onAttach(uint256 tokenId) external {
        if (msg.sender != serviceRegistry) revert OnlyServiceRegistry();
        if (tokenId != twinTokenId) revert NotTreasuryTwin(tokenId);
        emit ServiceAttached(tokenId);
    }

    function onDetach(uint256 tokenId) external {
        if (msg.sender != serviceRegistry) revert OnlyServiceRegistry();
        uint256 out = outstandingTotal();
        if (out != 0) revert ObligationsOutstanding(out);
        emit ServiceDetached(tokenId);
    }

    // --------------------------------------------------------------- internal

    function _listVintage(address token, uint16 year, uint256 cap, uint64 coverBy) private {
        if (token == address(0) || year == 0) revert ZeroValue();
        if (_vintages[token].listed) revert VintageExists(token);
        _vintages[token] = Vintage(true, year, coverBy, cap, 0, 0, 0, 0);
        _vintageList.push(token);
        emit VintageListed(token, year, cap, coverBy);
    }

    function _import(address vintage, uint256 amount, address interim, bytes32 ref) private {
        if (imported[vintage] && interim != address(0)) revert AlreadyImported(vintage);
        Vintage storage v = _vintage(vintage);
        if (v.issued + amount > v.cap) revert CapExceeded(vintage, v.cap, v.issued + amount);
        if (issuedTotal + amount > chainCap) revert ChainCapExceeded(chainCap, issuedTotal + amount);
        if (interim != address(0)) imported[vintage] = true;
        v.issued += amount;
        issuedTotal += amount;
        emit TreasuryImported(vintage, amount, interim, ref);
    }

    function _vintage(address vintage) private view returns (Vintage storage v) {
        v = _vintages[vintage];
        if (!v.listed) revert UnknownVintage(vintage);
    }

    function _outstanding(Vintage storage v) private view returns (uint256) {
        return v.issued - v.substituted - v.boughtBack - v.delivered;
    }

    function _requireDocument(bytes32 docId) private view {
        if (docId == 0) revert InvalidDocument(docId);
        if (address(documents) != address(0) && !documents.isValid(docId)) revert InvalidDocument(docId);
    }

    /// @dev A board resolution: valid in the DocumentRegistry and, once `resolutionRegistrar` is set, registered by it
    /// (the timelock). A hot key holding REGISTRAR_ROLE (the server's lot operator) can register documents, but not a
    /// resolution the twin accepts: a fabricated resolution needs the timelock, so it is public for 24 hours and the
    /// Safe or the canceller can stop it (compromise hardening, 9 December 2026).
    function _requireResolution(bytes32 docId) private view {
        _requireDocument(docId);
        address registrar = resolutionRegistrar;
        if (registrar == address(0) || address(documents) == address(0)) return;
        address by = ITwinDocumentRecords(address(documents)).getDocument(docId).registeredBy;
        if (by != registrar) revert ResolutionNotFromRegistrar(docId, by, registrar);
    }

    /// @dev The day's ceiling (UTC days): every Treasury ounce issued today, against `maxIssuePerDay` (0 = none).
    function _countToday(uint256 amount) private {
        uint256 day = block.timestamp / 1 days;
        uint256 total = issuedOnDay[day] + amount;
        uint256 limit = maxIssuePerDay;
        if (limit != 0 && total > limit) revert DailyIssueExceeded(limit, total);
        issuedOnDay[day] = total;
    }

    /// @dev The separation the owner asked about: no account holds both TREASURY_ROLE and TREASURY_CAP_ADMIN.
    function _grantRole(bytes32 role, address account) internal override returns (bool) {
        if (role == TREASURY_ROLE && hasRole(TREASURY_CAP_ADMIN, account)) revert RoleConflict(role, account);
        if (role == TREASURY_CAP_ADMIN && hasRole(TREASURY_ROLE, account)) revert RoleConflict(role, account);
        return super._grantRole(role, account);
    }

    /// @notice The guardian's instant revoke of `role` from `account` (never DEFAULT_ADMIN_ROLE or UPGRADER_ROLE, nor the cap admin).
    /// Granting is not the guardian's: it goes through the timelock.
    function guardianRevoke(bytes32 role, address account) external onlyRole(GUARDIAN_ROLE) {
        if (role == DEFAULT_ADMIN_ROLE || role == UPGRADER_ROLE || role == TREASURY_CAP_ADMIN) revert GuardianCannotRevoke(role);
        _revokeRole(role, account);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    // ---- appended (security review TWIN-01, 8 December 2026): the two-key substitution
    /// @notice A proposed substitution waiting for a second key.
    struct Substitution {
        address vintage;
        uint256 mineTokenId;
        uint256 amount;
        bytes32 agreementDocId;
        address proposer;
        uint64 expiresAt;
    }

    /// @notice How long a proposed substitution may wait for its approval.
    uint256 public constant SUBSTITUTION_TTL = 7 days;

    mapping(bytes32 id => Substitution) internal _substitutions;
    uint256 public substitutionNonce;
    /// @notice Documents used as board resolutions to issue or raise a cap: never a mine agreement.
    mapping(bytes32 docId => bool) public resolutionUsed;

    // ---- appended (compromise hardening, 9 December 2026; docs/security/COMPROMISE_RESILIENCE.md section 5.1)
    /// @notice Who must have registered a board resolution in the DocumentRegistry for `issue` and `increaseCap` to
    /// accept it: the timelock. Zero: any valid document (the behaviour before this upgrade).
    address public resolutionRegistrar;
    /// @notice The most Treasury ounces issued in one UTC day, every vintage together (0 = no daily limit).
    uint256 public maxIssuePerDay;
    /// @notice Treasury ounces issued per UTC day (`block.timestamp / 1 days`).
    mapping(uint256 day => uint256) public issuedOnDay;

    event ResolutionRegistrarSet(address indexed previous, address indexed current);
    event MaxIssuePerDaySet(uint256 previous, uint256 current, address indexed by);

    /// @notice The resolution was registered by someone other than the resolution registrar (the timelock).
    error ResolutionNotFromRegistrar(bytes32 docId, address registeredBy, address registrar);
    /// @notice Today's Treasury issuance would pass the daily limit.
    error DailyIssueExceeded(uint256 limit, uint256 wouldBe);

    /// @notice The upgrade's initialiser (called once, by the timelock in `upgradeToAndCall`): the resolution
    /// registrar (the timelock) and the daily limit (nonzero: the upgrade is closed by default).
    function initializeV2(address registrar, uint256 maxPerDay) external reinitializer(2) onlyRole(DEFAULT_ADMIN_ROLE) {
        if (registrar == address(0) || maxPerDay == 0) revert ZeroValue();
        emit ResolutionRegistrarSet(resolutionRegistrar, registrar);
        resolutionRegistrar = registrar;
        emit MaxIssuePerDaySet(maxIssuePerDay, maxPerDay, msg.sender);
        maxIssuePerDay = maxPerDay;
    }

    /// @notice Change the resolution registrar (the admin: the timelock). Never zero.
    function setResolutionRegistrar(address registrar) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (registrar == address(0)) revert ZeroValue();
        emit ResolutionRegistrarSet(resolutionRegistrar, registrar);
        resolutionRegistrar = registrar;
    }

    /// @notice Lower the daily limit at once (TREASURY_ROLE, the guardian or the cap admin: the safe direction; never
    /// to 0, which means none) or raise it or remove it (the cap admin only: the timelock, after its delay).
    function setMaxIssuePerDay(uint256 newMax) external {
        bool lower = newMax != 0 && (maxIssuePerDay == 0 || newMax < maxIssuePerDay);
        if (lower) {
            if (!hasRole(TREASURY_ROLE, msg.sender) && !hasRole(GUARDIAN_ROLE, msg.sender) && !hasRole(TREASURY_CAP_ADMIN, msg.sender)) {
                revert Unauthorized();
            }
        } else if (!hasRole(TREASURY_CAP_ADMIN, msg.sender)) {
            revert Unauthorized();
        }
        emit MaxIssuePerDaySet(maxIssuePerDay, newMax, msg.sender);
        maxIssuePerDay = newMax;
    }

    /// @notice Treasury ounces still issuable today under the daily limit (type(uint256).max when there is none).
    function issuableToday() external view returns (uint256) {
        uint256 limit = maxIssuePerDay;
        if (limit == 0) return type(uint256).max;
        uint256 used = issuedOnDay[block.timestamp / 1 days];
        return used >= limit ? 0 : limit - used;
    }

    uint256[24] private __gap;
}
