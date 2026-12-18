// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {AccessControlDefaultAdminRulesUpgradeable} from
    "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlDefaultAdminRulesUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {EIP712Upgradeable} from "@openzeppelin/contracts-upgradeable/utils/cryptography/EIP712Upgradeable.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {Checkpoints} from "@openzeppelin/contracts/utils/structs/Checkpoints.sol";

import {
    SecurityParams,
    Security,
    SecurityStatus,
    Mode,
    Account,
    AccountKind,
    AccountStatus,
    ControllerKind,
    Reason,
    Lock,
    LockKind,
    ICustodyBacking
} from "./RegistryTypes.sol";

/// @title Registry
/// @notice The register of every security in the EigenGold Note programme (D28,
/// docs/GOLD_NOTES_PLAN.md §5–§7, NOTES_DEED_POLL.md cl. 3 and 5): the on-chain record that the
/// Note Trust Deed makes conclusive. Title to a Note passes only by an entry here.
///
/// What it records:
///   - **Securities** (series), each created from a Series Supplement whose hash it stores and whose
///     IPFS CID it emits: EigenGold Vault Notes and Gold Notes (TwoForm: the same series also exists
///     as a token), Conventional Notes and shares (Native), and receipts over assets held off-chain
///     (Custodied, capped by signed custody statements).
///   - **Accounts**: 32-byte account numbers (like a HIN or SRN) with a salted commitment to the
///     holder's registration record, never the record itself; a legal name only if the holder
///     chooses to be named. Each account has ONE controller: the Registrar (issuer-sponsored), a
///     Participant (broker or custodian), or the holder's own key (EIP-712 instructions).
///   - **Holdings**, with block-number checkpoints for record dates, and **locks** (settlement,
///     pledge, court order) that reserve part of a holding.
///   (Programme documents and daily snapshots are recorded beside it, in RegisterRecords.)
///
/// Every movement carries a Reason and the hash of its off-chain instruction, and its event
/// gives both balances afterwards, so the register can be rebuilt from events alone.
///
/// Roles:
///   - ISSUER: create series; issue and cancel Native and
///     Custodied series.
///   - REGISTRAR: accounts, registered transfers, participants and reconciliation.
///     Its admin role is TRUSTEE, so the Australian Security Trustee can replace the Registrar.
///   - COMPLIANCE: eligibility bits and account holds. It never moves a balance.
///   - TRUSTEE: wind-down mode and the Registrar's role admin.
///   - RECTIFIER: the Rectifications module, which makes a correction only after one rectifier
///     proposes it and a different one approves it (court orders, Note Trust Deed cl. 5).
///   - LOCKER: places locks (NoteSettlement, compliance officers).
///   - ACTIONS: corporate-action debits and credits, and the freeze while one runs
///     (CorporateActions).
///   - UPGRADER: the timelock.
///
/// A TwoForm series is issued and cancelled ONLY by its module (NoteForms), which holds the
/// token form's backing at the same moment. That keeps the invariant "Note supply == tokens at
/// the form address" in one place.
/// @custom:security-contact security@eigenearth.xyz
contract Registry is AccessControlDefaultAdminRulesUpgradeable, EIP712Upgradeable, UUPSUpgradeable {
    using Checkpoints for Checkpoints.Trace208;

    bytes32 public constant ISSUER_ROLE = keccak256("ISSUER_ROLE");
    bytes32 public constant REGISTRAR_ROLE = keccak256("REGISTRAR_ROLE");
    bytes32 public constant COMPLIANCE_ROLE = keccak256("COMPLIANCE_ROLE");
    bytes32 public constant TRUSTEE_ROLE = keccak256("TRUSTEE_ROLE");
    bytes32 public constant RECTIFIER_ROLE = keccak256("RECTIFIER_ROLE");
    bytes32 public constant LOCKER_ROLE = keccak256("LOCKER_ROLE");
    bytes32 public constant ACTIONS_ROLE = keccak256("ACTIONS_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice A transfer signed by a self-controlled account's key.
    bytes32 public constant TRANSFER_TYPEHASH = keccak256(
        "TransferInstruction(uint64 security,bytes32 from,bytes32 to,uint256 amount,uint256 nonce,uint64 deadline,bytes32 ref)"
    );

    struct TransferInstruction {
        uint64 security;
        bytes32 from;
        bytes32 to;
        uint256 amount;
        uint256 nonce;
        uint64 deadline;
        bytes32 ref;
    }

    struct Holding {
        uint256 balance;
        uint256 locked;
    }

    /// @custom:storage-location erc7201:eigengold.storage.Registry
    struct RegistryStorage {
        uint64 securityCount;
        mapping(uint64 => Security) securities;
        mapping(uint64 => mapping(bytes32 => Holding)) holdings;
        mapping(uint64 => mapping(bytes32 => Checkpoints.Trace208)) balanceHistory;
        mapping(uint64 => Checkpoints.Trace208) supplyHistory;
        mapping(bytes32 => Account) accounts;
        mapping(address => bytes32) participantOf; // operator address -> participant id
        mapping(bytes32 => bool) participantActive;
        mapping(bytes32 => Lock) locks;
        uint256 lockNonce;
        mapping(bytes32 => uint256) nonces; // self-signed instruction nonces per account
    }

    // keccak256(abi.encode(uint256(keccak256("eigengold.storage.Registry")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_SLOT = 0xdb3d619150467bd27b391c7e5f696b7d7744c44840e00877ea81fecbf103a500;

    // ---- events
    event SecurityCreated(
        uint64 indexed security, bytes32 indexed code, bytes32 form, Mode mode, bytes32 termsHash, string termsCid
    );
    event SecurityStatusSet(uint64 indexed security, SecurityStatus status);
    event SecurityTermsSet(uint64 indexed security, bytes32 termsHash, string termsCid);
    event SecurityParamSet(uint64 indexed security, bytes32 indexed what, uint256 value);
    event SecurityFrozen(uint64 indexed security, bool frozen);
    event WindDownSet(uint64 indexed security, bool on);
    event AccountOpened(bytes32 indexed account, AccountKind kind, ControllerKind controller, bytes32 commitment);
    event RegistrationUpdated(bytes32 indexed account, bytes32 commitment, uint32 version);
    event ControllerSet(bytes32 indexed account, ControllerKind controller, bytes32 participant, address selfKey);
    event AccountStatusSet(bytes32 indexed account, AccountStatus status);
    event EligibilitySet(bytes32 indexed account, uint256 eligibility);
    event FallbackWalletHashSet(bytes32 indexed account, bytes32 hash);
    event Named(bytes32 indexed account, string legalName);
    event NameWithdrawn(bytes32 indexed account);
    event ParticipantSet(bytes32 indexed participant, address indexed operator, bool active);
    event Moved(
        uint64 indexed security,
        bytes32 indexed from,
        bytes32 indexed to,
        uint256 amount,
        Reason reason,
        bytes32 ref,
        uint256 fromBalance,
        uint256 toBalance
    );
    event LockPlaced(
        bytes32 indexed lockId,
        uint64 indexed security,
        bytes32 indexed account,
        uint256 amount,
        LockKind kind,
        uint64 expiry
    );
    event LockReleased(bytes32 indexed lockId);
    event LockSettled(bytes32 indexed lockId, bytes32 indexed to);
    event Reconciled(
        uint64 indexed security, bytes32 indexed account, uint256 external_, bool matched, bytes32 statementHash
    );

    // ---- errors
    error ZeroValue();
    error UnknownSecurity(uint64 security);
    error SecurityNotActive(uint64 security);
    error SecurityIsFrozen(uint64 security);
    error NotModule(uint64 security);
    error AccountExists(bytes32 account);
    error UnknownAccount(bytes32 account);
    error AccountNotActive(bytes32 account);
    error NotEligible(bytes32 account);
    error NotController(bytes32 account);
    error InsufficientFree(bytes32 account, uint256 free, uint256 amount);
    error BelowMinimumHolding(bytes32 account, uint256 balance, uint256 minimum);
    error SameAccount();
    error BadReason(Reason reason);
    error BadSignature();
    error Expired();
    error BadNonce();
    error UnknownLock(bytes32 lockId);
    error NotLockOwner(bytes32 lockId);
    error LockNotExpired(bytes32 lockId);
    error ExceedsBacking(uint64 security, uint256 supply, uint256 attested);
    error ModeMismatch(uint64 security);
    error NotExternalSubregister(bytes32 account);
    error NotWholeUnits(uint256 amount, uint256 unit);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @param admin The single default admin (the Safe + Timelock), handed over in two steps.
    /// @param adminDelay Delay for the admin hand-over.
    function initialize(address admin, uint48 adminDelay) external initializer {
        if (admin == address(0)) revert ZeroValue();
        __AccessControlDefaultAdminRules_init(adminDelay, admin);
        __EIP712_init("EigenGold Registry", "1");
        _setRoleAdmin(REGISTRAR_ROLE, TRUSTEE_ROLE); // the trustee can replace the Registrar
    }

    // =========================================================================================
    // Programme: series and documents
    // =========================================================================================

    /// @notice Create a series from its Series Supplement (Note Trust Deed cl. 3.6–3.9: a series
    /// exists only once created here; the list of series on the Registry is conclusive).
    function createSecurity(SecurityParams calldata p, string calldata termsCid)
        external
        onlyRole(ISSUER_ROLE)
        returns (uint64 id)
    {
        if (p.code == bytes32(0) || p.termsHash == bytes32(0)) revert ZeroValue();
        if (p.mode != Mode.Native && p.module == address(0)) revert ZeroValue();
        RegistryStorage storage $ = _s();
        id = ++$.securityCount;
        Security storage sec = $.securities[id];
        sec.status = SecurityStatus.Active;
        sec.kind = p.kind;
        sec.mode = p.mode;
        sec.record = p.record;
        sec.decimals = p.decimals;
        sec.module = p.module;
        sec.code = p.code;
        sec.form = p.form;
        sec.isin = p.isin;
        sec.currency = p.currency;
        sec.termsHash = p.termsHash;
        sec.minHolding = p.minHolding;
        sec.eligibilityMask = p.eligibilityMask;
        sec.maturity = p.maturity;
        emit SecurityCreated(id, p.code, p.form, p.mode, p.termsHash, termsCid);
    }

    /// @notice A supplemental Series Supplement (amended terms), after the holders' resolution or
    /// a permitted correction (Note Trust Deed cl. 14).
    function setTerms(uint64 security, bytes32 termsHash, string calldata termsCid) external onlyRole(ISSUER_ROLE) {
        if (termsHash == bytes32(0)) revert ZeroValue();
        _sec(security).termsHash = termsHash;
        emit SecurityTermsSet(security, termsHash, termsCid);
    }

    function setStatus(uint64 security, SecurityStatus status) external onlyRole(ISSUER_ROLE) {
        if (status == SecurityStatus.None) revert ZeroValue();
        _sec(security).status = status;
        emit SecurityStatusSet(security, status);
    }

    /// @notice Set a series parameter: "tradingUnit" (D30), "minHolding" (D28: the ounce equivalent of US$10 for gold
    /// Notes, reset by the Issuer; existing holdings below it are not forced out),
    /// "eligibilityMask" (selling restrictions) or "isin".
    function setParam(uint64 security, bytes32 what, uint256 value) external onlyRole(ISSUER_ROLE) {
        Security storage sec = _sec(security);
        if (what == "minHolding") sec.minHolding = value;
        else if (what == "eligibilityMask") sec.eligibilityMask = value;
        else if (what == "isin") sec.isin = bytes32(value);
        else if (what == "tradingUnit") sec.tradingUnit = value;
        else revert ZeroValue();
        emit SecurityParamSet(security, what, value);
    }

    /// @notice Wind-down mode (plan §4.3; Note Trust Deed cl. 16): holders with a fallback wallet
    /// may convert their own Notes to tokens through NoteForms.
    function setWindDown(uint64 security, bool on) external onlyRole(TRUSTEE_ROLE) {
        _sec(security).windDown = on;
        emit WindDownSet(security, on);
    }

    /// @notice Freeze a series while a corporate action runs. (In an emergency the Issuer
    /// suspends a series with `setStatus` instead.)
    function setFrozen(uint64 security, bool frozen) external onlyRole(ACTIONS_ROLE) {
        _sec(security).frozen = frozen;
        emit SecurityFrozen(security, frozen);
    }

    // =========================================================================================
    // Accounts (no personal information: commitments only)
    // =========================================================================================

    function openAccount(
        bytes32 account,
        AccountKind kind,
        ControllerKind controller,
        bytes32 participant,
        address selfKey,
        bytes32 commitment,
        bytes32 fallbackWalletHash
    ) external onlyRole(REGISTRAR_ROLE) {
        if (account == bytes32(0) || commitment == bytes32(0)) revert ZeroValue();
        RegistryStorage storage $ = _s();
        Account storage a = $.accounts[account];
        if (a.status != AccountStatus.None) revert AccountExists(account);
        a.status = AccountStatus.Active;
        a.kind = kind;
        a.commitment = commitment;
        a.version = 1;
        a.fallbackWalletHash = fallbackWalletHash;
        _setController(a, account, controller, participant, selfKey);
        emit AccountOpened(account, kind, controller, commitment);
        if (fallbackWalletHash != bytes32(0)) emit FallbackWalletHashSet(account, fallbackWalletHash);
    }

    /// @notice A new registration record (change of address, new joint holder …): a new
    /// commitment and a new version. The record itself stays with the Registrar.
    function updateRegistration(bytes32 account, bytes32 commitment) external onlyRole(REGISTRAR_ROLE) {
        if (commitment == bytes32(0)) revert ZeroValue();
        Account storage a = _acct(account);
        a.commitment = commitment;
        a.version += 1;
        emit RegistrationUpdated(account, commitment, a.version);
    }

    /// @notice Change of sponsorship (issuer-sponsored <-> participant <-> self).
    function setController(bytes32 account, ControllerKind controller, bytes32 participant, address selfKey)
        external
        onlyRole(REGISTRAR_ROLE)
    {
        _setController(_acct(account), account, controller, participant, selfKey);
    }

    function setFallbackWalletHash(bytes32 account, bytes32 hash) external onlyRole(REGISTRAR_ROLE) {
        _acct(account).fallbackWalletHash = hash;
        emit FallbackWalletHashSet(account, hash);
    }

    /// @notice The holder chose to be named (plan §6). The name is published in the `Named` event
    /// (and so stays in the chain's history for ever); the account carries the `named` flag. The
    /// portal warns and asks twice before the Registrar calls this.
    function setNamed(bytes32 account, string calldata legalName_) external onlyRole(REGISTRAR_ROLE) {
        if (bytes(legalName_).length == 0) revert ZeroValue();
        Account storage a = _acct(account);
        a.named = true;
        emit Named(account, legalName_);
    }

    /// @notice Stop showing the name from now on (the history cannot be erased): readers show a
    /// name only while the account's `named` flag is set.
    function withdrawName(bytes32 account) external onlyRole(REGISTRAR_ROLE) {
        _acct(account).named = false;
        emit NameWithdrawn(account);
    }

    function setAccountStatus(bytes32 account, AccountStatus status) external {
        if (!hasRole(REGISTRAR_ROLE, msg.sender) && !hasRole(COMPLIANCE_ROLE, msg.sender)) {
            revert AccessControlUnauthorizedAccount(msg.sender, REGISTRAR_ROLE);
        }
        if (status == AccountStatus.None) revert ZeroValue();
        _acct(account).status = status;
        emit AccountStatusSet(account, status);
    }

    function setEligibility(bytes32 account, uint256 eligibility) external onlyRole(COMPLIANCE_ROLE) {
        _acct(account).eligibility = eligibility;
        emit EligibilitySet(account, eligibility);
    }

    /// @notice Admit or remove a participant's operator address (a broker or custodian).
    function setParticipant(bytes32 participant, address operator, bool active) external onlyRole(REGISTRAR_ROLE) {
        if (participant == bytes32(0) || operator == address(0)) revert ZeroValue();
        RegistryStorage storage $ = _s();
        $.participantOf[operator] = active ? participant : bytes32(0);
        $.participantActive[participant] = active || $.participantActive[participant];
        emit ParticipantSet(participant, operator, active);
    }

    // =========================================================================================
    // Issue and cancel
    // =========================================================================================

    /// @notice Enter new holdings. Native: the Issuer. Custodied: the Issuer, within the latest
    /// signed custody statement. TwoForm: only its NoteForms module, which takes in the tokens.
    function issue(uint64 security, bytes32 to, uint256 amount, Reason reason, bytes32 ref) external {
        Security storage sec = _sec(security);
        _authoriseIssueCancel(sec, security);
        if (amount == 0) revert ZeroValue();
        if (sec.status != SecurityStatus.Active) revert SecurityNotActive(security);
        if (sec.frozen) revert SecurityIsFrozen(security);
        if (reason != Reason.Issue && reason != Reason.ConvertIn) revert BadReason(reason);
        Account storage a = _acct(to);
        if (a.status != AccountStatus.Active) revert AccountNotActive(to);
        if (a.eligibility & sec.eligibilityMask != sec.eligibilityMask) revert NotEligible(to);
        if (sec.mode == Mode.Custodied) {
            uint256 att = ICustodyBacking(sec.module).attested(security);
            if (sec.supply + amount > att) revert ExceedsBacking(security, sec.supply + amount, att);
        }
        uint256 bal = _credit(security, to, amount);
        if (bal < sec.minHolding) revert BelowMinimumHolding(to, bal, sec.minHolding);
        _setSupply(security, sec.supply + amount);
        emit Moved(security, bytes32(0), to, amount, reason, ref, 0, bal);
    }

    /// @notice Cancel holdings: conversion to the token form (NoteForms), redemption, buy-back.
    /// Never touches locked amounts; what is left must be zero or at least the minimum holding.
    function cancel(uint64 security, bytes32 from, uint256 amount, Reason reason, bytes32 ref) external {
        Security storage sec = _sec(security);
        _authoriseIssueCancel(sec, security);
        if (amount == 0) revert ZeroValue();
        if (sec.frozen) revert SecurityIsFrozen(security);
        if (reason != Reason.ConvertOut && reason != Reason.Cancel && reason != Reason.Redemption) {
            revert BadReason(reason);
        }
        _acct(from);
        uint256 bal = _debitFree(security, from, amount);
        if (bal != 0 && bal < sec.minHolding) revert BelowMinimumHolding(from, bal, sec.minHolding);
        _setSupply(security, sec.supply - amount);
        emit Moved(security, from, bytes32(0), amount, reason, ref, bal, 0);
    }

    // =========================================================================================
    // Registered transfers
    // =========================================================================================

    /// @notice A registered transfer by the Registrar (on a signed transfer form), or by the
    /// participant that sponsors `from`.
    function transfer(uint64 security, bytes32 from, bytes32 to, uint256 amount, Reason reason, bytes32 ref) external {
        bool registrar = hasRole(REGISTRAR_ROLE, msg.sender);
        if (!registrar) {
            Account storage a = _acct(from);
            if (a.controller != ControllerKind.Participant || _s().participantOf[msg.sender] != a.participant) {
                revert NotController(from);
            }
            if (reason != Reason.Transfer && reason != Reason.SubregisterMove) revert BadReason(reason);
        } else if (
            reason != Reason.Transfer && reason != Reason.OffMarket && reason != Reason.SubregisterMove
                && reason != Reason.Transmission
        ) {
            revert BadReason(reason);
        }
        _transfer(security, from, to, amount, reason, ref, reason == Reason.Transmission);
    }

    /// @notice A transfer instructed by a self-controlled account's own key (EOA or ERC-1271).
    /// Anyone may relay it.
    function transferWithSignature(TransferInstruction calldata t, bytes calldata signature) external {
        if (block.timestamp > t.deadline) revert Expired();
        RegistryStorage storage $ = _s();
        Account storage a = _acct(t.from);
        if (a.controller != ControllerKind.Self) revert NotController(t.from);
        if ($.nonces[t.from] != t.nonce) revert BadNonce();
        bytes32 digest = _hashTypedDataV4(
            keccak256(abi.encode(TRANSFER_TYPEHASH, t.security, t.from, t.to, t.amount, t.nonce, t.deadline, t.ref))
        );
        if (!SignatureChecker.isValidSignatureNow(a.selfKey, digest, signature)) revert BadSignature();
        $.nonces[t.from] = t.nonce + 1;
        _transfer(t.security, t.from, t.to, t.amount, Reason.Transfer, t.ref, false);
    }

    // =========================================================================================
    // Locks (settlement, pledge, court order)
    // =========================================================================================

    function placeLock(uint64 security, bytes32 account, uint256 amount, LockKind kind, uint64 expiry, bytes32 ref)
        external
        onlyRole(LOCKER_ROLE)
        returns (bytes32 lockId)
    {
        if (amount == 0) revert ZeroValue();
        _sec(security);
        _acct(account);
        RegistryStorage storage $ = _s();
        Holding storage h = $.holdings[security][account];
        uint256 free = h.balance - h.locked;
        if (free < amount) revert InsufficientFree(account, free, amount);
        h.locked += amount;
        lockId = keccak256(abi.encode(address(this), ++$.lockNonce));
        $.locks[lockId] = Lock(security, true, kind, expiry, msg.sender, account, amount, ref);
        emit LockPlaced(lockId, security, account, amount, kind, expiry);
    }

    /// @notice Release a lock: its owner at any time; anyone once it has expired.
    function releaseLock(bytes32 lockId) external {
        Lock storage l = _lock(lockId);
        if (msg.sender != l.owner) {
            if (l.expiry == 0 || block.timestamp <= l.expiry) revert NotLockOwner(lockId);
        }
        _unlock(l);
        emit LockReleased(lockId);
    }

    /// @notice Settle a lock by transferring the locked amount (DvP completion). Its owner only.
    function settleLocked(bytes32 lockId, bytes32 to, Reason reason, bytes32 ref) external {
        Lock storage l = _lock(lockId);
        if (msg.sender != l.owner) revert NotLockOwner(lockId);
        if (reason != Reason.Settlement && reason != Reason.Transfer) revert BadReason(reason);
        (uint64 security, bytes32 from, uint256 amount) = (l.security, l.account, l.amount);
        _unlock(l);
        _transfer(security, from, to, amount, reason, ref, false);
        emit LockSettled(lockId, to);
    }

    // =========================================================================================
    // Corporate actions (CorporateActions module)
    // =========================================================================================

    /// @notice Corporate-action debit: ignores eligibility, the freeze it runs under and the
    /// minimum holding; locks shrink to fit what is left.
    function actionDebit(uint64 security, bytes32 account, uint256 amount, bytes32 ref)
        external
        onlyRole(ACTIONS_ROLE)
    {
        Security storage sec = _sec(security);
        RegistryStorage storage $ = _s();
        Holding storage h = $.holdings[security][account];
        uint256 bal = h.balance - amount; // reverts if more than held
        h.balance = bal;
        if (h.locked > bal) h.locked = bal;
        _checkpoint(security, account, bal);
        _setSupply(security, sec.supply - amount);
        emit Moved(security, account, bytes32(0), amount, Reason.CorporateAction, ref, bal, 0);
    }

    function actionCredit(uint64 security, bytes32 account, uint256 amount, bytes32 ref)
        external
        onlyRole(ACTIONS_ROLE)
    {
        Security storage sec = _sec(security);
        if (_s().accounts[account].status == AccountStatus.None) revert UnknownAccount(account);
        uint256 bal = _credit(security, account, amount);
        _setSupply(security, sec.supply + amount);
        emit Moved(security, bytes32(0), account, amount, Reason.CorporateAction, ref, 0, bal);
    }

    // =========================================================================================
    // Rectification (court order or dual-approved correction; the Rectifications module)
    // =========================================================================================

    /// @notice Make a correction the Rectifications module has had proposed and approved by two
    /// different rectifiers. `from` zero creates an omitted entry; `to` zero removes one made in
    /// error. A creation or removal changes supply: never on a TwoForm series, whose supply must
    /// match the token form's backing.
    function rectify(uint64 security, bytes32 from, bytes32 to, uint256 amount, bytes32 ref)
        external
        onlyRole(RECTIFIER_ROLE)
    {
        Security storage sec = _sec(security);
        RegistryStorage storage $ = _s();
        uint256 fromBal;
        uint256 toBal;
        if (from != bytes32(0)) {
            Holding storage h = $.holdings[security][from];
            fromBal = h.balance - amount;
            h.balance = fromBal;
            if (h.locked > fromBal) h.locked = fromBal;
            _checkpoint(security, from, fromBal);
        }
        if (to != bytes32(0)) {
            _acct(to);
            toBal = _credit(security, to, amount);
        }
        if (from == bytes32(0) || to == bytes32(0)) {
            if (sec.mode == Mode.TwoForm) revert ModeMismatch(security);
            _setSupply(security, from == bytes32(0) ? sec.supply + amount : sec.supply - amount);
        }
        emit Moved(security, from, to, amount, Reason.Rectification, ref, fromBal, toBal);
    }

    // =========================================================================================
    // Reconciliation
    // =========================================================================================

    /// @notice The daily check of an external subregister (CHESS, CDN, Austraclear, an ICSD)
    /// against that system's own statement (plan §12.1). A break locks the account, so nothing
    /// moves in or out until the Registrar clears it.
    function reconcile(uint64 security, bytes32 account, uint256 externalBalance, bytes32 statementHash)
        external
        onlyRole(REGISTRAR_ROLE)
        returns (bool matched)
    {
        Account storage a = _acct(account);
        if (a.kind != AccountKind.ExternalSubregister) revert NotExternalSubregister(account);
        matched = _s().holdings[security][account].balance == externalBalance;
        if (!matched && a.status == AccountStatus.Active) {
            a.status = AccountStatus.Locked;
            emit AccountStatusSet(account, AccountStatus.Locked);
        }
        emit Reconciled(security, account, externalBalance, matched, statementHash);
    }

    // =========================================================================================
    // Views
    // =========================================================================================

    function getSecurity(uint64 id) external view returns (Security memory) {
        return _s().securities[id];
    }

    function securityCount() external view returns (uint64) {
        return _s().securityCount;
    }

    function getAccount(bytes32 id) external view returns (Account memory) {
        return _s().accounts[id];
    }

    function balanceOf(uint64 sec, bytes32 acct) external view returns (uint256) {
        return _s().holdings[sec][acct].balance;
    }

    function lockedOf(uint64 sec, bytes32 acct) external view returns (uint256) {
        return _s().holdings[sec][acct].locked;
    }

    function supplyOf(uint64 sec) external view returns (uint256) {
        return _s().securities[sec].supply;
    }

    /// @notice The balance on the register at the END of `blockNumber` (record dates).
    function balanceOfAt(uint64 sec, bytes32 acct, uint256 blockNumber) external view returns (uint256) {
        return _s().balanceHistory[sec][acct].upperLookupRecent(uint48(blockNumber));
    }

    function supplyAt(uint64 sec, uint256 blockNumber) external view returns (uint256) {
        return _s().supplyHistory[sec].upperLookupRecent(uint48(blockNumber));
    }

    function lockInfo(bytes32 lockId) external view returns (Lock memory) {
        return _s().locks[lockId];
    }

    function nonces(bytes32 acct) external view returns (uint256) {
        return _s().nonces[acct];
    }

    function participantOf(address operator) external view returns (bytes32) {
        return _s().participantOf[operator];
    }

    /// @notice May `who` instruct movements out of `acct`? The Registrar always; otherwise the
    /// account's own controller (its participant's operator, or its self key).
    function isController(bytes32 acct, address who) public view returns (bool) {
        if (hasRole(REGISTRAR_ROLE, who)) return true;
        RegistryStorage storage $ = _s();
        Account storage a = $.accounts[acct];
        if (a.status == AccountStatus.None) return false;
        if (a.controller == ControllerKind.Participant) {
            return a.participant != bytes32(0) && $.participantOf[who] == a.participant;
        }
        if (a.controller == ControllerKind.Self) return who == a.selfKey;
        return false;
    }

    // =========================================================================================
    // Internals
    // =========================================================================================

    function _transfer(
        uint64 security,
        bytes32 from,
        bytes32 to,
        uint256 amount,
        Reason reason,
        bytes32 ref,
        bool transmission
    ) private {
        if (amount == 0) revert ZeroValue();
        if (from == to) revert SameAccount();
        Security storage sec = _sec(security);
        if (sec.status != SecurityStatus.Active) revert SecurityNotActive(security);
        if (sec.frozen) revert SecurityIsFrozen(security);
        Account storage fa = _acct(from);
        // transmission moves a deceased or bankrupt holder's entry to its representative
        if (fa.status != AccountStatus.Active && !(transmission && fa.status == AccountStatus.Transmission)) {
            revert AccountNotActive(from);
        }
        Account storage ta = _acct(to);
        if (ta.status != AccountStatus.Active) revert AccountNotActive(to);
        if (ta.eligibility & sec.eligibilityMask != sec.eligibilityMask) revert NotEligible(to);
        // D30: an exchange subregister holds whole trading units only (1/1000 oz for Vault Notes)
        uint256 unit = sec.tradingUnit;
        if (
            unit != 0 && amount % unit != 0
                && (fa.kind == AccountKind.ExternalSubregister || ta.kind == AccountKind.ExternalSubregister)
        ) revert NotWholeUnits(amount, unit);
        uint256 fromBal = _debitFree(security, from, amount);
        uint256 toBal = _credit(security, to, amount);
        uint256 min = sec.minHolding;
        if (fromBal != 0 && fromBal < min) revert BelowMinimumHolding(from, fromBal, min);
        if (toBal < min) revert BelowMinimumHolding(to, toBal, min);
        emit Moved(security, from, to, amount, reason, ref, fromBal, toBal);
    }

    function _debitFree(uint64 security, bytes32 acct, uint256 amount) private returns (uint256 bal) {
        RegistryStorage storage $ = _s();
        Holding storage h = $.holdings[security][acct];
        uint256 free = h.balance - h.locked;
        if (free < amount) revert InsufficientFree(acct, free, amount);
        bal = h.balance - amount;
        h.balance = bal;
        _checkpoint(security, acct, bal);
    }

    function _credit(uint64 security, bytes32 acct, uint256 amount) private returns (uint256 bal) {
        RegistryStorage storage $ = _s();
        Holding storage h = $.holdings[security][acct];
        bal = h.balance + amount;
        h.balance = bal;
        _checkpoint(security, acct, bal);
    }

    function _setSupply(uint64 security, uint256 supply) private {
        RegistryStorage storage $ = _s();
        $.securities[security].supply = supply;
        $.supplyHistory[security].push(uint48(block.number), uint208(supply));
    }

    function _checkpoint(uint64 security, bytes32 acct, uint256 bal) private {
        _s().balanceHistory[security][acct].push(uint48(block.number), uint208(bal));
    }

    function _unlock(Lock storage l) private {
        Holding storage h = _s().holdings[l.security][l.account];
        // a corporate action may have shrunk the lock to fit; never unlock more than is locked
        h.locked -= l.amount < h.locked ? l.amount : h.locked;
        l.active = false;
    }

    function _authoriseIssueCancel(Security storage sec, uint64 security) private view {
        if (sec.mode == Mode.TwoForm) {
            if (msg.sender != sec.module) revert NotModule(security);
        } else {
            _checkRole(ISSUER_ROLE);
        }
    }

    function _setController(
        Account storage a,
        bytes32 account,
        ControllerKind controller,
        bytes32 participant,
        address selfKey
    ) private {
        if (controller == ControllerKind.Participant && participant == bytes32(0)) revert ZeroValue();
        if (controller == ControllerKind.Self && selfKey == address(0)) revert ZeroValue();
        a.controller = controller;
        a.participant = controller == ControllerKind.Participant ? participant : bytes32(0);
        a.selfKey = controller == ControllerKind.Self ? selfKey : address(0);
        emit ControllerSet(account, controller, a.participant, a.selfKey);
    }

    function _sec(uint64 id) private view returns (Security storage sec) {
        sec = _s().securities[id];
        if (sec.status == SecurityStatus.None) revert UnknownSecurity(id);
    }

    function _acct(bytes32 id) private view returns (Account storage a) {
        a = _s().accounts[id];
        if (a.status == AccountStatus.None) revert UnknownAccount(id);
    }

    function _lock(bytes32 id) private view returns (Lock storage l) {
        l = _s().locks[id];
        if (!l.active) revert UnknownLock(id);
    }

    function _s() private pure returns (RegistryStorage storage $) {
        assembly {
            $.slot := STORAGE_SLOT
        }
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}
}
