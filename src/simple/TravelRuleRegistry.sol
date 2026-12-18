// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {AccessControlDefaultAdminRulesUpgradeable} from
    "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlDefaultAdminRulesUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";

import {ITransferCompliance, ISanctionsOracle} from "./ISimpleToken.sol";

/// @title TravelRuleRegistry
/// @notice The separate compliance contract for EigenGold's simple ERC-20 tokens: one
/// contract, shared by every token, answering three questions on each movement.
///   1. Sanctions: is the sender or recipient sanctioned? Asked of a pluggable oracle (the
///      Chainalysis on-chain oracle, or EigenGold's SanctionsGate in front of several
///      providers). Fail-closed: an oracle that reverts counts as "sanctioned".
///   2. Compliance blocklist: has our compliance officer blocked the address?
///   3. FATF Travel Rule (in Australia, the AML/CTF Act as amended): a holder-to-holder
///      transfer at or above the token's threshold needs a record pre-cleared by our Travel
///      Rule provider relay: the IVMS101 payload hash, both VASP identifiers, a nonce and an
///      expiry. Each record is consumed exactly once, and only by the token it names.
/// Infrastructure addresses (Uniswap v3 pools and routers, the v4 PoolManager, the
/// Universal Router, Permit2, our own desk) can be made EXEMPT from the Travel Rule per
/// token, so swaps work; sanctions and the blocklist still apply to the end user on both legs.
///
/// Rules: only the token itself
/// can consume its own records (records are keyed by the calling token); a token with no
/// policy is not blocked by the Travel Rule; two identical transfers need two records
/// (nonce); expired records are skipped without relying on a reverted write.
/// @custom:security-contact security@eigenearth.xyz
contract TravelRuleRegistry is ITransferCompliance, AccessControlDefaultAdminRulesUpgradeable, UUPSUpgradeable {
    /// @notice Sets per-token policies (registration, threshold) and the exempt list.
    bytes32 public constant POLICY_ROLE = keccak256("POLICY_ROLE");
    /// @notice The Travel Rule provider relay: posts pre-cleared records.
    bytes32 public constant PRECLEARER_ROLE = keccak256("PRECLEARER_ROLE");
    /// @notice Maintains the compliance blocklist.
    bytes32 public constant COMPLIANCE_OFFICER_ROLE = keccak256("COMPLIANCE_OFFICER_ROLE");
    /// @notice Authorises upgrades. Held by the timelock.
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice The guardian (the owner's Safe; owner, 4 December 2026): revokes an operational role at once, without
    /// the timelock. It can't grant, upgrade or touch the admin; granting stays the timelock's (its delay).
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @notice The guardian may not revoke this role (the admin's and the upgrader's stay with the timelock).
    error GuardianCannotRevoke(bytes32 role);

    /// @notice One pre-cleared transfer.
    struct Record {
        address token;
        address from;
        address to;
        uint256 amount;
        bytes32 ivms101Hash;
        bytes32 originatorVasp;
        bytes32 beneficiaryVasp;
        uint64 expiry;
        bool consumed;
    }

    /// @notice A token's Travel Rule policy.
    struct Policy {
        bool registered;
        uint256 threshold; // in token units; 0 = Travel Rule off for this token
    }

    /// @custom:storage-location erc7201:eigengold.storage.TravelRuleRegistry
    struct RegistryStorage {
        address sanctionsOracle;
        mapping(address token => Policy) policy;
        mapping(address token => mapping(address account => bool)) exempt;
        mapping(address account => bool) blocked;
        mapping(bytes32 recordId => Record) records;
        mapping(bytes32 transferKey => bytes32[]) queue;
        mapping(bytes32 transferKey => uint256) head;
    }

    /// @dev keccak256(abi.encode(uint256(keccak256("eigengold.storage.TravelRuleRegistry")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_SLOT = 0x39f09e70406bc7f475463e7683a07cabdf23900c80ddc340d10ee2788b843000;

    function _s() private pure returns (RegistryStorage storage $) {
        assembly ("memory-safe") {
            $.slot := STORAGE_SLOT
        }
    }

    /// @notice A token's policy set.
    event PolicySet(address indexed token, bool indexed registered, uint256 threshold);
    /// @notice An address made exempt (or not) from the Travel Rule for a token.
    event ExemptSet(address indexed token, address indexed account, bool indexed exempt);
    /// @notice An address added to or removed from the compliance blocklist.
    event BlockedSet(address indexed account, bool indexed blocked, address indexed officer);
    /// @notice The sanctions oracle changed (address(0) = no oracle).
    event SanctionsOracleSet(address indexed previous, address indexed current);
    /// @notice A transfer pre-cleared.
    event Precleared(
        bytes32 indexed recordId,
        address indexed token,
        address indexed from,
        address to,
        uint256 amount,
        bytes32 ivms101Hash,
        bytes32 originatorVasp,
        bytes32 beneficiaryVasp,
        uint64 expiry
    );
    /// @notice A pre-cleared record used by its transfer.
    event Consumed(bytes32 indexed recordId, address indexed token, address indexed from, address to, uint256 amount);

    /// @notice The address is sanctioned (or the oracle failed, which counts as sanctioned).
    error Sanctioned(address account);
    /// @notice The address is on the compliance blocklist.
    error Blocked(address account);
    /// @notice A transfer at or above the threshold has no valid pre-cleared record.
    error TravelRuleRecordMissing(address token, address from, address to, uint256 amount);
    /// @notice A zero value where one is required.
    error ZeroValue();
    /// @notice A record with this id exists already.
    error RecordExists(bytes32 recordId);
    /// @notice The expiry is not in the future.
    error BadExpiry(uint64 expiry);
    /// @notice The caller is not a registered token.
    error NotRegisteredToken(address caller);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice Initialise behind a proxy.
    /// @param admin The single default admin (Safe + Timelock in production).
    /// @param adminDelay The two-step admin hand-over delay.
    /// @param sanctionsOracle_ The sanctions oracle (address(0) = none yet).
    function initialize(address admin, uint48 adminDelay, address sanctionsOracle_) external initializer {
        if (admin == address(0)) revert ZeroValue();
        __AccessControlDefaultAdminRules_init(adminDelay, admin);
        _s().sanctionsOracle = sanctionsOracle_;
        emit SanctionsOracleSet(address(0), sanctionsOracle_);
    }

    // ------------------------------------------------------------------ admin

    /// @notice Register a token and set its Travel Rule threshold, in token units.
    /// @param token The token.
    /// @param registered True: the token may consume records here.
    /// @param threshold The threshold in token units (0 = Travel Rule off for this token).
    function setPolicy(address token, bool registered, uint256 threshold) public onlyRole(POLICY_ROLE) {
        if (token == address(0)) revert ZeroValue();
        _s().policy[token] = Policy(registered, threshold);
        emit PolicySet(token, registered, threshold);
    }

    /// @notice Same as `setPolicy`, with the threshold in WHOLE tokens, scaled by the token's
    /// own `decimals()` (never assumed).
    /// @param token The token.
    /// @param wholeTokens The threshold in whole tokens.
    function setPolicyWhole(address token, uint256 wholeTokens) external onlyRole(POLICY_ROLE) {
        setPolicy(token, true, wholeTokens * 10 ** IERC20Metadata(token).decimals());
    }

    /// @notice Make an infrastructure address exempt from the Travel Rule for a token (pools,
    /// routers, the v4 PoolManager, Permit2, our desk). Sanctions and the blocklist still apply.
    /// @param token The token.
    /// @param account The address.
    /// @param exempt_ True to exempt.
    function setExempt(address token, address account, bool exempt_) external onlyRole(POLICY_ROLE) {
        if (token == address(0) || account == address(0)) revert ZeroValue();
        _s().exempt[token][account] = exempt_;
        emit ExemptSet(token, account, exempt_);
    }

    /// @notice Add or remove an address on the compliance blocklist (all tokens).
    /// @param account The address.
    /// @param blocked_ True to block.
    function setBlocked(address account, bool blocked_) external onlyRole(COMPLIANCE_OFFICER_ROLE) {
        _s().blocked[account] = blocked_;
        emit BlockedSet(account, blocked_, msg.sender);
    }

    /// @notice Set the sanctions oracle (the Chainalysis oracle, or a SanctionsGate).
    /// @param oracle The oracle (address(0) = none).
    function setSanctionsOracle(address oracle) external onlyRole(DEFAULT_ADMIN_ROLE) {
        RegistryStorage storage $ = _s();
        emit SanctionsOracleSet($.sanctionsOracle, oracle);
        $.sanctionsOracle = oracle;
    }

    /// @notice Pre-clear one transfer with its Travel Rule data (hashes only on-chain).
    /// @param token The token.
    /// @param from The sender.
    /// @param to The recipient.
    /// @param amount The exact amount, in token units.
    /// @param ivms101Hash The hash of the IVMS101 payload exchanged between the VASPs.
    /// @param originatorVasp The originator VASP's identifier.
    /// @param beneficiaryVasp The beneficiary VASP's identifier.
    /// @param expiry When the record lapses (unix seconds).
    /// @param nonce A nonce, so two identical transfers need two records.
    /// @return recordId keccak256(token, from, to, amount, nonce).
    function preclear(
        address token,
        address from,
        address to,
        uint256 amount,
        bytes32 ivms101Hash,
        bytes32 originatorVasp,
        bytes32 beneficiaryVasp,
        uint64 expiry,
        uint256 nonce
    ) external onlyRole(PRECLEARER_ROLE) returns (bytes32 recordId) {
        if (token == address(0) || from == address(0) || to == address(0) || amount == 0 || ivms101Hash == 0) {
            revert ZeroValue();
        }
        if (expiry <= block.timestamp) revert BadExpiry(expiry);
        RegistryStorage storage $ = _s();
        recordId = keccak256(abi.encode(token, from, to, amount, nonce));
        if ($.records[recordId].token != address(0)) revert RecordExists(recordId);
        $.records[recordId] =
            Record(token, from, to, amount, ivms101Hash, originatorVasp, beneficiaryVasp, expiry, false);
        $.queue[_key(token, from, to, amount)].push(recordId);
        emit Precleared(recordId, token, from, to, amount, ivms101Hash, originatorVasp, beneficiaryVasp, expiry);
    }

    // ------------------------------------------------------------ the checks

    /// @inheritdoc ITransferCompliance
    /// @dev `msg.sender` is the token. A caller that is not a registered token gets the
    /// sanctions and blocklist checks but never the Travel Rule, and can consume nothing.
    function checkTransfer(address from, address to, uint256 amount) external {
        _checkParty(from);
        _checkParty(to);
        address token = msg.sender;
        if (!_required(token, from, to, amount)) return;
        RegistryStorage storage $ = _s();
        bytes32 k = _key(token, from, to, amount);
        bytes32 id = _firstValid(k);
        if (id == 0) revert TravelRuleRecordMissing(token, from, to, amount);
        $.records[id].consumed = true;
        bytes32[] storage q = $.queue[k];
        uint256 h = $.head[k];
        while (h < q.length && ($.records[q[h]].consumed || $.records[q[h]].expiry < block.timestamp)) ++h;
        $.head[k] = h;
        emit Consumed(id, token, from, to, amount);
    }

    /// @inheritdoc ITransferCompliance
    function checkRecipient(address to) external view {
        _checkParty(to);
    }

    /// @inheritdoc ITransferCompliance
    function canTransfer(address token, address from, address to, uint256 amount) external view returns (bool) {
        if (_isBlockedOrSanctioned(from) || _isBlockedOrSanctioned(to)) return false;
        if (!_required(token, from, to, amount)) return true;
        return _firstValid(_key(token, from, to, amount)) != 0;
    }

    // ------------------------------------------------------------------ views

    /// @notice A token's policy.
    function policyOf(address token) external view returns (Policy memory) {
        return _s().policy[token];
    }

    /// @notice True if `account` is exempt from the Travel Rule for `token`.
    function isExempt(address token, address account) external view returns (bool) {
        return _s().exempt[token][account];
    }

    /// @notice True if `account` is on the compliance blocklist.
    function isBlocked(address account) external view returns (bool) {
        return _s().blocked[account];
    }

    /// @notice The sanctions oracle.
    function sanctionsOracle() external view returns (address) {
        return _s().sanctionsOracle;
    }

    /// @notice A record by id.
    function getRecord(bytes32 recordId) external view returns (Record memory) {
        return _s().records[recordId];
    }

    /// @notice True if a transfer of this shape needs a pre-cleared record.
    function isRequired(address token, address from, address to, uint256 amount) external view returns (bool) {
        return _required(token, from, to, amount);
    }

    // --------------------------------------------------------------- internal

    function _checkParty(address account) private view {
        if (_s().blocked[account]) revert Blocked(account);
        if (_sanctioned(account)) revert Sanctioned(account);
    }

    function _isBlockedOrSanctioned(address account) private view returns (bool) {
        return _s().blocked[account] || _sanctioned(account);
    }

    /// @dev Fail-closed: an oracle that reverts (or returns garbage) counts as "sanctioned".
    function _sanctioned(address account) private view returns (bool) {
        address o = _s().sanctionsOracle;
        if (o == address(0)) return false;
        try ISanctionsOracle(o).isSanctioned(account) returns (bool s) {
            return s;
        } catch {
            return true;
        }
    }

    function _required(address token, address from, address to, uint256 amount) private view returns (bool) {
        RegistryStorage storage $ = _s();
        Policy storage p = $.policy[token];
        if (!p.registered || p.threshold == 0 || amount < p.threshold) return false;
        return !$.exempt[token][from] && !$.exempt[token][to];
    }

    function _firstValid(bytes32 k) private view returns (bytes32) {
        RegistryStorage storage $ = _s();
        bytes32[] storage q = $.queue[k];
        for (uint256 i = $.head[k]; i < q.length; ++i) {
            Record storage r = $.records[q[i]];
            if (!r.consumed && r.expiry >= block.timestamp) return q[i];
        }
        return 0;
    }

    function _key(address token, address from, address to, uint256 amount) private pure returns (bytes32) {
        return keccak256(abi.encode(token, from, to, amount));
    }

    /// @notice The guardian's instant revoke of `role` from `account` (never DEFAULT_ADMIN_ROLE or UPGRADER_ROLE).
    /// Granting is not the guardian's: it goes through the timelock.
    function guardianRevoke(bytes32 role, address account) external onlyRole(GUARDIAN_ROLE) {
        if (role == DEFAULT_ADMIN_ROLE || role == UPGRADER_ROLE) revert GuardianCannotRevoke(role);
        _revokeRole(role, account);
    }

    /// @inheritdoc UUPSUpgradeable
    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}
}
