// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {AccessControlDefaultAdminRulesUpgradeable} from
    "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlDefaultAdminRulesUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {Registry} from "./Registry.sol";
import {Security, SecurityStatus, Mode} from "./RegistryTypes.sol";

enum ActionKind {
    Conversion, // source -> target at a ratio (the D24 vault roll: Gold Notes -> Vault Notes)
    Distribution, // in kind: credit target pro rata to source holdings (recovery Notes)
    Split, // source == target, credit only
    Consolidation, // source == target, debit only
    Redemption // debit every holding, credit nothing (cash paid off-chain)

}

/// @title CorporateActions
/// @notice The corporate-action engine (docs/GOLD_NOTES_PLAN.md §7.5; Note Trust Deed cl. 9–11).
///
/// **Balance actions.** An action moves every holder of `source` by its share of fixed totals:
/// `debitTotal` of source and `creditTotal` of target. The shares are fixed by the holdings when
/// the action is announced, and the source series stays frozen until the action finishes. Holders
/// are processed in batches by anyone (a keeper), each at most once.
///
/// Rounding is **cumulative**: after processing holdings worth B of the basis, the total debited
/// is floor(B × debitTotal ÷ basis), and likewise for credits. So when every holder is done,
/// exactly debitTotal and creditTotal have moved, to the base unit, and no holder is more than
/// one base unit from its exact share. That is what keeps a TwoForm series' Note supply equal to
/// the form address's tokens after a roll.
///
/// **Cash actions** (coupons on Conventional Notes, distributions). The entitlement list is fixed
/// at a record block, as a Merkle root of (account, amount) whose leaves anyone can check against
/// `Registry.balanceOfAt`. The cash is paid off-chain, and the paying agent records each payment.
///
/// A TwoForm series can only be the source or target of an action announced by its own module
/// (NoteForms). That stops anyone creating Notes that have no tokens behind them.
/// @custom:security-contact security@eigenearth.xyz
contract CorporateActions is AccessControlDefaultAdminRulesUpgradeable, UUPSUpgradeable {
    bytes32 public constant ANNOUNCER_ROLE = keccak256("ANNOUNCER_ROLE");
    bytes32 public constant PAYING_AGENT_ROLE = keccak256("PAYING_AGENT_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    struct Action {
        ActionKind kind;
        bool active;
        bool finished;
        uint64 source;
        uint64 target;
        uint64 recordBlock;
        uint256 debitTotal;
        uint256 creditTotal;
        uint256 basisTotal;
        uint256 basisDone;
        uint256 debitDone;
        uint256 creditDone;
        bytes32 ref;
    }

    struct CashAction {
        uint64 security;
        uint64 recordBlock;
        bytes32 currency;
        bytes32 root;
        uint256 total;
        uint256 paid;
        bytes32 ref;
    }

    /// @custom:storage-location erc7201:eigengold.storage.CorporateActions
    struct ActionsStorage {
        Registry registry;
        uint256 count;
        mapping(uint256 => Action) actions;
        mapping(uint256 => mapping(bytes32 account => bool)) processed;
        uint256 cashCount;
        mapping(uint256 => CashAction) cash;
        mapping(uint256 => mapping(bytes32 account => bool)) paid;
        // ---- appended (security review REG-04, 8 December 2026)
        mapping(uint64 security => uint256) creditingActions; // running actions that credit this series (as target)
    }

    // keccak256(abi.encode(uint256(keccak256("eigengold.storage.CorporateActions")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_SLOT = 0x36424c4fcaded3f0ffab436ee4ebdcb90ce7b29c0ea1c73632cf3d76a6717100;

    event Announced(
        uint256 indexed id,
        ActionKind kind,
        uint64 indexed source,
        uint64 indexed target,
        uint256 debitTotal,
        uint256 creditTotal,
        uint256 basis,
        bytes32 ref
    );
    event Processed(uint256 indexed id, bytes32 indexed account, uint256 basis, uint256 debit, uint256 credit);
    event Finished(uint256 indexed id);
    event CashAnnounced(
        uint256 indexed id,
        uint64 indexed security,
        uint64 recordBlock,
        bytes32 currency,
        uint256 total,
        bytes32 root,
        string cid
    );
    event PaymentConfirmed(uint256 indexed id, bytes32 indexed account, uint256 amount, bytes32 paymentRef);

    error ZeroValue();
    error BadAction();
    error NotModule(uint64 security);
    error Frozen(uint64 security);
    error NotActive(uint256 id);
    error Incomplete(uint256 id, uint256 done, uint256 basis);
    error AlreadyPaid(bytes32 account);
    error BadProof();
    error OverPaid();
    /// @notice A running action already credits this series: it may not be the source of a new action (REG-04).
    error TargetBusy(uint64 security);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin, uint48 adminDelay, Registry registry_) external initializer {
        if (admin == address(0) || address(registry_) == address(0)) revert ZeroValue();
        __AccessControlDefaultAdminRules_init(adminDelay, admin);
        _s().registry = registry_;
    }

    // =========================================================================================
    // Balance actions
    // =========================================================================================

    function announce(
        ActionKind kind,
        uint64 source,
        uint64 target,
        uint256 debitTotal,
        uint256 creditTotal,
        bytes32 ref
    ) external onlyRole(ANNOUNCER_ROLE) returns (uint256 id) {
        ActionsStorage storage $ = _s();
        Registry r = $.registry;
        Security memory src = r.getSecurity(source);
        if (src.status == SecurityStatus.None) revert BadAction();
        if (src.frozen) revert Frozen(source);
        // REG-04: a series that a running action credits can't start an action of its own (its holdings would move
        // under the new action's fixed basis), and a frozen series (its own action running) can't be credited.
        if ($.creditingActions[source] != 0) revert TargetBusy(source);
        if (src.mode == Mode.TwoForm && msg.sender != src.module) revert NotModule(source);
        if (creditTotal != 0) {
            Security memory tgt = r.getSecurity(target);
            if (tgt.status == SecurityStatus.None) revert BadAction();
            if (tgt.mode == Mode.TwoForm && msg.sender != tgt.module) revert NotModule(target);
            if (target != source && tgt.frozen) revert Frozen(target);
        }
        uint256 basis = src.supply;
        if (basis == 0 || debitTotal > basis || (debitTotal == 0 && creditTotal == 0)) revert BadAction();
        if (kind == ActionKind.Conversion && (source == target || debitTotal == 0 || creditTotal == 0)) {
            revert BadAction();
        }
        if (kind == ActionKind.Distribution && (source == target || debitTotal != 0)) revert BadAction();
        if (kind == ActionKind.Split && (source != target || debitTotal != 0)) revert BadAction();
        if (kind == ActionKind.Consolidation && (source != target || creditTotal != 0)) revert BadAction();
        if (kind == ActionKind.Redemption && (debitTotal != basis || creditTotal != 0)) revert BadAction();

        id = ++$.count;
        $.actions[id] = Action({
            kind: kind,
            active: true,
            finished: false,
            source: source,
            target: target,
            recordBlock: uint64(block.number),
            debitTotal: debitTotal,
            creditTotal: creditTotal,
            basisTotal: basis,
            basisDone: 0,
            debitDone: 0,
            creditDone: 0,
            ref: ref
        });
        r.setFrozen(source, true);
        if (creditTotal != 0 && target != source) $.creditingActions[target] += 1;
        emit Announced(id, kind, source, target, debitTotal, creditTotal, basis, ref);
    }

    /// @notice Process holders (anyone may). Each holder at most once; repeats are skipped.
    function process(uint256 id, bytes32[] calldata accounts) external {
        ActionsStorage storage $ = _s();
        Action storage a = $.actions[id];
        if (!a.active) revert NotActive(id);
        Registry r = $.registry;
        for (uint256 i; i < accounts.length; ++i) {
            bytes32 acct = accounts[i];
            if ($.processed[id][acct]) continue;
            $.processed[id][acct] = true;
            uint256 b = r.balanceOf(a.source, acct);
            if (b == 0) continue;
            uint256 done = a.basisDone + b;
            a.basisDone = done;
            uint256 d = Math.mulDiv(done, a.debitTotal, a.basisTotal) - a.debitDone;
            uint256 c = Math.mulDiv(done, a.creditTotal, a.basisTotal) - a.creditDone;
            a.debitDone += d;
            a.creditDone += c;
            if (d != 0) r.actionDebit(a.source, acct, d, a.ref);
            if (c != 0) r.actionCredit(a.target, acct, c, a.ref);
            emit Processed(id, acct, b, d, c);
        }
    }

    /// @notice Finish once every holding in the basis is processed: exactly the totals have moved.
    function finish(uint256 id) external {
        ActionsStorage storage $ = _s();
        Action storage a = $.actions[id];
        if (!a.active) revert NotActive(id);
        if (a.basisDone != a.basisTotal) revert Incomplete(id, a.basisDone, a.basisTotal);
        a.active = false;
        a.finished = true;
        $.registry.setFrozen(a.source, false);
        if (a.creditTotal != 0 && a.target != a.source) $.creditingActions[a.target] -= 1;
        emit Finished(id);
    }

    // =========================================================================================
    // Cash actions
    // =========================================================================================

    /// @notice Fix a cash entitlement list at `recordBlock` (a coupon, a distribution, a
    /// redemption payment). `root` is the Merkle root of (account, amount) leaves; the list is on
    /// IPFS at `cid`, pseudonymous.
    function announceCash(
        uint64 security,
        uint64 recordBlock,
        bytes32 currency,
        uint256 total,
        bytes32 root,
        bytes32 ref,
        string calldata cid
    ) external onlyRole(ANNOUNCER_ROLE) returns (uint256 id) {
        if (total == 0 || root == bytes32(0) || recordBlock >= block.number) revert ZeroValue();
        ActionsStorage storage $ = _s();
        if ($.registry.getSecurity(security).status == SecurityStatus.None) revert BadAction();
        id = ++$.cashCount;
        $.cash[id] = CashAction(security, recordBlock, currency, root, total, 0, ref);
        emit CashAnnounced(id, security, recordBlock, currency, total, root, cid);
    }

    /// @notice The paying agent records that an entitlement has been paid.
    function confirmPayment(uint256 id, bytes32 account, uint256 amount, bytes32[] calldata proof, bytes32 paymentRef)
        external
        onlyRole(PAYING_AGENT_ROLE)
    {
        ActionsStorage storage $ = _s();
        CashAction storage c = $.cash[id];
        if (c.root == bytes32(0)) revert NotActive(id);
        if ($.paid[id][account]) revert AlreadyPaid(account);
        bytes32 leaf = keccak256(bytes.concat(keccak256(abi.encode(account, amount))));
        if (!MerkleProof.verify(proof, c.root, leaf)) revert BadProof();
        if (c.paid + amount > c.total) revert OverPaid();
        $.paid[id][account] = true;
        c.paid += amount;
        emit PaymentConfirmed(id, account, amount, paymentRef);
    }

    // =========================================================================================
    // Views
    // =========================================================================================

    function action(uint256 id) external view returns (Action memory) {
        return _s().actions[id];
    }

    function cashAction(uint256 id) external view returns (CashAction memory) {
        return _s().cash[id];
    }

    function isProcessed(uint256 id, bytes32 account) external view returns (bool) {
        return _s().processed[id][account];
    }

    function isPaid(uint256 id, bytes32 account) external view returns (bool) {
        return _s().paid[id][account];
    }

    function _s() private pure returns (ActionsStorage storage $) {
        assembly {
            $.slot := STORAGE_SLOT
        }
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}
}
