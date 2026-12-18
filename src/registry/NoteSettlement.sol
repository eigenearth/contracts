// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {AccessControlDefaultAdminRulesUpgradeable} from
    "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlDefaultAdminRulesUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

import {Registry} from "./Registry.sol";
import {Security, SecurityStatus, Account, AccountStatus, LockKind, Reason} from "./RegistryTypes.sol";

/// @title NoteSettlement
/// @notice Delivery against payment for Notes (docs/GOLD_NOTES_PLAN.md §7.4; subscription
/// agreement cl. 6). The seller's Notes are locked on the Registry when a settlement is opened;
/// they move to the buyer only when payment is made:
///   - **fiat** (A$ by RTGS/NPP, US$ by SWIFT): `threshold` distinct payment confirmers (the
///     settlement bank's or the Registrar's operators, dual control by default) confirm receipt;
///   - **stablecoin**: `payAndSettle` pulls the price to the seller's payee and moves the Notes
///     in the same transaction.
/// If nothing happens by the deadline, anyone may expire the settlement and the lock is released.
/// @custom:security-contact security@eigenearth.xyz
contract NoteSettlement is AccessControlDefaultAdminRulesUpgradeable, UUPSUpgradeable, ReentrancyGuardTransient {
    using SafeERC20 for IERC20;

    bytes32 public constant PAYMENT_CONFIRMER_ROLE = keccak256("PAYMENT_CONFIRMER_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    enum Status {
        None,
        Open,
        Settled,
        Expired,
        Cancelled
    }

    struct Settlement {
        uint64 security;
        Status status;
        uint8 confirmations;
        uint64 deadline;
        bytes32 seller;
        bytes32 buyer;
        uint256 amount;
        bytes32 lockId;
        address payToken; // zero: fiat
        uint256 price; // payToken base units (stablecoin), or informational for fiat
        address payee; // the seller's wallet for stablecoin settlement
        bytes32 ref;
    }

    /// @custom:storage-location erc7201:eigengold.storage.NoteSettlement
    struct SettlementStorage {
        Registry registry;
        uint8 threshold;
        uint256 count;
        mapping(uint256 => Settlement) settlements;
        mapping(uint256 => mapping(address => bool)) confirmed;
    }

    // keccak256(abi.encode(uint256(keccak256("eigengold.storage.NoteSettlement")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_SLOT = 0xf12881f576726c120322fad548fa044382148a000058b53630fc89d2e11c3d00;

    event Opened(
        uint256 indexed id,
        uint64 indexed security,
        bytes32 indexed seller,
        bytes32 buyer,
        uint256 amount,
        address payToken,
        uint256 price
    );
    event PaymentConfirmed(uint256 indexed id, address indexed confirmer, uint8 confirmations);
    event Settled(uint256 indexed id);
    event Expired(uint256 indexed id);
    event Cancelled(uint256 indexed id);
    event ThresholdSet(uint8 threshold);

    error ZeroValue();
    error NotController(bytes32 account);
    error BuyerNotEligible(bytes32 account);
    error NotOpen(uint256 id);
    error PastDeadline(uint256 id);
    error NotExpired(uint256 id);
    error AlreadyConfirmed();
    error WrongRail(uint256 id);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin, uint48 adminDelay, Registry registry_, uint8 threshold_) external initializer {
        if (admin == address(0) || address(registry_) == address(0) || threshold_ == 0) revert ZeroValue();
        __AccessControlDefaultAdminRules_init(adminDelay, admin);
        SettlementStorage storage $ = _s();
        $.registry = registry_;
        $.threshold = threshold_;
        emit ThresholdSet(threshold_);
    }

    function setThreshold(uint8 threshold_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (threshold_ == 0) revert ZeroValue();
        _s().threshold = threshold_;
        emit ThresholdSet(threshold_);
    }

    /// @notice Open a settlement and lock the seller's Notes. The seller's controller (the
    /// Registrar, its participant or its own key) opens it; the buyer must be able to receive now,
    /// so a paid trade can't fail on eligibility later.
    function open(
        uint64 security,
        bytes32 seller,
        bytes32 buyer,
        uint256 amount,
        address payToken,
        uint256 price,
        address payee,
        uint64 deadline,
        bytes32 ref
    ) external returns (uint256 id) {
        SettlementStorage storage $ = _s();
        Registry r = $.registry;
        if (amount == 0 || deadline <= block.timestamp) revert ZeroValue();
        if (payToken != address(0) && (payee == address(0) || price == 0)) revert ZeroValue();
        if (!r.isController(seller, msg.sender)) revert NotController(seller);
        Security memory sec = r.getSecurity(security);
        Account memory b = r.getAccount(buyer);
        if (b.status != AccountStatus.Active || b.eligibility & sec.eligibilityMask != sec.eligibilityMask) {
            revert BuyerNotEligible(buyer);
        }
        bytes32 lockId = r.placeLock(security, seller, amount, LockKind.Settlement, deadline, ref);
        id = ++$.count;
        $.settlements[id] =
            Settlement(security, Status.Open, 0, deadline, seller, buyer, amount, lockId, payToken, price, payee, ref);
        emit Opened(id, security, seller, buyer, amount, payToken, price);
    }

    /// @notice A payment confirmer confirms the fiat payment arrived. At the threshold the Notes move.
    function confirmFiat(uint256 id) external onlyRole(PAYMENT_CONFIRMER_ROLE) nonReentrant {
        SettlementStorage storage $ = _s();
        Settlement storage s = _open(id);
        if (s.payToken != address(0)) revert WrongRail(id);
        if ($.confirmed[id][msg.sender]) revert AlreadyConfirmed();
        $.confirmed[id][msg.sender] = true;
        s.confirmations += 1;
        emit PaymentConfirmed(id, msg.sender, s.confirmations);
        if (s.confirmations >= $.threshold) _settle(id, s);
    }

    /// @notice Stablecoin DvP: the payer pays the seller's payee and the Notes move, atomically.
    function payAndSettle(uint256 id) external nonReentrant {
        Settlement storage s = _open(id);
        if (s.payToken == address(0)) revert WrongRail(id);
        IERC20(s.payToken).safeTransferFrom(msg.sender, s.payee, s.price);
        _settle(id, s);
    }

    /// @notice After the deadline, anyone may expire an unpaid settlement; the lock is released.
    function expire(uint256 id) external {
        Settlement storage s = _s().settlements[id];
        if (s.status != Status.Open) revert NotOpen(id);
        if (block.timestamp <= s.deadline) revert NotExpired(id);
        s.status = Status.Expired;
        _release(s.lockId);
        emit Expired(id);
    }

    /// @notice The Registrar, or the seller's controller before any payment confirmation, cancels.
    function cancel(uint256 id) external {
        SettlementStorage storage $ = _s();
        Settlement storage s = $.settlements[id];
        if (s.status != Status.Open) revert NotOpen(id);
        bool registrar = $.registry.hasRole($.registry.REGISTRAR_ROLE(), msg.sender);
        if (!registrar && (s.confirmations != 0 || !$.registry.isController(s.seller, msg.sender))) {
            revert NotController(s.seller);
        }
        s.status = Status.Cancelled;
        _release(s.lockId);
        emit Cancelled(id);
    }

    function settlement(uint256 id) external view returns (Settlement memory) {
        return _s().settlements[id];
    }

    function threshold() external view returns (uint8) {
        return _s().threshold;
    }

    function _settle(uint256 id, Settlement storage s) private {
        s.status = Status.Settled;
        _s().registry.settleLocked(s.lockId, s.buyer, Reason.Settlement, s.ref);
        emit Settled(id);
    }

    function _release(bytes32 lockId) private {
        Registry r = _s().registry;
        // the lock may already be gone (released by anyone after its expiry)
        if (r.lockInfo(lockId).active) r.releaseLock(lockId);
    }

    function _open(uint256 id) private view returns (Settlement storage s) {
        s = _s().settlements[id];
        if (s.status != Status.Open) revert NotOpen(id);
        if (block.timestamp > s.deadline) revert PastDeadline(id);
    }

    function _s() private pure returns (SettlementStorage storage $) {
        assembly {
            $.slot := STORAGE_SLOT
        }
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}
}
