// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
// Adapted from crypto-deposit ConvertVaultUpgradeable (MIT, docs/AUTO_CONVERT_MINT.md).
pragma solidity 0.8.26;

import {AccessControlDefaultAdminRulesUpgradeable} from
    "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlDefaultAdminRulesUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";

/// @title EEAUConvertVaultV2
/// @notice The second implementation of the convert vaults (each an ERC-1967 UUPS proxy made by
/// EEAUConvertVaultFactory): EEAUConvertVault plus the security review's fix SR-04 (docs/SECURITY_REVIEW.md v0.2), by
/// upgrade through the 24-hour timelock after launch. The launch deploys src/exchange/EEAUConvertVault.sol unchanged,
/// and the vault addresses do not change (the factory's CREATE2 address depends on the FIRST implementation only).
///
/// New in V2 (8 December 2026): **a deposit the chain itself records.** {deposit} pulls the customer's coins and
/// records (sender, asset, amount, time) under a deposit id. EEAUConvertFulfillerV2 fulfils or refunds a recorded
/// deposit by its id only ({releaseDeposit}): the payout is the recorded amount, a refund goes to the recorded
/// sender, and each deposit moves once, so the server's key can neither refund another customer's deposit to
/// itself nor pay inventory against an invented receipt. Plain transfers (an exchange withdrawal, say) still arrive
/// and are still settled on the server's word ({releaseForFulfilment}), but that path can never touch the coins of
/// a recorded deposit still pending (`pendingDeposits`), and the fulfiller caps it per day.
/// Below, V1's description, unchanged:
///
/// (V1) "One address": the receive address of Reserve Capital Holdings' on-chain exchange
/// (D26). The vault's `target` is WHAT YOU GET, set once and never changed:
///   - the **buy vault** (target = EEAU): send USDC or USDT, receive EEAU at the gold price plus
///     a disclosed spread;
///   - a **sell-back vault** (target = USDC or USDT): send EEAU, receive that stablecoin at the
///     gold price less a disclosed spread (docs/INVEST_FLOW.md §6.1).
/// One vault per target per chain, at the same CREATE2 address on every chain (see
/// {EEAUConvertVaultFactory}).
///
/// An ERC-20 transfer runs no code at the recipient, so the vault cannot see what arrives. The
/// eigengold server indexes `Transfer(*, vault, amount)` on each eligible asset and drives
/// {EEAUConvertFulfiller}; the chain's own Transfer log is the receipt.
///
/// **Raw ETH is refused** in the sender's wallet (`receive` and `fallback` revert). ETH forced in
/// (selfdestruct) can only be swept by the admin and creates no obligation.
///
/// **The only two doors that move funds:**
///   - {sweep}: DEFAULT_ADMIN_ROLE (the Safe + Timelock): recovery of non-eligible tokens and
///     forced ETH, and quarantine batches;
///   - {releaseForFulfilment}: FULFILLER_ROLE, held by the EEAUConvertFulfiller contract only.
///     It moves a receipt's funds to RCH (fulfilment) or back to the sender (refund). The
///     fulfiller's per-receipt status makes each receipt move at most once.
///
/// **Compliance.** For a sell-back vault the vault holds EEAU, so its EEAU movements pass the
/// EEAU compliance hook (blocklist and sanctions on both sides). The vault should be Travel Rule
/// EXEMPT for EEAU (`TravelRuleRegistry.setExempt(EEAU, vault, true)`): it is RCH's own receiving
/// infrastructure, not a holder; RCH keeps the customer's identity and the IVMS101 data in its
/// own books. Sanctions and the blocklist still apply to the customer on both legs.
/// @custom:security-contact security@eigenearth.xyz
contract EEAUConvertVaultV2 is AccessControlDefaultAdminRulesUpgradeable, UUPSUpgradeable, ReentrancyGuardTransient {
    using SafeERC20 for IERC20;

    /// @notice Held by the EEAUConvertFulfiller contract: the only caller of {releaseForFulfilment}.
    bytes32 public constant FULFILLER_ROLE = keccak256("FULFILLER_ROLE");
    /// @notice Authorises upgrades. Held by the timelock.
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice The guardian (the owner's Safe; owner, 4 December 2026): revokes an operational role at once, without
    /// the timelock. It can't grant, upgrade or touch the admin; granting stays the timelock's (its delay).
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @notice The guardian may not revoke this role (the admin's and the upgrader's stay with the timelock).
    error GuardianCannotRevoke(bytes32 role);

    /// @notice What this vault converts INTO (EEAU for the buy vault; a stablecoin for a
    /// sell-back vault). Set once in {initialize}; there is no setter: the address is the promise.
    address public target;

    // ---- V2 storage (8 Dec 2026): appended after `target`, in what was the gap's first three slots (1 to 3); the gap
    // shrinks from 49 to 46 and still ends at slot 49 (script/check_storage_layout.py).

    /// @notice A deposit's state: none, pending (in the vault), released (paid on or refunded, once).
    enum DepositStatus {
        None,
        Pending,
        Released
    }

    /// @notice A deposit the vault recorded itself (SR-04).
    struct Deposit {
        address sender;
        uint64 at; // block time of the deposit (a signed quote's expiry is checked against it)
        DepositStatus status;
        address asset;
        uint256 amount;
    }

    /// @notice Recorded deposits, by id (1, 2, 3 …).
    mapping(uint256 id => Deposit) private _deposits;
    /// @notice The last deposit id.
    uint256 public depositCount;
    /// @notice Coins of recorded deposits still pending, per asset: the unrecorded path can never take them.
    mapping(address asset => uint256) public pendingDeposits;

    /// @dev Reserved storage for upgrades.
    uint256[46] private __gap;

    /// @notice A receipt's funds released by the fulfiller (to RCH on fulfilment, or to the sender
    /// on a refund). Correlates 1:1 with the fulfiller's `Fulfilled` / `Refunded` event.
    event FulfilmentReleased(
        bytes32 indexed receiptKey, address indexed asset, address indexed to, uint256 amount, address by
    );
    /// @notice A deposit recorded (V2).
    event Deposited(uint256 indexed id, address indexed sender, address indexed asset, uint256 amount);
    /// @notice A recorded deposit released by the fulfiller (V2): paid on to RCH, or refunded to its sender.
    event DepositReleased(uint256 indexed id, address indexed asset, address indexed to, uint256 amount, address by);
    /// @notice A recorded deposit forfeited by the admin under a case file.
    event DepositForfeited(uint256 indexed id, address indexed to, bytes32 caseRef);
    /// @notice An admin recovery sweep (`asset == address(0)` is native ETH).
    event Swept(address indexed asset, address indexed to, uint256 amount, address indexed by);

    /// @notice A zero address.
    error ZeroAddress();
    /// @notice A zero amount.
    error ZeroAmount();
    /// @notice Raw ETH is refused (the send fails in the sender's wallet).
    error EthNotAccepted();
    /// @notice No function by that selector.
    error UnknownFunction();
    /// @notice The ETH sweep failed.
    error EthTransferFailed();
    /// @notice The token took a fee or paid short on the way in.
    error FeeOnTransfer(uint256 expected, uint256 received);
    /// @notice No pending deposit under that id.
    error NotPending(uint256 id);
    /// @notice The release would take coins of recorded deposits still pending.
    error WouldTakeRecordedDeposits(address asset, uint256 amount, uint256 free);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice Initialise behind a proxy (the factory calls this in the deploying transaction).
    /// @param admin The single default admin (Safe + Timelock in production).
    /// @param adminDelay The two-step admin hand-over delay.
    /// @param target_ What the vault converts into: EEAU, or a stablecoin for a sell-back vault.
    function initialize(address admin, uint48 adminDelay, address target_) external initializer {
        if (admin == address(0) || target_ == address(0)) revert ZeroAddress();
        __AccessControlDefaultAdminRules_init(adminDelay, admin);
        _grantRole(UPGRADER_ROLE, admin);
        target = target_;
    }

    /// @notice The implementation's version (V1 has no such function).
    function version() external pure returns (uint256) {
        return 2;
    }

    /// @notice Deposit `amount` of `asset` (approve this vault first): recorded on chain under the returned id, which
    /// the fulfiller settles by id (SR-04). The asset's eligibility is the fulfiller's check, as for a transfer.
    function deposit(address asset, uint256 amount) external nonReentrant returns (uint256 id) {
        if (asset == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        uint256 before = IERC20(asset).balanceOf(address(this));
        IERC20(asset).safeTransferFrom(msg.sender, address(this), amount);
        uint256 got = IERC20(asset).balanceOf(address(this)) - before;
        if (got != amount) revert FeeOnTransfer(amount, got);
        id = ++depositCount;
        _deposits[id] = Deposit({
            sender: msg.sender,
            at: uint64(block.timestamp),
            status: DepositStatus.Pending,
            asset: asset,
            amount: amount
        });
        pendingDeposits[asset] += amount;
        emit Deposited(id, msg.sender, asset, amount);
    }

    /// @notice A recorded deposit.
    function depositOf(uint256 id) external view returns (Deposit memory) {
        return _deposits[id];
    }

    /// @notice Release a recorded deposit, whole and once, to `to` (the fulfiller decides: RCH on a fulfilment, the
    /// recorded sender on a refund). FULFILLER_ROLE (the EEAUConvertFulfillerV2 contract) only.
    function releaseDeposit(uint256 id, address to) external onlyRole(FULFILLER_ROLE) nonReentrant returns (Deposit memory d) {
        d = _releaseDeposit(id, to);
    }

    /// @notice A recorded deposit whose sender may not be paid (blocked, sanctioned) goes, whole, to an address named
    /// in a case file. Admin only (the timelock). (On the vault, not the fulfiller, to keep the fulfiller under the
    /// EIP-170 size limit.) The fulfiller then refuses the deposit as no longer pending.
    function forfeitDeposit(uint256 id, address to, bytes32 caseRef)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
        nonReentrant
        returns (Deposit memory d)
    {
        d = _releaseDeposit(id, to);
        emit DepositForfeited(id, to, caseRef);
    }

    function _releaseDeposit(uint256 id, address to) private returns (Deposit memory d) {
        if (to == address(0)) revert ZeroAddress();
        Deposit storage s = _deposits[id];
        if (s.status != DepositStatus.Pending) revert NotPending(id);
        s.status = DepositStatus.Released;
        pendingDeposits[s.asset] -= s.amount;
        d = s;
        IERC20(d.asset).safeTransfer(to, d.amount);
        emit DepositReleased(id, d.asset, to, d.amount, msg.sender);
    }

    /// @notice Refuses raw ETH.
    receive() external payable {
        revert EthNotAccepted();
    }

    /// @notice Refuses unknown calls (and ETH sent with data).
    fallback() external payable {
        revert UnknownFunction();
    }

    /// @notice Admin recovery sweep (non-eligible tokens, forced ETH, quarantine batches).
    /// Every sweep is reconciled off-chain against the quarantine ledger.
    /// @param token The token (address(0) = native ETH).
    /// @param to The recipient.
    /// @param amount The amount.
    function sweep(address token, address to, uint256 amount) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        if (token == address(0)) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert EthTransferFailed();
        } else {
            IERC20(token).safeTransfer(to, amount);
        }
        emit Swept(token, to, amount, msg.sender);
    }

    /// @notice Release a receipt's funds (fulfilment to RCH, or refund to the sender).
    /// @dev FULFILLER_ROLE only. Exactly-once is enforced by the fulfiller's receipt status.
    /// @param receiptKey keccak256(chainId, txHash, logIndex) of the inbound Transfer.
    /// @param asset The token released.
    /// @param to The recipient.
    /// @param amount The amount, in `asset` units.
    function releaseForFulfilment(bytes32 receiptKey, address asset, address to, uint256 amount)
        external
        onlyRole(FULFILLER_ROLE)
    {
        if (asset == address(0) || to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        uint256 bal = IERC20(asset).balanceOf(address(this));
        uint256 reserved = pendingDeposits[asset];
        uint256 free = bal > reserved ? bal - reserved : 0;
        if (amount > free) revert WouldTakeRecordedDeposits(asset, amount, free); // V2 (SR-04)
        IERC20(asset).safeTransfer(to, amount);
        emit FulfilmentReleased(receiptKey, asset, to, amount, msg.sender);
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
