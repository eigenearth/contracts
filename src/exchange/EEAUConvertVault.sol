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
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

/// @title EEAUConvertVault
/// @notice "One address": the receive address of Reserve Capital Holdings' on-chain exchange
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
contract EEAUConvertVault is AccessControlDefaultAdminRulesUpgradeable, UUPSUpgradeable {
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

    /// @dev Reserved storage for upgrades.
    uint256[49] private __gap;

    /// @notice A receipt's funds released by the fulfiller (to RCH on fulfilment, or to the sender
    /// on a refund). Correlates 1:1 with the fulfiller's `Fulfilled` / `Refunded` event.
    event FulfilmentReleased(
        bytes32 indexed receiptKey, address indexed asset, address indexed to, uint256 amount, address by
    );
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

/// @title EEAUConvertVaultFactory
/// @notice Deploys each vault as an ERC-1967 (UUPS) proxy with CREATE2, salt =
/// keccak256(bytes(target symbol)), and EMPTY proxy init data, then initialises it in the same
/// transaction (no front-runnable window). With empty init data the vault address depends only on
/// (this factory, the symbol, the implementation), so it is the same on every chain if:
///   1. this factory sits at the same address on every chain (deterministic deployer, fixed salt,
///      same `owner_`);
///   2. the EEAUConvertVault implementation sits at the same address on every chain;
///   3. the target has the same symbol ("EEAU", "USDC", "USDT").
/// Bridged USDT on some chains uses another symbol (e.g. "USD₮0"), which gives a different
/// address there; the server publishes the address per chain.
contract EEAUConvertVaultFactory {
    /// @notice The only address that may deploy vaults (the same on every chain).
    address public immutable owner;

    /// @notice A vault deployed.
    event VaultDeployed(
        address indexed vault,
        address indexed target,
        address indexed implementation,
        string targetSymbol,
        bytes32 salt,
        address admin
    );

    /// @notice The caller is not the owner.
    error NotOwner();
    /// @notice A zero address.
    error ZeroAddress();
    /// @notice An empty symbol.
    error EmptySymbol();
    /// @notice The symbol passed is not the target's own symbol.
    error SymbolMismatch(string expected, string actual);
    /// @notice A vault exists at the predicted address already.
    error VaultAlreadyDeployed(address vault);

    /// @param owner_ The deploy owner.
    constructor(address owner_) {
        if (owner_ == address(0)) revert ZeroAddress();
        owner = owner_;
    }

    /// @notice Deploy and initialise the vault for `target` at the deterministic address.
    /// @param implementation The EEAUConvertVault implementation.
    /// @param target What the vault converts into.
    /// @param admin The vault's admin.
    /// @param adminDelay The admin hand-over delay.
    /// @param targetSymbol Must equal `target.symbol()`: the salt is the symbol.
    /// @return vault The vault (proxy) address.
    function deployVault(
        address implementation,
        address target,
        address admin,
        uint48 adminDelay,
        string calldata targetSymbol
    ) external returns (address vault) {
        if (msg.sender != owner) revert NotOwner();
        if (implementation == address(0) || target == address(0)) revert ZeroAddress();
        if (bytes(targetSymbol).length == 0) revert EmptySymbol();
        string memory actual = IERC20Metadata(target).symbol();
        if (keccak256(bytes(actual)) != keccak256(bytes(targetSymbol))) revert SymbolMismatch(targetSymbol, actual);

        bytes32 salt = keccak256(bytes(targetSymbol));
        address predicted = computeVaultAddress(implementation, targetSymbol);
        if (predicted.code.length != 0) revert VaultAlreadyDeployed(predicted);

        vault = address(new ERC1967Proxy{salt: salt}(implementation, ""));
        EEAUConvertVault(payable(vault)).initialize(admin, adminDelay, target);
        emit VaultDeployed(vault, target, implementation, targetSymbol, salt, admin);
    }

    /// @notice The vault address for `targetSymbol` (chain-independent given the parity rules above).
    /// @param implementation The EEAUConvertVault implementation.
    /// @param targetSymbol The target's symbol.
    /// @return The predicted address.
    function computeVaultAddress(address implementation, string calldata targetSymbol)
        public
        view
        returns (address)
    {
        if (bytes(targetSymbol).length == 0) revert EmptySymbol();
        bytes32 salt = keccak256(bytes(targetSymbol));
        bytes32 initCodeHash =
            keccak256(abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(implementation, bytes(""))));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initCodeHash)))));
    }
}
