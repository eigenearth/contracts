// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {ERC20Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC20/ERC20Upgradeable.sol";
import {ERC20PermitUpgradeable} from
    "@openzeppelin/contracts-upgradeable/token/ERC20/extensions/ERC20PermitUpgradeable.sol";
import {AccessControlDefaultAdminRulesUpgradeable} from
    "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlDefaultAdminRulesUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

import {ITransferCompliance, IReserveOracle} from "./ISimpleToken.sol";

/// @title EigenTokenV2
/// @notice The second implementation of the EigenToken proxies (EEAU and the vintages): EigenToken plus the security
/// review's fixes (docs/SECURITY_REVIEW.md v0.2), by UUPS upgrade through the 24-hour timelock after launch; the
/// launch deploys src/simple/EigenToken.sol unchanged. Storage is unchanged (no new field). New in V2 (8 Dec 2026):
///   - **SR-12.** Lifting the EMERGENCY pause needs the admin (the timelock) or the guardian (the owner's Safe); the
///     hot PAUSER key can pause but no longer unpause. A ROLLER still lifts only its roll pause.
///   - **PC-3.** While a roll round runs (`rollPaused`), no balance changes but the roll's own burns: mints (a
///     bridge fulfil or refund, a Treasury twin issue) and forced transfers (restitution, wallet recovery) revert
///     RollInProgress, so a balance cannot roll twice and the round always completes.
/// Below, V1's description, unchanged:
///
/// (V1) A plain ERC-20 for EigenGold's vintage tokens (EEAU2028 …) and the vault token
/// (EEAU), built as the SIMPLE alternative to the ERC-3643 (T-REX) stack so the two can be
/// compared (docs/TOKEN_STANDARD_COMPARISON.md). Any wallet, exchange or pool can hold and
/// move it. The issuer keeps the controls a regulated, asset-backed token needs:
///   - roles, not one owner key: MINTER, BURNER, PAUSER, ENFORCER, UPGRADER, and exactly one
///     DEFAULT_ADMIN handed over in two steps with a delay (the Safe + Timelock);
///   - per-minter mint allowances, an optional supply cap and, for EEAU, an optional reserve
///     check so supply can never exceed the attested vault holdings;
///   - pause (emergency role), whole-wallet freeze, partial freeze, forced transfer and wallet
///     recovery for enforcement (EnforcementAgent);
///   - a blocklist that stops a blocked address both SENDING and RECEIVING;
///   - an optional allow-list ("gated") mode, for vintage tokens if required;
///   - one external compliance contract (sanctions, compliance blocklist, Travel Rule), called
///     from the single `_update` hook, failing closed.
///
/// Every movement of tokens (transfer, transferFrom, permit-then-transferFrom, mint, burn,
/// forced transfer, recovery) goes through `_update`; the operation in progress is carried
/// in transient storage (EIP-1153) so the one hook applies the right rules to each.
///
/// ERC-3643 compatibility: the functions EigenGold's contracts call on a T-REX token exist
/// here with the same names and signatures (mint, burn, pause, freeze …), and this contract
/// also answers the identity-registry calls they make (see "Identity-registry shim"), so
/// HoldbackEscrow, EnforcementAgent, VaultRoll, EEAUFacility, TokenBridge and
/// CommodityDeliveryService run unchanged on either token.
/// @dev UUPS, ERC-7201 namespaced storage for this contract's own state,
/// custom errors, EIP-2612 permit (plus an ERC-1271 overload for smart-contract wallets) and
/// EIP-5267 `eip712Domain()` from OpenZeppelin v5.
/// @custom:security-contact security@eigenearth.xyz
contract EigenTokenV2 is
    ERC20Upgradeable,
    ERC20PermitUpgradeable,
    AccessControlDefaultAdminRulesUpgradeable,
    UUPSUpgradeable
{
    // ------------------------------------------------------------------ roles

    /// @notice May mint, within its own mint allowance.
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    /// @notice May burn from any wallet (redemption, settlement cancellation, rolls).
    bytes32 public constant BURNER_ROLE = keccak256("BURNER_ROLE");
    /// @notice May pause and unpause holder transfers. An emergency role: it must not wait on the timelock.
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    /// @notice Freezes, forced transfers and recovery: the actions that move or lock a holder's tokens.
    bytes32 public constant ENFORCER_ROLE = keccak256("ENFORCER_ROLE");
    /// @notice The allow-list (add, remove) and the blocklist (block, unblock) only: it gates who may
    /// hold and transfer, and can never move, freeze or burn a balance. The server's KYC signer holds
    /// this role and never ENFORCER, so a stolen server key cannot force-transfer anyone's tokens.
    bytes32 public constant ALLOWLIST_ROLE = keccak256("ALLOWLIST_ROLE");
    /// @notice Authorises upgrades. Held by the timelock.
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice The guardian (the owner's Safe; owner, 4 December 2026): revokes an operational role at once, without
    /// the timelock. It can't grant, upgrade or touch the admin; granting stays the timelock's (its delay).
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @notice The guardian may not revoke this role (the admin's and the upgrader's stay with the timelock).
    error GuardianCannotRevoke(bytes32 role);

    /// @notice The vault-roll contract (D24): may set the ROLL pause, which stops holder
    /// transfers (including pool swaps) while a roll round runs, without touching the
    /// emergency pause. A ROLLER calling the ERC-3643 `pause()`/`unpause()` sets the roll
    /// pause, so VaultRoll runs unchanged on this token.
    bytes32 public constant ROLLER_ROLE = keccak256("ROLLER_ROLE");

    /// @dev EIP-2612 permit type hash (OpenZeppelin keeps its copy private).
    bytes32 private constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");

    // ---------------------------------------------------------- transient keys

    /// @dev Transient slot holding the operation in progress (see OP_*). keccak256("eigengold.EigenToken.op") - 1.
    bytes32 private constant OP_SLOT = 0x57c2da8446aee91393538f02ea051f364859c064b034964dbdd463654c83cf77;
    /// @dev Transient reentrancy lock for the compliance call. keccak256("eigengold.EigenToken.lock") - 1.
    bytes32 private constant LOCK_SLOT = 0x610311566ecacdf37c442992910caf2ddb59704bf5d5ff898c8f5c93c7eb13d4;

    uint256 private constant OP_TRANSFER = 0; // default: a holder's transfer, transferFrom or permit flow
    uint256 private constant OP_MINT = 1;
    uint256 private constant OP_BURN = 2;
    uint256 private constant OP_FORCED = 3;

    // ------------------------------------------------------------------ storage

    /// @custom:storage-location erc7201:eigengold.storage.EigenToken
    struct EigenTokenStorage {
        uint8 decimals;
        bool gated;
        bool emergencyPaused;
        bool rollPaused;
        address compliance;
        address reserveOracle;
        uint64 reserveMaxAge;
        uint256 supplyCap;
        mapping(address account => bool) frozen;
        mapping(address account => uint256) frozenTokens;
        mapping(address account => bool) blocked;
        mapping(address account => bool) listed;
        mapping(address account => address) identity;
        mapping(address account => uint16) country;
        mapping(address minter => uint256) mintAllowance;
    }

    /// @dev keccak256(abi.encode(uint256(keccak256("eigengold.storage.EigenToken")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_SLOT = 0x1fe01e62fca18ff9a32883dd75732c0fd5badd0b193a302e68c9a941abf59500;

    function _s() private pure returns (EigenTokenStorage storage $) {
        assembly ("memory-safe") {
            $.slot := STORAGE_SLOT
        }
    }

    // ------------------------------------------------------------------ events

    /// @notice Tokens minted, with a reference for the general ledger (order id, bar-list hash, roll round).
    event Minted(address indexed minter, address indexed to, uint256 amount, bytes32 indexed ref);
    /// @notice Tokens burned, with a reference for the general ledger.
    event Burned(address indexed burner, address indexed from, uint256 amount, bytes32 indexed ref);
    /// @notice Part of a wallet's balance frozen (ERC-3643 event name and shape).
    event TokensFrozen(address indexed userAddress, uint256 amount);
    /// @notice Part of a wallet's balance unfrozen (ERC-3643 event name and shape).
    event TokensUnfrozen(address indexed userAddress, uint256 amount);
    /// @notice A whole wallet frozen or unfrozen (ERC-3643 event name and shape).
    event AddressFrozen(address indexed userAddress, bool indexed isFrozen, address indexed owner);
    /// @notice An enforcement transfer, with balances before and after for the case file.
    event ForcedTransfer(
        address indexed enforcer,
        address indexed from,
        address indexed to,
        uint256 amount,
        uint256 fromBefore,
        uint256 fromAfter,
        uint256 toBefore,
        uint256 toAfter
    );
    /// @notice A lost wallet's balance, frozen amount and freeze moved to a new wallet.
    event RecoverySuccess(address indexed lostWallet, address indexed newWallet, address indexed investorOnchainID);
    /// @notice An address added to or removed from the token's blocklist.
    event BlockedSet(address indexed account, bool indexed blocked, address indexed enforcer);
    /// @notice An address added to the allow-list (ERC-3643 identity-registry event name).
    event IdentityRegistered(address indexed investorAddress, address indexed identity);
    /// @notice An address removed from the allow-list and blocked (ERC-3643 identity-registry event name).
    event IdentityRemoved(address indexed investorAddress, address indexed identity);
    /// @notice The compliance contract changed.
    event ComplianceSet(address indexed previous, address indexed current);
    /// @notice Allow-list mode switched on or off.
    event GatedSet(bool indexed gated);
    /// @notice The supply cap changed (0 = none).
    event SupplyCapSet(uint256 previous, uint256 current);
    /// @notice The reserve oracle or its maximum age changed (address(0) = no reserve check).
    event ReserveOracleSet(address indexed oracle, uint64 maxAge);
    /// @notice A minter's allowance set by the admin.
    event MintAllowanceSet(address indexed minter, uint256 previous, uint256 current);
    /// @notice The emergency pause switched on (OpenZeppelin Pausable event shape).
    event Paused(address indexed account);
    /// @notice The emergency pause lifted (OpenZeppelin Pausable event shape).
    event Unpaused(address indexed account);
    /// @notice The roll-scoped pause set or lifted by the roll contract.
    event RollPauseSet(bool indexed paused, address indexed roller);
    /// @notice An ERC-3643-style agent added or removed (grants or revokes the operational roles).
    event AgentSet(address indexed agent, bool indexed added);

    // ------------------------------------------------------------------ errors

    /// @notice The address is blocked by the issuer or the compliance contract.
    error AddressBlocked(address account);
    /// @notice A whole-wallet freeze is in force on this address.
    error WalletFrozen(address account);
    /// @notice The wallet's free (unfrozen) balance is too small.
    error InsufficientFreeBalance(address account, uint256 free, uint256 needed);
    /// @notice The wallet's total balance is too small.
    error InsufficientBalance(address account, uint256 balance, uint256 needed);
    /// @notice Allow-list mode is on and the recipient is not on it.
    error NotAllowListed(address account);
    /// @notice Tokens sent to the token contract itself.
    error TransferToToken();
    /// @notice No compliance contract (or one with no code) is set: movements fail closed.
    error ComplianceNotSet();
    /// @notice The compliance contract reverted without a reason: movements fail closed.
    error ComplianceFailed();
    /// @notice Holder transfers are stopped by the emergency pause.
    error EnforcedPause();
    /// @notice Unpause asked for while not paused, or pause while already paused.
    error ExpectedPause();
    /// @notice Holder transfers are stopped while a vault-roll round runs.
    error RollInProgress();
    /// @notice The caller holds neither PAUSER_ROLE nor ROLLER_ROLE.
    error NotPauserOrRoller(address account);
    /// @notice V2: only the admin or the guardian lifts the emergency pause (SR-12).
    error NotAdminOrGuardian(address account);
    /// @notice Re-entry into the token during the compliance call.
    error ReentrantCall();
    /// @notice The minter's allowance is too small.
    error MintAllowanceExceeded(address minter, uint256 allowance, uint256 needed);
    /// @notice The mint would take supply above the cap.
    error SupplyCapExceeded(uint256 cap, uint256 newSupply);
    /// @notice The mint would take supply above the attested reserve.
    error ReserveExceeded(uint256 reserve, uint256 newSupply);
    /// @notice The reserve attestation is older than the maximum age.
    error ReserveStale(uint64 updatedAt, uint64 maxAge);
    /// @notice The reserve oracle could not be read: mints fail closed.
    error ReserveUnavailable();
    /// @notice Zero address or zero amount where one is required.
    error ZeroValue();
    /// @notice The partial freeze would exceed the balance, or the unfreeze the frozen amount.
    error BadFreezeAmount(address account, uint256 amount);
    /// @notice A recovery from a wallet with no tokens.
    error NothingToRecover(address lostWallet);

    // ------------------------------------------------------------------ setup

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice Initialise the token behind its proxy.
    /// @param name_ Token name.
    /// @param symbol_ Token symbol (EEAU, EEAU2028 …; docs/TOKEN_NAMES.md).
    /// @param decimals_ Decimals (never assumed elsewhere; read with `decimals()`).
    /// @param admin The single default admin (in production, the Safe + Timelock).
    /// @param adminDelay The delay for handing the admin role over (two steps).
    /// @param compliance_ The compliance contract (required for any transfer or mint).
    /// @param gated_ Allow-list mode: only allow-listed wallets may receive.
    function initialize(
        string calldata name_,
        string calldata symbol_,
        uint8 decimals_,
        address admin,
        uint48 adminDelay,
        address compliance_,
        bool gated_
    ) external initializer {
        if (admin == address(0)) revert ZeroValue();
        __ERC20_init(name_, symbol_);
        __ERC20Permit_init(name_);
        __AccessControlDefaultAdminRules_init(adminDelay, admin);
        EigenTokenStorage storage $ = _s();
        $.decimals = decimals_;
        $.compliance = compliance_;
        $.gated = gated_;
        emit ComplianceSet(address(0), compliance_);
        emit GatedSet(gated_);
    }

    /// @notice The implementation's version (V1 has no such function).
    function version() external pure returns (uint256) {
        return 2;
    }

    /// @inheritdoc ERC20Upgradeable
    function decimals() public view override returns (uint8) {
        return _s().decimals;
    }

    // ------------------------------------------------------------------ supply

    /// @notice Mint `amount` to `to` (ERC-3643 signature). No ledger reference.
    /// @param to The recipient.
    /// @param amount The amount, in token units.
    function mint(address to, uint256 amount) external {
        mintWithRef(to, amount, bytes32(0));
    }

    /// @notice Mint `amount` to `to`, within the caller's allowance, the cap and the reserve.
    /// @param to The recipient (must pass the blocklist, allow-list and sanctions).
    /// @param amount The amount, in token units.
    /// @param ref A reference for the general ledger (order id, bar-list hash, roll round).
    function mintWithRef(address to, uint256 amount, bytes32 ref) public onlyRole(MINTER_ROLE) {
        if (to == address(0) || amount == 0) revert ZeroValue();
        EigenTokenStorage storage $ = _s();
        if ($.rollPaused) revert RollInProgress(); // PC-3
        uint256 allowance_ = $.mintAllowance[msg.sender];
        if (allowance_ < amount) revert MintAllowanceExceeded(msg.sender, allowance_, amount);
        if (allowance_ != type(uint256).max) $.mintAllowance[msg.sender] = allowance_ - amount;
        uint256 newSupply = totalSupply() + amount;
        if ($.supplyCap != 0 && newSupply > $.supplyCap) revert SupplyCapExceeded($.supplyCap, newSupply);
        if ($.reserveOracle != address(0)) _checkReserve($, newSupply);
        _setOp(OP_MINT);
        _mint(to, amount);
        _setOp(OP_TRANSFER);
        emit Minted(msg.sender, to, amount, ref);
    }

    /// @notice Burn `amount` from `account` (ERC-3643 signature). No ledger reference.
    /// @param account The wallet burned from.
    /// @param amount The amount, in token units.
    function burn(address account, uint256 amount) external {
        burnWithRef(account, amount, bytes32(0));
    }

    /// @notice Burn `amount` from `account`. Burns into frozen tokens if the free balance is
    /// short (ERC-3643 behaviour), so settlement can cancel a frozen Holdback.
    /// @param account The wallet burned from (may be blocked or frozen: this is an issuer action).
    /// @param amount The amount, in token units.
    /// @param ref A reference for the general ledger.
    function burnWithRef(address account, uint256 amount, bytes32 ref) public onlyRole(BURNER_ROLE) {
        if (account == address(0) || amount == 0) revert ZeroValue();
        _releaseFrozenFor(account, amount);
        _setOp(OP_BURN);
        _burn(account, amount);
        _setOp(OP_TRANSFER);
        emit Burned(msg.sender, account, amount, ref);
    }

    /// @notice Burn the holder's OWN tokens on the holder's request (a swap out of the EEAU
    /// facility, a physical redemption, a bridge send). Unlike {burnWithRef}, which is an issuer
    /// action, this applies the holder-transfer rules: not paused (emergency or roll), the holder
    /// neither frozen nor blocked, only the free balance (never frozen tokens), and the compliance
    /// contract's sanctions and blocklist check on the holder. Audit finding 1 (18 Nov 2026):
    /// frozen holders could otherwise exit through a facility or the bridge.
    /// @param holder The wallet whose tokens are burned (the caller of the facility or bridge).
    /// @param amount The amount, in token units.
    /// @param ref A reference for the general ledger.
    function holderBurn(address holder, uint256 amount, bytes32 ref) external onlyRole(BURNER_ROLE) {
        if (holder == address(0) || amount == 0) revert ZeroValue();
        EigenTokenStorage storage $ = _s();
        if ($.emergencyPaused) revert EnforcedPause();
        if ($.rollPaused) revert RollInProgress();
        if ($.frozen[holder]) revert WalletFrozen(holder);
        if ($.blocked[holder]) revert AddressBlocked(holder);
        uint256 free = balanceOf(holder) - $.frozenTokens[holder];
        if (amount > free) revert InsufficientFreeBalance(holder, free, amount);
        _lock();
        _callCompliance($, abi.encodeCall(ITransferCompliance.checkRecipient, (holder)));
        _unlock();
        _setOp(OP_BURN);
        _burn(holder, amount);
        _setOp(OP_TRANSFER);
        emit Burned(msg.sender, holder, amount, ref);
    }

    /// @notice Set a minter's allowance. `type(uint256).max` means unlimited.
    /// @param minter The minter.
    /// @param amount The new allowance, in token units.
    function setMintAllowance(address minter, uint256 amount) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (minter == address(0)) revert ZeroValue();
        EigenTokenStorage storage $ = _s();
        emit MintAllowanceSet(minter, $.mintAllowance[minter], amount);
        $.mintAllowance[minter] = amount;
    }

    /// @notice Set the supply cap (0 = no cap). May be set below supply: it then only stops new mints.
    /// @param cap The cap, in token units.
    function setSupplyCap(uint256 cap) external onlyRole(DEFAULT_ADMIN_ROLE) {
        EigenTokenStorage storage $ = _s();
        emit SupplyCapSet($.supplyCap, cap);
        $.supplyCap = cap;
    }

    /// @notice Set the reserve oracle (EEAU) and the maximum age of its attestation.
    /// @param oracle The oracle; address(0) switches the reserve check off (vintage tokens).
    /// @param maxAge Maximum age of the attestation in seconds (0 = any age).
    function setReserveOracle(address oracle, uint64 maxAge) external onlyRole(DEFAULT_ADMIN_ROLE) {
        EigenTokenStorage storage $ = _s();
        $.reserveOracle = oracle;
        $.reserveMaxAge = maxAge;
        emit ReserveOracleSet(oracle, maxAge);
    }

    // ------------------------------------------------------------- enforcement

    /// @notice Pause holder transfers. Mint, burn and enforcement keep working (ERC-3643 behaviour).
    /// @dev A ROLLER (the vault-roll contract) sets the ROLL pause instead, so a roll round and
    /// an emergency pause never interfere: lifting one never lifts the other.
    function pause() external {
        if (hasRole(ROLLER_ROLE, msg.sender)) return _setRollPause(true);
        if (!hasRole(PAUSER_ROLE, msg.sender)) revert NotPauserOrRoller(msg.sender);
        EigenTokenStorage storage $ = _s();
        if ($.emergencyPaused) revert EnforcedPause();
        $.emergencyPaused = true;
        emit Paused(msg.sender);
    }

    /// @notice Resume holder transfers (a ROLLER lifts only the roll pause). V2 (SR-12): the emergency pause is
    /// lifted only by the admin (the timelock) or the guardian (the Safe), never by the hot PAUSER key.
    function unpause() external {
        if (hasRole(ROLLER_ROLE, msg.sender)) return _setRollPause(false);
        if (!hasRole(DEFAULT_ADMIN_ROLE, msg.sender) && !hasRole(GUARDIAN_ROLE, msg.sender)) {
            revert NotAdminOrGuardian(msg.sender);
        }
        EigenTokenStorage storage $ = _s();
        if (!$.emergencyPaused) revert ExpectedPause();
        $.emergencyPaused = false;
        emit Unpaused(msg.sender);
    }

    /// @notice True if holder transfers are stopped, by the emergency pause OR a roll round.
    /// @dev ERC-3643 compatibility: VaultRoll reads `paused()` to see its own round's pause.
    function paused() public view returns (bool) {
        EigenTokenStorage storage $ = _s();
        return $.emergencyPaused || $.rollPaused;
    }

    /// @notice True only while the emergency pause is on.
    function emergencyPaused() external view returns (bool) {
        return _s().emergencyPaused;
    }

    /// @notice True only while a roll round's pause is on.
    function rollPaused() external view returns (bool) {
        return _s().rollPaused;
    }

    /// @notice Freeze or unfreeze a whole wallet: it can neither send nor receive by transfer.
    /// @param account The wallet.
    /// @param freeze True to freeze.
    function setAddressFrozen(address account, bool freeze) public onlyRole(ENFORCER_ROLE) {
        _s().frozen[account] = freeze;
        emit AddressFrozen(account, freeze, msg.sender);
    }

    /// @notice Freeze part of a wallet's balance; transfers cannot dip into it.
    /// @param account The wallet.
    /// @param amount The amount to add to the frozen amount.
    function freezePartialTokens(address account, uint256 amount) public onlyRole(ENFORCER_ROLE) {
        EigenTokenStorage storage $ = _s();
        if (balanceOf(account) < $.frozenTokens[account] + amount) revert BadFreezeAmount(account, amount);
        $.frozenTokens[account] += amount;
        emit TokensFrozen(account, amount);
    }

    /// @notice Unfreeze part of a wallet's frozen amount.
    /// @param account The wallet.
    /// @param amount The amount to release.
    function unfreezePartialTokens(address account, uint256 amount) external onlyRole(ENFORCER_ROLE) {
        EigenTokenStorage storage $ = _s();
        if ($.frozenTokens[account] < amount) revert BadFreezeAmount(account, amount);
        $.frozenTokens[account] -= amount;
        emit TokensUnfrozen(account, amount);
    }

    /// @notice Add or remove an address on the token's own blocklist. A blocked address can
    /// neither send nor receive by transfer, and cannot receive a mint or forced transfer.
    /// @param account The address.
    /// @param blocked_ True to block.
    function setBlocked(address account, bool blocked_) external onlyRole(ALLOWLIST_ROLE) {
        _s().blocked[account] = blocked_;
        emit BlockedSet(account, blocked_, msg.sender);
    }

    /// @notice Move tokens between wallets without the holder (court order, restitution).
    /// Dips into frozen tokens if needed. The recipient must pass the blocklist, allow-list
    /// and sanctions; the sender may be blocked or frozen.
    /// @param from The wallet debited.
    /// @param to The wallet credited.
    /// @param amount The amount, in token units.
    /// @return True on success (ERC-3643 signature; reverts otherwise).
    function forcedTransfer(address from, address to, uint256 amount) public onlyRole(ENFORCER_ROLE) returns (bool) {
        if (from == address(0) || to == address(0) || amount == 0) revert ZeroValue();
        if (_s().rollPaused) revert RollInProgress(); // PC-3 (also stops recovery, which moves by forced transfer)
        uint256 fromBefore = balanceOf(from);
        uint256 toBefore = balanceOf(to);
        _releaseFrozenFor(from, amount);
        _setOp(OP_FORCED);
        _transfer(from, to, amount);
        _setOp(OP_TRANSFER);
        emit ForcedTransfer(msg.sender, from, to, amount, fromBefore, balanceOf(from), toBefore, balanceOf(to));
        return true;
    }

    /// @notice Move a lost wallet's whole position to a new wallet: balance, frozen amount,
    /// whole-wallet freeze and allow-list entry; then block the lost wallet.
    /// @dev ERC-3643 signature. `investorOnchainID` is recorded as the new wallet's identity
    /// reference (there is no ONCHAINID key check here: KYC is off-chain, with Sumsub).
    /// @param lostWallet The lost wallet.
    /// @param newWallet The holder's new wallet.
    /// @param investorOnchainID The holder's identity reference (may be address(0)).
    /// @return True on success.
    function recoveryAddress(address lostWallet, address newWallet, address investorOnchainID)
        public
        onlyRole(ENFORCER_ROLE)
        returns (bool)
    {
        if (newWallet == address(0)) revert ZeroValue();
        EigenTokenStorage storage $ = _s();
        uint256 bal = balanceOf(lostWallet);
        if (bal == 0) revert NothingToRecover(lostWallet);
        uint256 frozenAmount = $.frozenTokens[lostWallet];
        bool wasFrozen = $.frozen[lostWallet];
        address ref = investorOnchainID != address(0) ? investorOnchainID : $.identity[lostWallet];
        _register(newWallet, ref == address(0) ? newWallet : ref, $.country[lostWallet]);
        forcedTransfer(lostWallet, newWallet, bal);
        if (frozenAmount != 0) freezePartialTokens(newWallet, frozenAmount);
        if (wasFrozen) setAddressFrozen(newWallet, true);
        _deregister(lostWallet);
        emit RecoverySuccess(lostWallet, newWallet, investorOnchainID);
        return true;
    }

    /// @notice Shorthand for `recoveryAddress(lostWallet, newWallet, address(0))`.
    /// @param lostWallet The lost wallet.
    /// @param newWallet The holder's new wallet.
    function recover(address lostWallet, address newWallet) external returns (bool) {
        return recoveryAddress(lostWallet, newWallet, address(0));
    }

    // ------------------------------------------------------- compliance, gating

    /// @notice Set the compliance contract. Required: with none set, every transfer and mint fails closed.
    /// @param compliance_ The new compliance contract.
    function setCompliance(address compliance_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        EigenTokenStorage storage $ = _s();
        emit ComplianceSet($.compliance, compliance_);
        $.compliance = compliance_;
    }

    /// @notice Switch allow-list mode on or off.
    /// @param gated_ True: only allow-listed wallets may receive.
    function setGated(bool gated_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _s().gated = gated_;
        emit GatedSet(gated_);
    }

    /// @notice The compliance contract.
    function compliance() external view returns (address) {
        return _s().compliance;
    }

    /// @notice True if allow-list mode is on.
    function gated() external view returns (bool) {
        return _s().gated;
    }

    /// @notice True if `account` is on the token's blocklist.
    function isBlocked(address account) external view returns (bool) {
        return _s().blocked[account];
    }

    /// @notice True if the whole wallet is frozen.
    function isFrozen(address account) external view returns (bool) {
        return _s().frozen[account];
    }

    /// @notice The frozen part of a wallet's balance.
    function getFrozenTokens(address account) external view returns (uint256) {
        return _s().frozenTokens[account];
    }

    /// @notice A minter's remaining allowance.
    function mintAllowance(address minter) external view returns (uint256) {
        return _s().mintAllowance[minter];
    }

    /// @notice The supply cap (0 = none).
    function supplyCap() external view returns (uint256) {
        return _s().supplyCap;
    }

    /// @notice The reserve oracle (address(0) = no reserve check) and its maximum age.
    function reserveOracle() external view returns (address oracle, uint64 maxAge) {
        EigenTokenStorage storage $ = _s();
        return ($.reserveOracle, $.reserveMaxAge);
    }

    // ------------------------------------------- identity-registry shim (ERC-3643)

    /// @notice ERC-3643 compatibility: this token is its own identity registry, so code that
    /// asks `token.identityRegistry()` and then calls the registry reaches the functions below.
    function identityRegistry() external view returns (address) {
        return address(this);
    }

    /// @notice ERC-3643 compatibility: there is no token ONCHAINID.
    function onchainID() external pure returns (address) {
        return address(0);
    }

    /// @notice ERC-3643 compatibility: no claim topics registry (KYC is off-chain).
    function topicsRegistry() external pure returns (address) {
        return address(0);
    }

    /// @notice ERC-3643 compatibility: no trusted issuers registry (KYC is off-chain).
    function issuersRegistry() external pure returns (address) {
        return address(0);
    }

    /// @notice Shim for `IIdentityRegistry.isVerified`: true if `account` may receive tokens
    /// under this token's own rules (not blocked; on the allow-list if gated). Sanctions are
    /// checked separately by the compliance contract.
    /// @param account The wallet.
    function isVerified(address account) public view returns (bool) {
        EigenTokenStorage storage $ = _s();
        return !$.blocked[account] && (!$.gated || $.listed[account]);
    }

    /// @notice Shim for `IIdentityRegistry.contains`: true if `account` is on the allow-list.
    function contains(address account) external view returns (bool) {
        return _s().listed[account];
    }

    /// @notice Shim for `IIdentityRegistry.identity`: the identity reference recorded for `account`.
    function identity(address account) external view returns (address) {
        return _s().identity[account];
    }

    /// @notice Shim for `IIdentityRegistry.investorCountry` (ISO 3166-1 numeric; informational).
    function investorCountry(address account) external view returns (uint16) {
        return _s().country[account];
    }

    /// @notice Shim for `IIdentityRegistry.registerIdentity`: put `account` on the allow-list
    /// and lift any block. `identity_` is an off-chain identity reference (e.g. the KYC record).
    /// @param account The wallet.
    /// @param identity_ The identity reference (may be address(0): the wallet itself is recorded).
    /// @param country ISO 3166-1 numeric country code (informational).
    function registerIdentity(address account, address identity_, uint16 country) external onlyRole(ALLOWLIST_ROLE) {
        if (account == address(0)) revert ZeroValue();
        _register(account, identity_ == address(0) ? account : identity_, country);
    }

    /// @notice Shim for `IIdentityRegistry.deleteIdentity`: take `account` off the allow-list
    /// AND block it, so it can neither send nor receive (stricter than ERC-3643, where an
    /// unregistered wallet could still send).
    /// @param account The wallet.
    function deleteIdentity(address account) external onlyRole(ALLOWLIST_ROLE) {
        _deregister(account);
    }

    // ------------------------------------------------------ agents (ERC-3643)

    /// @notice ERC-3643 compatibility: grant MINTER, BURNER, PAUSER, ENFORCER and ALLOWLIST to `agent`,
    /// with an UNLIMITED mint allowance. Production should grant individual roles with
    /// `grantRole` and set a finite allowance with `setMintAllowance` instead.
    /// @param agent The contract or person made an agent.
    function addAgent(address agent) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (agent == address(0)) revert ZeroValue();
        _grantRole(MINTER_ROLE, agent);
        _grantRole(BURNER_ROLE, agent);
        _grantRole(PAUSER_ROLE, agent);
        _grantRole(ENFORCER_ROLE, agent);
        _grantRole(ALLOWLIST_ROLE, agent);
        EigenTokenStorage storage $ = _s();
        emit MintAllowanceSet(agent, $.mintAllowance[agent], type(uint256).max);
        $.mintAllowance[agent] = type(uint256).max;
        emit AgentSet(agent, true);
    }

    /// @notice ERC-3643 compatibility: revoke the five operational roles and the mint allowance.
    /// @param agent The agent removed.
    function removeAgent(address agent) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _revokeRole(MINTER_ROLE, agent);
        _revokeRole(BURNER_ROLE, agent);
        _revokeRole(PAUSER_ROLE, agent);
        _revokeRole(ENFORCER_ROLE, agent);
        _revokeRole(ALLOWLIST_ROLE, agent);
        EigenTokenStorage storage $ = _s();
        emit MintAllowanceSet(agent, $.mintAllowance[agent], 0);
        $.mintAllowance[agent] = 0;
        emit AgentSet(agent, false);
    }

    /// @notice ERC-3643 compatibility: an agent is an account with the ENFORCER role.
    function isAgent(address account) external view returns (bool) {
        return hasRole(ENFORCER_ROLE, account);
    }

    // ------------------------------------------------------------------ permit

    /// @notice EIP-2612 permit with a `bytes` signature, so smart-contract wallets (ERC-1271,
    /// e.g. a Safe) can sign too. An EOA's 65-byte signature works as with the v/r/s form.
    /// @param owner_ The holder granting the allowance.
    /// @param spender The spender.
    /// @param value The allowance.
    /// @param deadline The signature's deadline (unix seconds).
    /// @param signature An ECDSA signature, or an ERC-1271 signature if `owner_` is a contract.
    function permit(address owner_, address spender, uint256 value, uint256 deadline, bytes calldata signature)
        external
    {
        if (block.timestamp > deadline) revert ERC2612ExpiredSignature(deadline);
        bytes32 structHash = keccak256(abi.encode(PERMIT_TYPEHASH, owner_, spender, value, _useNonce(owner_), deadline));
        bytes32 hash = _hashTypedDataV4(structHash);
        if (!SignatureChecker.isValidSignatureNow(owner_, hash, signature)) {
            revert ERC2612InvalidSigner(address(0), owner_);
        }
        _approve(owner_, spender, value);
    }

    // ------------------------------------------------------------------ the hook

    /// @dev The single enforcement point for every balance change. The operation in progress
    /// (transient storage) selects the rules:
    ///   - holder transfer (transfer, transferFrom, after permit): not paused; neither party
    ///     frozen or blocked; the free balance covers it; the recipient passes the allow-list;
    ///     then the compliance contract checks both parties and the Travel Rule;
    ///   - mint: the recipient passes the blocklist, allow-list and compliance (sanctions);
    ///   - forced transfer: the recipient passes the same; the sender is exempt (enforcement);
    ///   - burn: no recipient; the issuer may burn from any wallet.
    /// Checks, then effects (balances), then the compliance interaction, under a transient
    /// reentrancy lock; the compliance contract cannot re-enter the token.
    function _update(address from, address to, uint256 value) internal override {
        uint256 op = _op();
        EigenTokenStorage storage $ = _s();
        if (op == OP_TRANSFER) {
            if ($.emergencyPaused) revert EnforcedPause();
            if ($.rollPaused) revert RollInProgress();
            if ($.frozen[from]) revert WalletFrozen(from);
            if ($.frozen[to]) revert WalletFrozen(to);
            if ($.blocked[from]) revert AddressBlocked(from);
            _checkRecipientLocal($, to);
            uint256 bal = balanceOf(from);
            uint256 free = bal - $.frozenTokens[from];
            if (value > free) revert InsufficientFreeBalance(from, free, value);
            _lock();
            super._update(from, to, value);
            _callCompliance($, abi.encodeCall(ITransferCompliance.checkTransfer, (from, to, value)));
            _unlock();
        } else if (op == OP_MINT || op == OP_FORCED) {
            _checkRecipientLocal($, to);
            _lock();
            super._update(from, to, value);
            _callCompliance($, abi.encodeCall(ITransferCompliance.checkRecipient, (to)));
            _unlock();
        } else {
            super._update(from, to, value);
        }
    }

    // ------------------------------------------------------------------ internals

    function _setRollPause(bool p) private {
        _s().rollPaused = p;
        emit RollPauseSet(p, msg.sender);
    }

    function _checkRecipientLocal(EigenTokenStorage storage $, address to) private view {
        if (to == address(this)) revert TransferToToken();
        if ($.blocked[to]) revert AddressBlocked(to);
        if ($.gated && !$.listed[to]) revert NotAllowListed(to);
    }

    /// @dev Calls the compliance contract; bubbles its custom error; fails closed when it is
    /// missing or reverts without data.
    function _callCompliance(EigenTokenStorage storage $, bytes memory data) private {
        address c = $.compliance;
        if (c == address(0) || c.code.length == 0) revert ComplianceNotSet();
        (bool ok, bytes memory ret) = c.call(data);
        if (!ok) {
            if (ret.length == 0) revert ComplianceFailed();
            assembly ("memory-safe") {
                revert(add(ret, 0x20), mload(ret))
            }
        }
    }

    function _checkReserve(EigenTokenStorage storage $, uint256 newSupply) private view {
        try IReserveOracle($.reserveOracle).reserveOf(address(this)) returns (uint256 amount, uint64 updatedAt) {
            if ($.reserveMaxAge != 0 && block.timestamp > uint256(updatedAt) + $.reserveMaxAge) {
                revert ReserveStale(updatedAt, $.reserveMaxAge);
            }
            if (newSupply > amount) revert ReserveExceeded(amount, newSupply);
        } catch {
            revert ReserveUnavailable();
        }
    }

    /// @dev Burns and forced transfers may take frozen tokens (ERC-3643 behaviour).
    function _releaseFrozenFor(address account, uint256 amount) private {
        uint256 bal = balanceOf(account);
        if (bal < amount) revert InsufficientBalance(account, bal, amount);
        EigenTokenStorage storage $ = _s();
        uint256 free = bal - $.frozenTokens[account];
        if (amount > free) {
            uint256 release = amount - free;
            $.frozenTokens[account] -= release;
            emit TokensUnfrozen(account, release);
        }
    }

    function _register(address account, address identity_, uint16 country) private {
        EigenTokenStorage storage $ = _s();
        $.listed[account] = true;
        $.identity[account] = identity_;
        $.country[account] = country;
        if ($.blocked[account]) {
            $.blocked[account] = false;
            emit BlockedSet(account, false, msg.sender);
        }
        emit IdentityRegistered(account, identity_);
    }

    function _deregister(address account) private {
        EigenTokenStorage storage $ = _s();
        address id = $.identity[account];
        $.listed[account] = false;
        delete $.identity[account];
        delete $.country[account];
        $.blocked[account] = true;
        emit BlockedSet(account, true, msg.sender);
        emit IdentityRemoved(account, id);
    }

    function _op() private view returns (uint256 op) {
        assembly ("memory-safe") {
            op := tload(OP_SLOT)
        }
    }

    function _setOp(uint256 op) private {
        assembly ("memory-safe") {
            tstore(OP_SLOT, op)
        }
    }

    function _lock() private {
        uint256 locked;
        assembly ("memory-safe") {
            locked := tload(LOCK_SLOT)
        }
        if (locked != 0) revert ReentrantCall();
        assembly ("memory-safe") {
            tstore(LOCK_SLOT, 1)
        }
    }

    function _unlock() private {
        assembly ("memory-safe") {
            tstore(LOCK_SLOT, 0)
        }
    }

    /// @notice The guardian's instant revoke of `role` from `account` (never DEFAULT_ADMIN_ROLE or UPGRADER_ROLE).
    /// Granting is not the guardian's: it goes through the timelock.
    function guardianRevoke(bytes32 role, address account) external onlyRole(GUARDIAN_ROLE) {
        if (role == DEFAULT_ADMIN_ROLE || role == UPGRADER_ROLE) revert GuardianCannotRevoke(role);
        _revokeRole(role, account);
    }

    /// @inheritdoc UUPSUpgradeable
    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    /// @inheritdoc AccessControlDefaultAdminRulesUpgradeable
    function supportsInterface(bytes4 interfaceId)
        public
        view
        override(AccessControlDefaultAdminRulesUpgradeable)
        returns (bool)
    {
        return super.supportsInterface(interfaceId);
    }
}
