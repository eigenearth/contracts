// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

import {IERC3643Token, IERC3643IdentityRegistry} from "./interfaces/IERC3643.sol";
import {DocumentRegistry} from "./DocumentRegistry.sol";

/// @title EnforcementAgent
/// @notice The governed front door to the T-REX agent powers. In production
/// it is the token's (and identity registry's) only human-facing agent, so
/// no single key can freeze, move or burn holders' tokens.
///
/// Two speeds:
///   GUARDIAN_ROLE  fast, for incidents (a theft, a compromised wallet):
///                  freeze a wallet, freeze part of a balance, pause.
///   ENFORCER_ROLE  deliberate, intended to sit behind the Safe + timelock:
///                  unfreeze, unpause, return stolen tokens, recover a lost
///                  wallet, revoke an identity, burn a miner's tokens for fraud.
/// A compromised guardian can only freeze; it cannot release or move tokens.
///
/// Burning is narrow, to keep decision D3 (investors' tokens are never burned):
/// only wallets registered as a mine's wallets, and only when that mine has a
/// document marked Invalid in the DocumentRegistry (e.g. a fraudulent JORC
/// resource). Stolen tokens are frozen and returned, never burned.
///
/// Every action carries a `caseId` (hash of the case file) and emits the
/// balance before and after.
contract EnforcementAgent is Initializable, AccessControlUpgradeable, UUPSUpgradeable {
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    bytes32 public constant ENFORCER_ROLE = keccak256("ENFORCER_ROLE");
    bytes32 public constant REGISTRAR_ROLE = keccak256("REGISTRAR_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    enum Action {
        FreezeWallet,
        UnfreezeWallet,
        FreezeTokens,
        UnfreezeTokens,
        Pause,
        Unpause,
        Restitution,
        WalletRecovery,
        IdentityRevoked,
        FraudBurn
    }

    DocumentRegistry public documents;
    mapping(address wallet => bytes32 mineId) public mineOfWallet;
    /// Addresses that must never be frozen, moved from or burned: the Uniswap
    /// v4 PoolManager (holds every pool's tokens), Issuer escrows and facilities.
    mapping(address => bool) public isProtected;

    event Enforcement(
        address indexed token,
        Action indexed action,
        address indexed wallet,
        address counterparty,
        uint256 amount,
        uint256 balanceBefore,
        uint256 balanceAfter,
        bytes32 caseId
    );
    event MinerWalletSet(address indexed wallet, bytes32 indexed mineId);
    event ProtectedSet(address indexed account, bool isProtected);

    error ZeroAddress();
    error ZeroAmount();
    error MissingCase();
    error NotMinerWallet(address wallet);
    error DocumentNotInvalid(bytes32 docId);
    error DocumentForOtherMine(bytes32 docId, bytes32 docMine, bytes32 walletMine);
    error RecoveryFailed();
    error RestitutionFailed();
    error ProtectedAddress(address account);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address documents_, address admin) external initializer {
        if (documents_ == address(0) || admin == address(0)) revert ZeroAddress();
        __AccessControl_init();
        documents = DocumentRegistry(documents_);
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
    }

    modifier notProtected(address account) {
        if (isProtected[account]) revert ProtectedAddress(account);
        _;
    }

    modifier withCase(bytes32 caseId) {
        if (caseId == 0) revert MissingCase();
        _;
    }

    // ------------------------------------------------------------- guardian

    function freezeWallet(IERC3643Token token, address wallet, bytes32 caseId)
        external
        onlyRole(GUARDIAN_ROLE)
        withCase(caseId)
        notProtected(wallet)
    {
        token.setAddressFrozen(wallet, true);
        uint256 bal = token.balanceOf(wallet);
        emit Enforcement(address(token), Action.FreezeWallet, wallet, address(0), 0, bal, bal, caseId);
    }

    function freezeTokens(IERC3643Token token, address wallet, uint256 amount, bytes32 caseId)
        external
        onlyRole(GUARDIAN_ROLE)
        withCase(caseId)
        notProtected(wallet)
    {
        if (amount == 0) revert ZeroAmount();
        uint256 before = token.getFrozenTokens(wallet);
        token.freezePartialTokens(wallet, amount);
        emit Enforcement(
            address(token), Action.FreezeTokens, wallet, address(0), amount, before, before + amount, caseId
        );
    }

    function pause(IERC3643Token token, bytes32 caseId) external onlyRole(GUARDIAN_ROLE) withCase(caseId) {
        token.pause();
        emit Enforcement(address(token), Action.Pause, address(0), address(0), 0, 0, 0, caseId);
    }

    // ------------------------------------------------------------- enforcer

    function unfreezeWallet(IERC3643Token token, address wallet, bytes32 caseId)
        external
        onlyRole(ENFORCER_ROLE)
        withCase(caseId)
    {
        token.setAddressFrozen(wallet, false);
        uint256 bal = token.balanceOf(wallet);
        emit Enforcement(address(token), Action.UnfreezeWallet, wallet, address(0), 0, bal, bal, caseId);
    }

    function unfreezeTokens(IERC3643Token token, address wallet, uint256 amount, bytes32 caseId)
        external
        onlyRole(ENFORCER_ROLE)
        withCase(caseId)
    {
        if (amount == 0) revert ZeroAmount();
        uint256 before = token.getFrozenTokens(wallet);
        token.unfreezePartialTokens(wallet, amount);
        emit Enforcement(
            address(token), Action.UnfreezeTokens, wallet, address(0), amount, before, before - amount, caseId
        );
    }

    function unpause(IERC3643Token token, bytes32 caseId) external onlyRole(ENFORCER_ROLE) withCase(caseId) {
        token.unpause();
        emit Enforcement(address(token), Action.Unpause, address(0), address(0), 0, 0, 0, caseId);
    }

    /// @notice Return stolen tokens from `from` (the thief's or a compromised
    /// wallet) to `to` (the victim). `to` must be a verified holder.
    function restitute(IERC3643Token token, address from, address to, uint256 amount, bytes32 caseId)
        external
        onlyRole(ENFORCER_ROLE)
        withCase(caseId)
        notProtected(from)
    {
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        uint256 before = token.balanceOf(from);
        if (!token.forcedTransfer(from, to, amount)) revert RestitutionFailed();
        emit Enforcement(address(token), Action.Restitution, from, to, amount, before, before - amount, caseId);
    }

    /// @notice Move a holder's whole position to a new wallet they control
    /// (lost keys). The new wallet must be a management key of the holder's ONCHAINID.
    function recoverWallet(
        IERC3643Token token,
        address lostWallet,
        address newWallet,
        address onchainId,
        bytes32 caseId
    ) external onlyRole(ENFORCER_ROLE) withCase(caseId) {
        uint256 before = token.balanceOf(lostWallet);
        if (!token.recoveryAddress(lostWallet, newWallet, onchainId)) revert RecoveryFailed();
        emit Enforcement(address(token), Action.WalletRecovery, lostWallet, newWallet, before, before, 0, caseId);
    }

    /// @notice Remove a wallet's identity from a token's registry, so it can
    /// no longer receive or send (e.g. KYC obtained by fraud). Freeze first if
    /// it still holds tokens.
    function revokeIdentity(IERC3643Token token, address wallet, bytes32 caseId)
        external
        onlyRole(ENFORCER_ROLE)
        withCase(caseId)
        notProtected(wallet)
    {
        IERC3643IdentityRegistry(token.identityRegistry()).deleteIdentity(wallet);
        uint256 bal = token.balanceOf(wallet);
        emit Enforcement(address(token), Action.IdentityRevoked, wallet, address(0), 0, bal, bal, caseId);
    }

    /// @notice Burn a miner's tokens because the mine's documents were fake
    /// (e.g. a fraudulent JORC resource). Only registered miner wallets, only
    /// on a document of that mine marked Invalid; the document is the case.
    /// The mine's Holdback is cancelled separately through HoldbackEscrow.
    function burnForFraud(IERC3643Token token, address minerWallet, uint256 amount, bytes32 invalidDocId)
        external
        onlyRole(ENFORCER_ROLE)
        notProtected(minerWallet)
    {
        if (amount == 0) revert ZeroAmount();
        bytes32 mineId = mineOfWallet[minerWallet];
        if (mineId == 0) revert NotMinerWallet(minerWallet);
        if (documents.statusOf(invalidDocId) != DocumentRegistry.Status.Invalid) {
            revert DocumentNotInvalid(invalidDocId);
        }
        bytes32 docMine = documents.mineOf(invalidDocId);
        if (docMine != mineId) revert DocumentForOtherMine(invalidDocId, docMine, mineId);

        uint256 before = token.balanceOf(minerWallet);
        token.burn(minerWallet, amount);
        emit Enforcement(
            address(token), Action.FraudBurn, minerWallet, address(0), amount, before, before - amount, invalidDocId
        );
    }

    // ------------------------------------------------------------ registrar

    /// @notice Record that `wallet` belongs to `mineId` (set at onboarding;
    /// 0 clears it). Only miner wallets can ever be burned.
    function setMinerWallet(address wallet, bytes32 mineId) external onlyRole(REGISTRAR_ROLE) {
        if (wallet == address(0)) revert ZeroAddress();
        mineOfWallet[wallet] = mineId;
        emit MinerWalletSet(wallet, mineId);
    }

    /// @notice Protect (or unprotect) an infrastructure address. Admin only
    /// (Safe + timelock): unprotecting must be as deliberate as enforcement.
    function setProtected(address account, bool protected_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (account == address(0)) revert ZeroAddress();
        isProtected[account] = protected_;
        emit ProtectedSet(account, protected_);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    uint256[47] private __gap;
}
