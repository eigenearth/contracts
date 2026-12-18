// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {IERC20, IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {IERC3643Token} from "./interfaces/IERC3643.sol";
import {HolderBurn} from "./lib/HolderBurn.sol";

/// @title EEAUFacility
/// @notice Mints and redeems EEAU (one fine ounce of vault gold, ERC-3643) and
/// exchanges it at exactly 1:1 with a list of **eligible gold tokens**, each
/// worth one troy fine ounce (e.g. Tether Gold XAUT, Paxos Gold PAXG; intended
/// only, no agreements). Swapping in one eligible token and out another gives
/// 1:1 between them, through EEAU.
///
/// What the contract guarantees:
///   1. The rate is always exactly 1:1: no fee, no slippage, atomic, both ways.
///   2. EEAU supply never exceeds its backing: attested vault ounces plus the
///      eligible tokens held that count as backing. Every discretionary action
///      (minting against vault gold, withdrawing a token) checks it; swaps move
///      both sides equally.
///   3. EEAU → token always works up to that token's holding here, and the
///      reserve manager cannot withdraw below each token's buffer.
/// What it cannot guarantee: unlimited EEAU → token beyond what is held. EEAU
/// is backed mainly by physical gold in an Australian vault (Risk Register K1);
/// a full token reserve would move issuer risk onto every holder. Issuers can
/// freeze their tokens held here. Per-token exposure caps limit that risk.
/// Eligibility needs due diligence on each
/// issuer's bars, audits and redemption terms.
///
/// @dev This contract must be the only EEAU minting agent, so its backing
/// check covers the whole supply. Amounts are in EEAU units; each token's
/// amounts are scaled by its decimal difference, read on listing.
contract EEAUFacility is
    Initializable,
    AccessControlUpgradeable,
    PausableUpgradeable,
    UUPSUpgradeable,
    ReentrancyGuardTransient
{
    using SafeERC20 for IERC20;

    bytes32 public constant ATTESTOR_ROLE = keccak256("ATTESTOR_ROLE"); // vault / VaultOracle
    bytes32 public constant ISSUER_ROLE = keccak256("ISSUER_ROLE"); // mints against vault gold (settlement)
    bytes32 public constant RESERVE_MANAGER_ROLE = keccak256("RESERVE_MANAGER_ROLE");
    bytes32 public constant ASSET_MANAGER_ROLE = keccak256("ASSET_MANAGER_ROLE"); // adds / removes eligible tokens
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice The guardian (the owner's Safe; owner, 4 December 2026): revokes an operational role at once, without
    /// the timelock. It can't grant, upgrade or touch the admin; granting stays the timelock's (its delay).
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @notice The guardian may not revoke this role (the admin's and the upgrader's stay with the timelock).
    error GuardianCannotRevoke(bytes32 role);

    uint16 public constant BPS = 10_000;
    uint256 public constant MAX_ASSETS = 10;

    struct GoldAsset {
        bool listed;
        bool swapInEnabled;
        bool swapOutEnabled;
        bool countsAsBacking; // false once impaired (frozen, de-pegged, issuer failure)
        uint16 maxShareBps; // cap on this token's holding as a share of EEAU supply; BPS = no cap
        uint16 minBufferBps; // holding kept for redemptions, as a share of EEAU supply
        uint256 scale; // EEAU units per token unit
    }

    IERC3643Token public eeau;
    mapping(address token => GoldAsset) private _assets;
    address[] private _assetList;

    uint256 public attestedVaultOz; // in EEAU units
    uint64 public attestedAt;
    bytes32 public attestationRef; // hash of the bar list / vault report
    uint64 public maxAttestationAge;

    event AssetListed(address indexed token, uint256 scale);
    event AssetDelisted(address indexed token);
    event AssetPolicySet(
        address indexed token,
        bool swapInEnabled,
        bool swapOutEnabled,
        bool countsAsBacking,
        uint16 maxShareBps,
        uint16 minBufferBps
    );
    event SwappedIn(
        address indexed token, address indexed from, address indexed to, uint256 tokenAmount, uint256 eeauAmount
    );
    event SwappedOut(
        address indexed token, address indexed from, address indexed to, uint256 eeauAmount, uint256 tokenAmount
    );
    event VaultAttested(uint256 vaultOz, bytes32 indexed ref, uint64 at);
    event MintedAgainstVault(address indexed to, uint256 amount, bytes32 indexed ref);
    event RedeemedForPhysical(address indexed from, uint256 amount, bytes32 indexed ref);
    event Withdrawn(address indexed token, address indexed to, uint256 amount, bytes32 indexed ref);
    event MaxAttestationAgeSet(uint64 maxAge);

    error ZeroAddress();
    error ZeroAmount();
    error AlreadyListed(address token);
    error NotListed(address token);
    error StillHeld(address token, uint256 holding);
    error TooManyAssets();
    error BadDecimals(address token, uint8 eeauDecimals, uint8 tokenDecimals);
    error SwapInDisabled(address token);
    error SwapOutDisabled(address token);
    error NotWholeTokenUnit(uint256 eeauAmount, uint256 scale);
    error InsufficientHolding(address token, uint256 requested, uint256 available);
    error Undercollateralised(uint256 supply, uint256 backing);
    error StaleAttestation(uint64 attestedAt, uint64 maxAge);
    error BelowBuffer(address token, uint256 holdingAfter, uint256 required);
    error ShareCapExceeded(address token, uint256 holdingAfter, uint256 cap);
    error FeeOnTransfer(uint256 expected, uint256 received);
    error BadBps(uint16 bps);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address eeau_, address admin) external initializer {
        if (eeau_ == address(0) || admin == address(0)) revert ZeroAddress();
        __AccessControl_init();
        __Pausable_init();
        eeau = IERC3643Token(eeau_);
        maxAttestationAge = 7 days;
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
        _grantRole(PAUSER_ROLE, admin);
    }

    // ------------------------------------------------------ eligible tokens

    /// @notice List a gold token worth one troy fine ounce per whole token.
    function listAsset(address token, uint16 maxShareBps, uint16 minBufferBps) external onlyRole(ASSET_MANAGER_ROLE) {
        if (token == address(0)) revert ZeroAddress();
        if (_assets[token].listed) revert AlreadyListed(token);
        if (_assetList.length >= MAX_ASSETS) revert TooManyAssets();
        uint8 ed = eeau.decimals();
        uint8 td = IERC20Metadata(token).decimals();
        if (td > ed) revert BadDecimals(token, ed, td);
        _checkBps(maxShareBps, minBufferBps);
        uint256 scale = 10 ** (ed - td);
        _assets[token] = GoldAsset({
            listed: true,
            swapInEnabled: true,
            swapOutEnabled: true,
            countsAsBacking: true,
            maxShareBps: maxShareBps,
            minBufferBps: minBufferBps,
            scale: scale
        });
        _assetList.push(token);
        emit AssetListed(token, scale);
        emit AssetPolicySet(token, true, true, true, maxShareBps, minBufferBps);
    }

    /// @notice Change a token's policy, e.g. stop swaps in and stop counting it
    /// as backing if the issuer is impaired, while still letting holders out.
    function setAssetPolicy(
        address token,
        bool swapInEnabled,
        bool swapOutEnabled,
        bool countsAsBacking,
        uint16 maxShareBps,
        uint16 minBufferBps
    ) external onlyRole(ASSET_MANAGER_ROLE) {
        GoldAsset storage a = _requireListed(token);
        _checkBps(maxShareBps, minBufferBps);
        a.swapInEnabled = swapInEnabled;
        a.swapOutEnabled = swapOutEnabled;
        a.countsAsBacking = countsAsBacking;
        a.maxShareBps = maxShareBps;
        a.minBufferBps = minBufferBps;
        emit AssetPolicySet(token, swapInEnabled, swapOutEnabled, countsAsBacking, maxShareBps, minBufferBps);
    }

    /// @notice Emergency halt of ONE approved token, at once, by the PAUSER (no timelock):
    /// stops swaps in and out of it; every other token keeps working. The asset manager
    /// re-enables it with {setAssetPolicy} once the token is safe again.
    function haltAsset(address token) external onlyRole(PAUSER_ROLE) {
        GoldAsset storage a = _requireListed(token);
        a.swapInEnabled = false;
        a.swapOutEnabled = false;
        emit AssetPolicySet(token, false, false, a.countsAsBacking, a.maxShareBps, a.minBufferBps);
    }

    /// @notice Remove a token from the list. Only once none is held here;
    /// before that, disable swaps in with {setAssetPolicy} and let holders out.
    function delistAsset(address token) external onlyRole(ASSET_MANAGER_ROLE) {
        _requireListed(token);
        uint256 held = IERC20(token).balanceOf(address(this));
        if (held != 0) revert StillHeld(token, held);
        delete _assets[token];
        uint256 n = _assetList.length;
        for (uint256 i; i < n; ++i) {
            if (_assetList[i] == token) {
                _assetList[i] = _assetList[n - 1];
                _assetList.pop();
                break;
            }
        }
        emit AssetDelisted(token);
    }

    function setMaxAttestationAge(uint64 maxAge) external onlyRole(DEFAULT_ADMIN_ROLE) {
        maxAttestationAge = maxAge;
        emit MaxAttestationAgeSet(maxAge);
    }

    // ------------------------------------------------------------- 1:1 swaps

    /// @notice Deposit an eligible gold token, receive the same ounces in EEAU.
    function swapIn(address token, uint256 tokenAmount, address to)
        external
        whenNotPaused
        nonReentrant
        returns (uint256 eeauAmount)
    {
        GoldAsset storage a = _requireListed(token);
        if (!a.swapInEnabled) revert SwapInDisabled(token);
        if (tokenAmount == 0) revert ZeroAmount();
        if (to == address(0)) revert ZeroAddress();
        uint256 before = IERC20(token).balanceOf(address(this));
        IERC20(token).safeTransferFrom(msg.sender, address(this), tokenAmount);
        uint256 received = IERC20(token).balanceOf(address(this)) - before;
        if (received != tokenAmount) revert FeeOnTransfer(tokenAmount, received);

        eeauAmount = tokenAmount * a.scale;
        _checkShareCap(token, a, eeau.totalSupply() + eeauAmount);
        eeau.mint(to, eeauAmount); // reverts unless `to` is a verified EEAU holder
        emit SwappedIn(token, msg.sender, to, tokenAmount, eeauAmount);
    }

    /// @notice Return EEAU, receive the same ounces in an eligible gold token.
    function swapOut(address token, uint256 eeauAmount, address to)
        external
        whenNotPaused
        nonReentrant
        returns (uint256 tokenAmount)
    {
        GoldAsset storage a = _requireListed(token);
        if (!a.swapOutEnabled) revert SwapOutDisabled(token);
        if (eeauAmount == 0) revert ZeroAmount();
        if (to == address(0)) revert ZeroAddress();
        if (eeauAmount % a.scale != 0) revert NotWholeTokenUnit(eeauAmount, a.scale);
        tokenAmount = eeauAmount / a.scale;
        uint256 available = IERC20(token).balanceOf(address(this));
        if (tokenAmount > available) revert InsufficientHolding(token, tokenAmount, available);

        HolderBurn.checkPayee(eeau, to);
        // only ever the caller's own FREE tokens, under the transfer rules (audit finding 1)
        HolderBurn.burnOwn(eeau, msg.sender, eeauAmount, bytes32(uint256(uint160(token))));
        IERC20(token).safeTransfer(to, tokenAmount);
        emit SwappedOut(token, msg.sender, to, eeauAmount, tokenAmount);
    }

    // ------------------------------------------------------- vault backing

    /// @notice Record the vault's allocated fine ounces for EEAU (bar list).
    /// Planned: fed by a VaultOracle (custodian + independent auditor).
    function attestVault(uint256 vaultOz, bytes32 ref) external onlyRole(ATTESTOR_ROLE) {
        attestedVaultOz = vaultOz;
        attestedAt = uint64(block.timestamp);
        attestationRef = ref;
        emit VaultAttested(vaultOz, ref, attestedAt);
    }

    /// @notice Mint EEAU against gold already in the vault (e.g. a vintage
    /// settling into EEAU, Holdback release cl. 4.3). Needs a fresh attestation
    /// that covers the new supply.
    function mintAgainstVault(address to, uint256 amount, bytes32 ref)
        external
        onlyRole(ISSUER_ROLE)
        whenNotPaused
        nonReentrant
    {
        if (amount == 0) revert ZeroAmount();
        _requireFresh();
        eeau.mint(to, amount);
        _requireBacked();
        emit MintedAgainstVault(to, amount, ref);
    }

    /// @notice Burn EEAU that a holder redeems for physical bars (handled off-chain).
    function redeemForPhysical(uint256 amount, bytes32 ref) external whenNotPaused nonReentrant {
        if (amount == 0) revert ZeroAmount();
        HolderBurn.burnOwn(eeau, msg.sender, amount, ref); // free tokens only (audit finding 1)
        emit RedeemedForPhysical(msg.sender, amount, ref);
    }

    /// @notice Move a surplus gold token out (e.g. to buy physical gold for the
    /// vault). Keeps full backing and the token's redemption buffer.
    function withdraw(address token, address to, uint256 tokenAmount, bytes32 ref)
        external
        onlyRole(RESERVE_MANAGER_ROLE)
        nonReentrant
    {
        GoldAsset storage a = _requireListed(token);
        if (to == address(0)) revert ZeroAddress();
        if (tokenAmount == 0) revert ZeroAmount();
        _requireFresh();
        IERC20(token).safeTransfer(to, tokenAmount);
        _requireBacked();
        uint256 required = _buffer(a);
        uint256 left = IERC20(token).balanceOf(address(this));
        if (left < required) revert BelowBuffer(token, left, required);
        emit Withdrawn(token, to, tokenAmount, ref);
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /// @dev Unpausing is deliberate (admin: Safe + timelock), so a compromised
    /// pauser cannot lift a pause, as in EnforcementAgent.
    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _unpause();
    }

    // ----------------------------------------------------------------- views

    function assets() external view returns (address[] memory) {
        return _assetList;
    }

    function assetInfo(address token) external view returns (GoldAsset memory) {
        return _assets[token];
    }

    /// @notice Attested vault ounces plus counted gold tokens held, in EEAU units.
    function backing() public view returns (uint256 total) {
        total = attestedVaultOz;
        uint256 n = _assetList.length;
        for (uint256 i; i < n; ++i) {
            address t = _assetList[i];
            GoldAsset storage a = _assets[t];
            if (a.countsAsBacking) total += IERC20(t).balanceOf(address(this)) * a.scale;
        }
    }

    function isFullyBacked() external view returns (bool) {
        return eeau.totalSupply() <= backing();
    }

    /// @notice Holding of `token` that must stay here for redemptions.
    function minBuffer(address token) external view returns (uint256) {
        return _buffer(_requireListed(token));
    }

    // -------------------------------------------------------------- internal

    function _buffer(GoldAsset storage a) private view returns (uint256) {
        return Math.mulDiv(eeau.totalSupply(), a.minBufferBps, uint256(BPS) * a.scale, Math.Rounding.Ceil);
    }

    function _requireBacked() private view {
        uint256 supply = eeau.totalSupply();
        uint256 b = backing();
        if (supply > b) revert Undercollateralised(supply, b);
    }

    function _requireFresh() private view {
        if (block.timestamp > uint256(attestedAt) + maxAttestationAge) {
            revert StaleAttestation(attestedAt, maxAttestationAge);
        }
    }

    function _checkShareCap(address token, GoldAsset storage a, uint256 supplyAfter) private view {
        if (a.maxShareBps == BPS) return;
        uint256 held = IERC20(token).balanceOf(address(this)) * a.scale;
        uint256 cap = Math.mulDiv(supplyAfter, a.maxShareBps, BPS);
        if (held > cap) revert ShareCapExceeded(token, held, cap);
    }

    function _checkBps(uint16 maxShareBps, uint16 minBufferBps) private pure {
        if (maxShareBps > BPS) revert BadBps(maxShareBps);
        if (minBufferBps > maxShareBps) revert BadBps(minBufferBps);
    }

    function _requireListed(address token) private view returns (GoldAsset storage a) {
        a = _assets[token];
        if (!a.listed) revert NotListed(token);
    }

    /// @notice The guardian's instant revoke of `role` from `account` (never DEFAULT_ADMIN_ROLE or UPGRADER_ROLE).
    /// Granting is not the guardian's: it goes through the timelock.
    function guardianRevoke(bytes32 role, address account) external onlyRole(GUARDIAN_ROLE) {
        if (role == DEFAULT_ADMIN_ROLE || role == UPGRADER_ROLE) revert GuardianCannotRevoke(role);
        _revokeRole(role, account);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    uint256[42] private __gap;
}
