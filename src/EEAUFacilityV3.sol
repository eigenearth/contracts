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
import {IBridgeFlows} from "./simple/BridgedReserveOracle.sol";

/// @title EEAUFacilityV3
/// @notice The third implementation of the EEAUFacility proxy: EEAUFacilityV2 plus the security review's fixes
/// (docs/SECURITY_REVIEW.md v0.2: SR-01, SR-03, SR-05). An UPGRADE through the 24-hour timelock after launch, from
/// V1 (the launched implementation) or from V2; the launch deploy keeps src/EEAUFacility.sol unchanged.
///
/// New in V3 (8 December 2026):
///   - **SR-01, EEAU bridged out stays backed.** The backing check compares backing with the EEAU this chain's
///     backing must cover: local supply + EEAU bridged out − EEAU bridged in (TokenBridge `sentOut`/`receivedIn`,
///     read as BridgedReserveOracle reads them), plus the ounces redeemed for physical bars and not yet released
///     (SR-03). {mintAgainstVault}, {withdraw} and {isFullyBacked} use it.
///   - **SR-03, the issuer key no longer chooses the recipient.** {mintAgainstVault} mints only to an address on
///     the mint-recipient list, which the admin (the timelock) sets: RCH's EEAU inventory and the delivery and roll
///     services. The guardian may strike one off at once. And {redeemForPhysical} RESERVES the redeemed ounces until
///     the VaultLedger confirms their release ({releaseRedemption}, called by the ledger, the ATTESTOR), so they
///     cannot be minted again in between; the admin can reverse a redemption that will not be delivered
///     ({cancelRedemption}: the EEAU is minted back to the holder).
///   - **SR-05, listing is the timelock's.** A token can be listed (by the asset manager) only once the admin has
///     approved it ({setAssetApproved}); the guardian may withdraw an approval at once. Tokens listed before the
///     upgrade are approved by {initializeV3}.
/// Below, V2's description, unchanged:
///
/// (V2) The second implementation of the EEAUFacility proxy (an UPGRADE through the timelock, never a
/// change to the launch deploy, which keeps src/EEAUFacility.sol unchanged). Mints and redeems EEAU (one fine
/// ounce of vault gold) and exchanges it at exactly 1:1 with a list of **eligible gold tokens**, each worth one
/// troy fine ounce (e.g. Tether Gold XAUt0, Paxos Gold PAXG; intended only, no agreements).
///
/// New in V2 (owner, 7 December 2026, docs/SWAP_UNIVERSE.md):
///   - **Brokerage, billed on top in the gold coin** ("add our commission to the bill in the gold coin"):
///     a per-token `feeBps` (at most MAX_FEE_BPS = 1%), charged in that gold token on top of the ounces
///     swapped, rounded UP to the token's smallest unit, and paid straight to `feeRecipient` (RCH). The rate
///     stays exactly 1:1: N ounces of the token always give N EEAU, and N EEAU always give N ounces of the
///     token. The fee never mints EEAU and never sits in the facility, so the facility's holding is backing
///     only.
///   - **Buffer floor** per token (`minBufferUnits`, in the token's own units): the holding kept for
///     redemptions is the GREATER of the floor and `minBufferBps` of EEAU supply. {withdraw} respects it.
///   - {listAssetWithTerms} lists a token with its fee and floor in one call (no fee-free window).
///
/// What the contract guarantees:
///   1. The rate is always exactly 1:1 ounce for ounce, atomic, both ways; the brokerage is separate, on top,
///      in the gold token, and shown separately in the quote and the event.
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
contract EEAUFacilityV3 is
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
    /// @notice The highest brokerage a token may carry: 1% (owner's rate: 0.50%, 50 bps).
    uint16 public constant MAX_FEE_BPS = 100;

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

    // ---- V2 storage: appended after every V1 variable, in what was the gap's first two slots (7 and 8); the gap
    // shrinks from 42 to 40 and still ends at slot 48. The mapping comes first so that feeRecipient takes a whole
    // slot of its own rather than packing beside maxAttestationAge (checked by script/check_storage_layout.py).

    /// @notice V2 terms per token: brokerage and the buffer floor.
    struct AssetTerms {
        uint16 feeBps; // brokerage on top, in the gold token, rounded up; at most MAX_FEE_BPS
        uint256 minBufferUnits; // buffer floor in the TOKEN's own units (XAUt0: 6 dp)
    }

    mapping(address token => AssetTerms) private _terms;

    /// @notice Who receives the brokerage (RCH; set by the admin, the timelock).
    address public feeRecipient;

    // ---- V3 storage (security review, 8 Dec 2026): appended after V2's, in what was the gap's slots 9 to 13; the
    // gap shrinks from 40 to 35 and still ends at slot 48 (checked by script/check_storage_layout.py).

    /// @notice A redemption for physical bars awaiting its signed vault release (SR-03).
    struct Redemption {
        address holder; // who redeemed (and gets the EEAU back if the redemption is cancelled); non-zero once used
        uint256 pending; // ounces burned and not yet released from the vault, in EEAU units
    }

    /// @notice The TokenBridge whose flows count in the backing check (SR-01); address(0) = no bridge.
    IBridgeFlows public bridge;
    /// @notice Who {mintAgainstVault} may mint to (SR-03): set by the admin (the timelock).
    mapping(address recipient => bool) public mintRecipient;
    /// @notice Ounces redeemed for physical bars and not yet released from the vault (SR-03).
    uint256 public pendingPhysical;
    mapping(bytes32 ref => Redemption) private _redemptions;
    /// @notice Tokens the admin (the timelock) has approved for listing (SR-05).
    mapping(address token => bool) public assetApproved;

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
    event FeeRecipientSet(address indexed recipient);
    event AssetTermsSet(address indexed token, uint16 feeBps, uint256 minBufferUnits);
    /// @notice The brokerage on one swap, beside SwappedIn / SwappedOut (which show the ounces): `ounces` is the
    /// swap's token amount, `fee` the brokerage in the same token, paid by `payer` to `recipient`.
    event SwapFeeCharged(
        address indexed token, address indexed payer, address indexed recipient, bool swapIn, uint256 ounces, uint256 fee
    );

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
    error FeeTooHigh(uint16 feeBps, uint16 maxFeeBps);
    error NoFeeRecipient();
    /// @notice {mintAgainstVault} to an address not on the mint-recipient list (SR-03).
    error RecipientNotAllowed(address to);
    /// @notice Listing a token the admin has not approved (SR-05).
    error AssetNotApproved(address token);
    /// @notice A redemption reference already used (each redemption has its own, from the server).
    error RedemptionRefUsed(bytes32 ref);
    /// @notice No redemption pending under this reference.
    error NoRedemption(bytes32 ref);
    /// @notice The backing check (SR-01, SR-03): what this chain's backing must cover exceeds it.
    error Underbacked(uint256 obligations, uint256 backing);

    event BridgeSet(address indexed bridge);
    event MintRecipientSet(address indexed recipient, bool allowed);
    event AssetApprovalSet(address indexed token, bool approved);
    /// @notice Ounces reserved for a physical redemption (beside RedeemedForPhysical).
    event RedemptionReserved(bytes32 indexed ref, address indexed holder, uint256 amount, uint256 pendingTotal);
    /// @notice The vault confirmed the release of (part of) a redemption's bars.
    event RedemptionReleased(bytes32 indexed ref, uint256 amount, uint256 left, uint256 pendingTotal);
    /// @notice A redemption reversed by the admin: the EEAU minted back to the holder.
    event RedemptionCancelled(bytes32 indexed ref, address indexed holder, uint256 amount);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice The V2 step, run by the timelock in the same transaction as the upgrade
    /// (`upgradeToAndCall(v2, initializeV2(recipient))`). Sets who receives the brokerage.
    function initializeV2(address feeRecipient_) external reinitializer(2) onlyRole(DEFAULT_ADMIN_ROLE) {
        _setFeeRecipient(feeRecipient_);
    }

    /// @notice The V3 step, run by the timelock in the upgrade's own transaction
    /// (`upgradeToAndCall(v3, initializeV3(bridge, recipients))`): sets the bridge whose flows count (address(0)
    /// until a route is opened), the first mint recipients, and approves every token already listed (SR-05).
    function initializeV3(address bridge_, address[] calldata recipients)
        external
        reinitializer(3)
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        _setBridge(bridge_);
        for (uint256 i; i < recipients.length; ++i) {
            _setMintRecipient(recipients[i], true);
        }
        uint256 n = _assetList.length;
        for (uint256 i; i < n; ++i) {
            _setAssetApproved(_assetList[i], true);
        }
    }

    /// @notice The implementation's version (V1 has no such function).
    function version() external pure returns (uint256) {
        return 3;
    }

    // --------------------------------------------------------- V3 settings

    /// @notice The TokenBridge whose `sentOut`/`receivedIn` count in the backing check (SR-01). Set it in the
    /// same timelock batch that opens a route (`TokenBridge.setChain`), and that switches EEAU's reserve oracle.
    function setBridge(address bridge_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setBridge(bridge_);
    }

    /// @notice Allow or refuse a {mintAgainstVault} recipient (SR-03): RCH's EEAU inventory, the delivery and
    /// roll services. The admin's (the timelock): it is where new ounces go.
    function setMintRecipient(address recipient, bool allowed) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setMintRecipient(recipient, allowed);
    }

    /// @notice The guardian strikes a mint recipient off at once (e.g. a compromised inventory wallet).
    function guardianRemoveMintRecipient(address recipient) external onlyRole(GUARDIAN_ROLE) {
        _setMintRecipient(recipient, false);
    }

    /// @notice Approve or withdraw a gold token for listing (SR-05). The admin's (the timelock): a listed token
    /// counts as backing at once, so only the timelock decides which tokens may.
    function setAssetApproved(address token, bool approved) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setAssetApproved(token, approved);
    }

    /// @notice The guardian withdraws an approval at once (a token not yet listed can then never be listed;
    /// halting a listed one is {haltAsset}).
    function guardianWithdrawAssetApproval(address token) external onlyRole(GUARDIAN_ROLE) {
        _setAssetApproved(token, false);
    }

    function _setBridge(address bridge_) private {
        bridge = IBridgeFlows(bridge_);
        emit BridgeSet(bridge_);
    }

    function _setMintRecipient(address recipient, bool allowed) private {
        if (recipient == address(0)) revert ZeroAddress();
        mintRecipient[recipient] = allowed;
        emit MintRecipientSet(recipient, allowed);
    }

    function _setAssetApproved(address token, bool approved) private {
        if (token == address(0)) revert ZeroAddress();
        assetApproved[token] = approved;
        emit AssetApprovalSet(token, approved);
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
        _list(token, maxShareBps, minBufferBps);
    }

    /// @notice List a gold token with its brokerage and buffer floor in one call, so it is never listed
    /// without its fee. `minBufferUnits` is in the token's own units.
    function listAssetWithTerms(
        address token,
        uint16 maxShareBps,
        uint16 minBufferBps,
        uint16 feeBps,
        uint256 minBufferUnits
    ) external onlyRole(ASSET_MANAGER_ROLE) {
        _list(token, maxShareBps, minBufferBps);
        _setTerms(token, feeBps, minBufferUnits);
    }

    /// @notice Change a listed token's brokerage and buffer floor.
    function setAssetTerms(address token, uint16 feeBps, uint256 minBufferUnits)
        external
        onlyRole(ASSET_MANAGER_ROLE)
    {
        _requireListed(token);
        _setTerms(token, feeBps, minBufferUnits);
    }

    /// @notice Who receives the brokerage (RCH). The admin's (the timelock): it is where money goes.
    function setFeeRecipient(address recipient) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setFeeRecipient(recipient);
    }

    function _setFeeRecipient(address recipient) private {
        if (recipient == address(0)) revert ZeroAddress();
        feeRecipient = recipient;
        emit FeeRecipientSet(recipient);
    }

    function _setTerms(address token, uint16 feeBps, uint256 minBufferUnits) private {
        if (feeBps > MAX_FEE_BPS) revert FeeTooHigh(feeBps, MAX_FEE_BPS);
        if (feeBps != 0 && feeRecipient == address(0)) revert NoFeeRecipient();
        _terms[token] = AssetTerms({feeBps: feeBps, minBufferUnits: minBufferUnits});
        emit AssetTermsSet(token, feeBps, minBufferUnits);
    }

    function _list(address token, uint16 maxShareBps, uint16 minBufferBps) private {
        if (token == address(0)) revert ZeroAddress();
        if (!assetApproved[token]) revert AssetNotApproved(token); // SR-05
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
        delete _terms[token];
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

    /// @notice Deposit an eligible gold token, receive the same ounces in EEAU. `tokenAmount` is the ounces
    /// swapped; the brokerage ({quoteSwapIn}) is pulled ON TOP, in the same token, to the fee recipient, so
    /// the caller approves `tokenAmount + fee`.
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
        eeau.mint(to, eeauAmount); // reverts unless `to` may hold EEAU (blocklist, sanctions)
        emit SwappedIn(token, msg.sender, to, tokenAmount, eeauAmount);
        _collectFee(token, true, tokenAmount);
    }

    /// @notice Return EEAU, receive the same ounces in an eligible gold token. The brokerage
    /// ({quoteSwapOut}) is pulled ON TOP from the caller in that gold token (an approval of the fee), AFTER the
    /// payout: a holder that swaps out to itself may pay the fee from the ounces it has just received.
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
        _collectFee(token, false, tokenAmount);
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
        if (!mintRecipient[to]) revert RecipientNotAllowed(to); // SR-03
        _requireFresh();
        eeau.mint(to, amount);
        _requireBacked();
        emit MintedAgainstVault(to, amount, ref);
    }

    /// @notice Burn EEAU that a holder redeems for physical bars (handled off-chain). V3 (SR-03): the ounces are
    /// RESERVED under `ref` until the vault's signed release names the same `ref`, so they never become headroom
    /// for a new mint. `ref` is the redemption's own reference (from the server), used once.
    function redeemForPhysical(uint256 amount, bytes32 ref) external whenNotPaused nonReentrant {
        if (amount == 0) revert ZeroAmount();
        if (ref == 0) revert ZeroAmount();
        Redemption storage d = _redemptions[ref];
        if (d.holder != address(0)) revert RedemptionRefUsed(ref);
        d.holder = msg.sender;
        d.pending = amount;
        pendingPhysical += amount;
        HolderBurn.burnOwn(eeau, msg.sender, amount, ref); // free tokens only (audit finding 1)
        emit RedeemedForPhysical(msg.sender, amount, ref);
        emit RedemptionReserved(ref, msg.sender, amount, pendingPhysical);
    }

    /// @notice The VaultLedger (ATTESTOR_ROLE) reports a signed release under `ref`: the reservation falls by up to
    /// `amount`. A release with no redemption under its ref (a vault sale) changes nothing.
    /// @return released The ounces taken off the reservation.
    function releaseRedemption(bytes32 ref, uint256 amount) external onlyRole(ATTESTOR_ROLE) returns (uint256 released) {
        Redemption storage d = _redemptions[ref];
        released = amount < d.pending ? amount : d.pending;
        if (released == 0) return 0;
        d.pending -= released;
        pendingPhysical -= released;
        emit RedemptionReleased(ref, released, d.pending, pendingPhysical);
    }

    /// @notice Reverse a redemption that will not be delivered (refused, withdrawn): the reserved ounces are minted
    /// back to the holder. The admin's (the timelock).
    function cancelRedemption(bytes32 ref) external onlyRole(DEFAULT_ADMIN_ROLE) nonReentrant {
        Redemption storage d = _redemptions[ref];
        uint256 amount = d.pending;
        if (amount == 0) revert NoRedemption(ref);
        d.pending = 0;
        pendingPhysical -= amount;
        eeau.mint(d.holder, amount);
        emit RedemptionCancelled(ref, d.holder, amount);
    }

    /// @notice A redemption's holder and the ounces still reserved for it.
    function redemption(bytes32 ref) external view returns (Redemption memory) {
        return _redemptions[ref];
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
        uint256 required = _buffer(token, a);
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

    /// @notice V3: true when this chain's backing covers {obligations} (local supply, plus EEAU bridged out less
    /// EEAU bridged in, plus ounces reserved for physical redemptions).
    function isFullyBacked() external view returns (bool) {
        return obligations() <= backing();
    }

    /// @notice What this chain's backing must cover (SR-01, SR-03): EEAU supply here, plus EEAU bridged out to
    /// other chains less EEAU bridged in (never below zero), plus ounces redeemed for bars and not yet released.
    function obligations() public view returns (uint256) {
        uint256 supply = eeau.totalSupply();
        (uint256 inFlow, uint256 outFlow) = bridgeFlows();
        uint256 plus = supply + outFlow + pendingPhysical;
        return plus > inFlow ? plus - inFlow : 0;
    }

    /// @notice EEAU received from and sent to other chains through {bridge} (both 0 with no bridge set).
    function bridgeFlows() public view returns (uint256 receivedIn, uint256 sentOut) {
        IBridgeFlows b = bridge;
        if (address(b) == address(0)) return (0, 0);
        bytes32 id = b.assetOf(address(eeau));
        if (id == bytes32(0)) return (0, 0);
        IBridgeFlows.Asset memory a = b.getAsset(id);
        return (a.receivedIn, a.sentOut);
    }

    /// @notice Holding of `token` that must stay here for redemptions: the greater of the floor and the
    /// share of supply.
    function minBuffer(address token) external view returns (uint256) {
        return _buffer(token, _requireListed(token));
    }

    /// @notice The buffer's two parts, in the token's units, and which one binds.
    function bufferBreakdown(address token)
        external
        view
        returns (uint256 floorUnits, uint256 shareUnits, uint256 required, bool floorBinds)
    {
        GoldAsset storage a = _requireListed(token);
        floorUnits = _terms[token].minBufferUnits;
        shareUnits = _shareBuffer(a);
        floorBinds = floorUnits >= shareUnits;
        required = floorBinds ? floorUnits : shareUnits;
    }

    /// @notice A token's brokerage and buffer floor.
    function termsOf(address token) external view returns (AssetTerms memory) {
        return _terms[token];
    }

    /// @notice The brokerage on `tokenAmount` ounces of `token`, in token units, rounded up.
    function feeOf(address token, uint256 tokenAmount) public view returns (uint256) {
        uint16 f = _terms[token].feeBps;
        if (f == 0 || tokenAmount == 0) return 0;
        return Math.mulDiv(tokenAmount, f, BPS, Math.Rounding.Ceil);
    }

    /// @notice What a swap in of `tokenAmount` gives and costs: the EEAU received, the brokerage, and the
    /// total the caller pays (and must approve), all but `eeauAmount` in the token's units.
    function quoteSwapIn(address token, uint256 tokenAmount)
        external
        view
        returns (uint256 eeauAmount, uint256 fee, uint256 totalPaid)
    {
        GoldAsset storage a = _requireListed(token);
        eeauAmount = tokenAmount * a.scale;
        fee = feeOf(token, tokenAmount);
        totalPaid = tokenAmount + fee;
    }

    /// @notice What a swap out of `eeauAmount` gives and costs: the token received and the brokerage the
    /// caller pays on top in the token (and must approve), both in the token's units.
    function quoteSwapOut(address token, uint256 eeauAmount) external view returns (uint256 tokenAmount, uint256 fee) {
        GoldAsset storage a = _requireListed(token);
        if (eeauAmount % a.scale != 0) revert NotWholeTokenUnit(eeauAmount, a.scale);
        tokenAmount = eeauAmount / a.scale;
        fee = feeOf(token, tokenAmount);
    }

    // -------------------------------------------------------------- internal

    function _shareBuffer(GoldAsset storage a) private view returns (uint256) {
        return Math.mulDiv(eeau.totalSupply(), a.minBufferBps, uint256(BPS) * a.scale, Math.Rounding.Ceil);
    }

    function _buffer(address token, GoldAsset storage a) private view returns (uint256) {
        uint256 floorUnits = _terms[token].minBufferUnits;
        uint256 share = _shareBuffer(a);
        return floorUnits > share ? floorUnits : share;
    }

    /// @dev The brokerage, in the gold token, from the caller straight to the fee recipient; exact or refused.
    function _collectFee(address token, bool isIn, uint256 ounces) private {
        uint256 fee = feeOf(token, ounces);
        if (fee == 0) return;
        address r = feeRecipient;
        if (r == address(0)) revert NoFeeRecipient();
        uint256 before = IERC20(token).balanceOf(r);
        IERC20(token).safeTransferFrom(msg.sender, r, fee);
        uint256 got = IERC20(token).balanceOf(r) - before;
        if (got != fee) revert FeeOnTransfer(fee, got);
        emit SwapFeeCharged(token, msg.sender, r, isIn, ounces, fee);
    }

    function _requireBacked() private view {
        uint256 o = obligations();
        uint256 b = backing();
        if (o > b) revert Underbacked(o, b);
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

    uint256[35] private __gap; // V1: 42 (slots 7..48); V2 took 7 (_terms) and 8 (feeRecipient); V3 took 9..13: 14..48
}
