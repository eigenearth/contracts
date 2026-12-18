// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {AccessControlDefaultAdminRulesUpgradeable} from
    "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlDefaultAdminRulesUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {EIP712Upgradeable} from "@openzeppelin/contracts-upgradeable/utils/cryptography/EIP712Upgradeable.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

import {Registry} from "./Registry.sol";
import {CorporateActions, ActionKind} from "./CorporateActions.sol";
import {Security, Mode, Account, AccountStatus, Reason} from "./RegistryTypes.sol";

/// @notice The allow-list calls NoteForms makes on a gated EigenToken (vintages, D27).
interface IAllowListToken {
    function gated() external view returns (bool);
    function isVerified(address account) external view returns (bool);
    function isBlocked(address account) external view returns (bool);
    function registerIdentity(address account, address identity_, uint16 country) external;
}

/// @title NoteForms
/// @notice The bridge between a series' two forms (D28 framing B; docs/GOLD_NOTES_PLAN.md §3.3,
/// §4; Note Trust Deed cl. 8). This contract's address is the **form address**: it holds, as one
/// ordinary token holder, exactly the tokens that the Note form represents. The token contracts,
/// VaultRoll, HoldbackEscrow and the loss order see one holder; the Registry splits it among
/// Note accounts.
///
/// The invariant, checked before and after every conversion: for each linked series,
/// `token.balanceOf(this) >= registry.supplyOf(series)`: every Note is backed by a token held here.
/// A SHORTFALL (a roll round burned the form address's vintage tokens) stops every conversion of
/// that series until a keeper runs the matching corporate action (`syncRoll`). A SURPLUS (EEAU
/// minted to the form address by a roll, recovery tokens, or anyone's transfer) never stops
/// anything (security review REG-01, 8 December 2026: one donated base unit used to halt a series);
/// it is unallocated until the keeper distributes it to the Note holders (`syncRoll`,
/// `syncDistribution`) or the admin (the timelock) sweeps a stray amount (`sweepSurplus`).
///
///   - Token -> Note: `depositToNote`, with a deposit ticket signed by the Registrar's ticket
///     signer (the holder has registered and passed KYC), or `issueAsNote` (primary issue from
///     the Issuer's wallet). Always 1:1, no fee (D28).
///   - Note -> token: `convertToToken` by the account's controller, to a wallet the holder has
///     proved: either the fallback wallet whose salted hash is on the account, or a wallet that
///     signs its consent. On a gated vintage the wallet is added to the allow-list (never if
///     blocked). Always 1:1, no fee.
///   - Wind-down (Note Trust Deed cl. 16): when the trustee sets it, a holder converts its own
///     Notes to its fallback wallet with `selfConvert`, with no Registrar involved.
/// @custom:security-contact security@eigenearth.xyz
contract NoteForms is
    AccessControlDefaultAdminRulesUpgradeable,
    EIP712Upgradeable,
    UUPSUpgradeable,
    ReentrancyGuardTransient
{
    using SafeERC20 for IERC20;

    /// @notice Primary issue in Note form from the Issuer's own wallet.
    bytes32 public constant ISSUER_ROLE = keccak256("ISSUER_ROLE");
    /// @notice The Registrar's signer for deposit tickets (the back end, after KYC).
    bytes32 public constant TICKET_SIGNER_ROLE = keccak256("TICKET_SIGNER_ROLE");
    /// @notice The keeper that runs the corporate action after a roll or a distribution.
    bytes32 public constant SYNC_ROLE = keccak256("SYNC_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    bytes32 public constant DEPOSIT_TYPEHASH = keccak256(
        "DepositTicket(address wallet,bytes32 account,uint64 security,uint256 amount,uint256 nonce,uint64 deadline)"
    );
    bytes32 public constant WALLET_TYPEHASH =
        keccak256("WalletConsent(bytes32 account,address wallet,uint64 security,uint256 amount,uint64 deadline)");

    struct DepositTicket {
        address wallet;
        bytes32 account;
        uint64 security;
        uint256 amount;
        uint256 nonce;
        uint64 deadline;
    }

    /// @notice How the holder proves the destination wallet is its own.
    struct WalletProof {
        bytes32 salt; // non-zero: the fallback wallet, keccak256(abi.encode(account, wallet, salt))
        uint64 deadline; // otherwise: a WalletConsent signed by the wallet
        bytes signature;
    }

    /// @custom:storage-location erc7201:eigengold.storage.NoteForms
    struct FormsStorage {
        Registry registry;
        CorporateActions actions;
        mapping(uint64 security => address) tokenOf;
        mapping(address token => uint64) securityOf;
        mapping(bytes32 digest => bool) used;
        uint64[] linked;
    }

    // keccak256(abi.encode(uint256(keccak256("eigengold.storage.NoteForms")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_SLOT = 0xabc46f4a53b663f6480414724f5ee31b5d86945648654bb816280683e1770800;

    event Linked(uint64 indexed security, address indexed token);
    event Deposited(
        uint64 indexed security, bytes32 indexed account, address indexed wallet, uint256 amount, bytes32 ref
    );
    event Converted(
        uint64 indexed security, bytes32 indexed account, address indexed wallet, uint256 amount, bytes32 ref
    );
    event SelfConverted(uint64 indexed security, bytes32 indexed account, address indexed wallet, uint256 amount);
    /// @notice Unallocated tokens (above the Note supply) swept by the admin.
    event SurplusSwept(uint64 indexed security, address indexed to, uint256 amount, bytes32 ref);
    event SyncAnnounced(uint64 indexed source, uint64 indexed target, uint256 actionId, uint256 debit, uint256 credit);

    error ZeroValue();
    error NotTwoForm(uint64 security);
    error AlreadyLinked();
    error DecimalsMismatch(uint8 token, uint8 security);
    error NotLinked(uint64 security);
    error OutOfSync(uint64 security, uint256 tokens, uint256 notes);
    error Expired();
    error TicketUsed();
    error BadTicket();
    error NotSender();
    error NotController(bytes32 account);
    error AccountNotActive(bytes32 account);
    error BadWalletProof();
    error WalletBlocked(address wallet);
    error NotWindDown(uint64 security);
    error NothingToSync();
    error ExceedsSurplus(uint64 security, uint256 amount, uint256 surplus);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin, uint48 adminDelay, Registry registry_, CorporateActions actions_)
        external
        initializer
    {
        if (admin == address(0) || address(registry_) == address(0) || address(actions_) == address(0)) {
            revert ZeroValue();
        }
        __AccessControlDefaultAdminRules_init(adminDelay, admin);
        __EIP712_init("EigenGold NoteForms", "1");
        FormsStorage storage $ = _s();
        $.registry = registry_;
        $.actions = actions_;
    }

    /// @notice Link a TwoForm series to its token. The series must name this contract as its
    /// module, have the token's decimals (every conversion is exact) and no Notes yet.
    function link(uint64 security, address token) external onlyRole(DEFAULT_ADMIN_ROLE) {
        FormsStorage storage $ = _s();
        Security memory sec = $.registry.getSecurity(security);
        if (sec.mode != Mode.TwoForm || sec.module != address(this)) revert NotTwoForm(security);
        if ($.tokenOf[security] != address(0) || $.securityOf[token] != 0) revert AlreadyLinked();
        uint8 d = IERC20Metadata(token).decimals();
        if (d != sec.decimals) revert DecimalsMismatch(d, sec.decimals);
        if (sec.supply != 0) revert OutOfSync(security, 0, sec.supply);
        $.tokenOf[security] = token;
        $.securityOf[token] = security;
        $.linked.push(security);
        emit Linked(security, token);
    }

    // =========================================================================================
    // Token -> Note
    // =========================================================================================

    /// @notice A registered, verified holder moves tokens from its wallet into Note form. The
    /// Registrar's ticket binds wallet, account, series, amount and deadline (plan §4.1).
    function depositToNote(DepositTicket calldata t, bytes calldata signature) external nonReentrant {
        if (msg.sender != t.wallet) revert NotSender();
        if (block.timestamp > t.deadline) revert Expired();
        FormsStorage storage $ = _s();
        bytes32 digest = _hashTypedDataV4(
            keccak256(abi.encode(DEPOSIT_TYPEHASH, t.wallet, t.account, t.security, t.amount, t.nonce, t.deadline))
        );
        if ($.used[digest]) revert TicketUsed();
        $.used[digest] = true;
        // the signer is a role holder: check each would need an enumeration; the ticket names it
        (address signer, bytes memory sig) = abi.decode(signature, (address, bytes));
        if (!hasRole(TICKET_SIGNER_ROLE, signer) || !SignatureChecker.isValidSignatureNow(signer, digest, sig)) {
            revert BadTicket();
        }
        _in(t.security, t.account, t.wallet, t.amount, Reason.ConvertIn, digest);
        emit Deposited(t.security, t.account, t.wallet, t.amount, digest);
    }

    /// @notice Primary issue in Note form: the Issuer's wallet already holds the newly minted
    /// tokens (minted under the series' cap) and moves them straight into the investor's account.
    function issueAsNote(uint64 security, bytes32 account, uint256 amount, bytes32 ref)
        external
        nonReentrant
        onlyRole(ISSUER_ROLE)
    {
        _in(security, account, msg.sender, amount, Reason.Issue, ref);
        emit Deposited(security, account, msg.sender, amount, ref);
    }

    // =========================================================================================
    // Note -> token
    // =========================================================================================

    /// @notice Convert Notes back to tokens, to a wallet the holder has proved (plan §4.2).
    function convertToToken(
        uint64 security,
        bytes32 account,
        uint256 amount,
        address wallet,
        WalletProof calldata proof,
        bytes32 ref
    ) external nonReentrant {
        FormsStorage storage $ = _s();
        if (!$.registry.isController(account, msg.sender)) revert NotController(account);
        Account memory a = $.registry.getAccount(account);
        if (a.status != AccountStatus.Active) revert AccountNotActive(account);
        if (proof.salt != bytes32(0)) {
            if (
                a.fallbackWalletHash == bytes32(0)
                    || keccak256(abi.encode(account, wallet, proof.salt)) != a.fallbackWalletHash
            ) {
                revert BadWalletProof();
            }
        } else {
            if (block.timestamp > proof.deadline) revert Expired();
            bytes32 digest = _hashTypedDataV4(
                keccak256(abi.encode(WALLET_TYPEHASH, account, wallet, security, amount, proof.deadline))
            );
            if ($.used[digest]) revert TicketUsed();
            $.used[digest] = true;
            if (!SignatureChecker.isValidSignatureNow(wallet, digest, proof.signature)) revert BadWalletProof();
        }
        _out(security, account, wallet, amount, ref);
        emit Converted(security, account, wallet, amount, ref);
    }

    /// @notice Wind-down mode: the holder converts its own Notes to its fallback wallet. Proof is
    /// the salt behind the account's fallback-wallet hash, sent from that wallet.
    function selfConvert(uint64 security, bytes32 account, uint256 amount, bytes32 salt) external nonReentrant {
        FormsStorage storage $ = _s();
        if (!$.registry.getSecurity(security).windDown) revert NotWindDown(security);
        Account memory a = $.registry.getAccount(account);
        if (
            a.fallbackWalletHash == bytes32(0)
                || keccak256(abi.encode(account, msg.sender, salt)) != a.fallbackWalletHash
        ) {
            revert BadWalletProof();
        }
        _out(security, account, msg.sender, amount, "WIND_DOWN");
        emit SelfConverted(security, account, msg.sender, amount);
    }

    // =========================================================================================
    // Keeping the forms in line after a roll or a distribution
    // =========================================================================================

    /// @notice After a D24 roll round: the form address lost `source` tokens (burned in the roll)
    /// and gained `target` tokens (the vault token, less the 2% commission). Announce the
    /// conversion that moves every Note account by the same fraction.
    function syncRoll(uint64 source, uint64 target, bytes32 ref) external onlyRole(SYNC_ROLE) returns (uint256 id) {
        (uint256 srcTokens, uint256 srcNotes) = _position(source);
        (uint256 tgtTokens, uint256 tgtNotes) = _position(target);
        if (srcTokens >= srcNotes || tgtTokens <= tgtNotes) revert NothingToSync();
        uint256 debit = srcNotes - srcTokens;
        uint256 credit = tgtTokens - tgtNotes;
        id = _s().actions.announce(ActionKind.Conversion, source, target, debit, credit, ref);
        emit SyncAnnounced(source, target, id, debit, credit);
    }

    /// @notice Tokens of `target` arrived at the form address in respect of `source` (recovery
    /// tokens at settlement): distribute them pro rata to `source` Note holders, in Note form.
    /// With `target == source` (tokens of the series itself sent to the form address), they are
    /// shared out pro rata as a split, so the Notes again match the tokens.
    function syncDistribution(uint64 source, uint64 target, bytes32 ref)
        external
        onlyRole(SYNC_ROLE)
        returns (uint256 id)
    {
        if (source != target) {
            (uint256 srcTokens, uint256 srcNotes) = _position(source);
            if (srcTokens < srcNotes) revert OutOfSync(source, srcTokens, srcNotes);
        }
        (uint256 tgtTokens, uint256 tgtNotes) = _position(target);
        if (tgtTokens <= tgtNotes) revert NothingToSync();
        uint256 credit = tgtTokens - tgtNotes;
        ActionKind kind = source == target ? ActionKind.Split : ActionKind.Distribution;
        id = _s().actions.announce(kind, source, target, 0, credit, ref);
        emit SyncAnnounced(source, target, id, 0, credit);
    }

    // =========================================================================================
    // Views
    // =========================================================================================

    /// @notice True when every Note of `security` is backed by a token held here (any surplus is unallocated).
    function inSync(uint64 security) public view returns (bool) {
        (uint256 t, uint256 n) = _position(security);
        return t >= n;
    }

    /// @notice Tokens held here above the Note supply: unallocated (roll proceeds or recovery tokens awaiting their
    /// corporate action, or a stray transfer).
    function surplus(uint64 security) public view returns (uint256) {
        (uint256 t, uint256 n) = _position(security);
        return t > n ? t - n : 0;
    }

    /// @notice Sweep unallocated tokens (above the Note supply) out of the form address. The admin's (the timelock):
    /// a surplus may be roll proceeds or recovery tokens owed to Note holders, which the keeper distributes instead;
    /// only a stray transfer should be swept. Never reaches the tokens backing Notes.
    function sweepSurplus(uint64 security, address to, uint256 amount, bytes32 ref)
        external
        nonReentrant
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (amount == 0 || to == address(0)) revert ZeroValue();
        uint256 s_ = surplus(security);
        if (amount > s_) revert ExceedsSurplus(security, amount, s_);
        IERC20(_token(security)).safeTransfer(to, amount);
        _requireSync(security);
        emit SurplusSwept(security, to, amount, ref);
    }

    /// @return tokens Held at the form address. @return notes Note supply on the Registry.
    function position(uint64 security) external view returns (uint256 tokens, uint256 notes) {
        return _position(security);
    }

    function tokenOf(uint64 security) external view returns (address) {
        return _s().tokenOf[security];
    }

    function securityOf(address token) external view returns (uint64) {
        return _s().securityOf[token];
    }

    function linkedSecurities() external view returns (uint64[] memory) {
        return _s().linked;
    }

    function registry() external view returns (Registry) {
        return _s().registry;
    }

    // =========================================================================================
    // Internals
    // =========================================================================================

    function _in(uint64 security, bytes32 account, address from, uint256 amount, Reason reason, bytes32 ref) private {
        if (amount == 0) revert ZeroValue();
        FormsStorage storage $ = _s();
        IERC20 token = IERC20(_token(security));
        _requireSync(security);
        uint256 before = token.balanceOf(address(this));
        token.safeTransferFrom(from, address(this), amount);
        if (token.balanceOf(address(this)) != before + amount) revert OutOfSync(security, before, amount);
        $.registry.issue(security, account, amount, reason, ref);
        _requireSync(security);
    }

    function _out(uint64 security, bytes32 account, address wallet, uint256 amount, bytes32 ref) private {
        if (amount == 0 || wallet == address(0)) revert ZeroValue();
        FormsStorage storage $ = _s();
        address token = _token(security);
        _requireSync(security);
        IAllowListToken t = IAllowListToken(token);
        if (t.isBlocked(wallet)) revert WalletBlocked(wallet);
        if (t.gated() && !t.isVerified(wallet)) t.registerIdentity(wallet, address(0), 0);
        $.registry.cancel(security, account, amount, Reason.ConvertOut, ref);
        IERC20(token).safeTransfer(wallet, amount);
        _requireSync(security);
    }

    function _requireSync(uint64 security) private view {
        (uint256 t, uint256 n) = _position(security);
        if (t < n) revert OutOfSync(security, t, n);
    }

    function _position(uint64 security) private view returns (uint256 tokens, uint256 notes) {
        FormsStorage storage $ = _s();
        tokens = IERC20(_token(security)).balanceOf(address(this));
        notes = $.registry.supplyOf(security);
    }

    function _token(uint64 security) private view returns (address token) {
        token = _s().tokenOf[security];
        if (token == address(0)) revert NotLinked(security);
    }

    function _s() private pure returns (FormsStorage storage $) {
        assembly {
            $.slot := STORAGE_SLOT
        }
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}
}
