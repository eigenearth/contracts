// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

import {IERC3643Token} from "./interfaces/IERC3643.sol";
import {HolderBurn} from "./lib/HolderBurn.sol";

/// @title TokenBridge
/// @notice Issuer-run burn-and-mint bridge for EigenGold's ERC-3643 tokens
/// (vintages and EEAU) between Base and Arbitrum (D12). One per chain.
///
/// Flow (Base ↔ Arbitrum):
///   1. source: holder calls `send`; the bridge burns the holder's tokens and
///      records the request.
///   2. the operator (KMS key, off-chain relay) sees the event and calls
///      `fulfil` on the destination, which mints to the recipient. Replay is
///      blocked by `fulfilled[srcChainId][requestId]`.
///   3. if the destination cannot mint (e.g. recipient not verified there),
///      the source refunds exactly the recorded request.
/// One transaction for the holder, seconds to settle, no third-party bridge
/// ever holds the tokens. The canonical L2→L1→L2 route would take ~7 days.
///
/// Design points:
///   - assets are keyed by a stable `assetId`, never by address;
///   - refunds only for a recorded, still-pending request, for its exact
///     amount;
///   - fees are per asset and destination, in that token's units;
///   - the operator's mints are rate-limited per asset per day, and any single
///     mint above `largeTransferThreshold` needs a second role.
///
/// The cross-chain cap (Base supply + Arbitrum supply ≤ contracted ounces) is
/// kept because every mint here is matched by a burn on the other chain;
/// `sentOut`/`receivedIn` let the reconciler prove it before settlement.
///
/// Free bridging (owner, 3 Dec 2026): the fee per asset and destination defaults to zero, and
/// `sendWithSig` lets a holder sign a `BridgeIntent` (EIP-712; ERC-1271 for contract wallets and
/// Safes) that RCH's relay (RELAYER_ROLE) submits, paying the source gas as well as the destination
/// `fulfil`. The holder then needs no ETH on either chain. An intent carries the holder's next
/// nonce (`intentNonce`) and a deadline; the holder may void the next nonce with `cancelIntent`.
/// Type and domain as docs/BRIDGE_WEB.md §7.1 (the page's INTENT_TYPES).
/// The operator is trusted to mint only against real burns: KMS custody,
/// rate limits, the large-transfer approver and continuous reconciliation are
/// the controls. A messaging layer (e.g. CCIP) can replace the relay later.
contract TokenBridge is
    Initializable,
    AccessControlUpgradeable,
    PausableUpgradeable,
    UUPSUpgradeable,
    ReentrancyGuardTransient
{
    bytes32 public constant OPERATOR_ROLE = keccak256("OPERATOR_ROLE");
    bytes32 public constant LARGE_APPROVER_ROLE = keccak256("LARGE_APPROVER_ROLE");
    bytes32 public constant REFUND_ROLE = keccak256("REFUND_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice The guardian (the owner's Safe; owner, 4 December 2026): revokes an operational role at once, without
    /// the timelock. It can't grant, upgrade or touch the admin; granting stays the timelock's (its delay).
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @notice The guardian may not revoke this role (the admin's and the upgrader's stay with the timelock).
    error GuardianCannotRevoke(bytes32 role);
    /// @notice May submit holders' signed intents (`sendWithSig`): the relay's key.
    bytes32 public constant RELAYER_ROLE = keccak256("RELAYER_ROLE");

    /// @notice A holder's signed instruction to bridge (docs/BRIDGE_WEB.md §7.1).
    struct BridgeIntent {
        bytes32 assetId;
        uint256 amount;
        uint64 destChainId;
        address recipient;
        address holder;
        uint256 nonce;
        uint256 deadline;
    }

    enum RequestStatus {
        None,
        Pending,
        Refunded
    }

    struct Asset {
        IERC3643Token token;
        bool enabled;
        uint256 dailyMintLimit; // operator mints per UTC day, token units
        uint256 largeTransferThreshold; // single mint above this needs LARGE_APPROVER_ROLE
        uint256 mintedDay; // day index of `mintedToday`
        uint256 mintedToday;
        uint256 sentOut; // total burned here for other chains
        uint256 receivedIn; // total minted here from other chains
    }

    struct Request {
        bytes32 assetId;
        address sender;
        address recipient;
        uint64 destChainId;
        uint256 amount; // burned
        uint256 fee; // retained (not minted on the destination)
        RequestStatus status;
    }

    mapping(bytes32 assetId => Asset) private _assets;
    mapping(address token => bytes32 assetId) public assetOf;
    mapping(bytes32 assetId => mapping(uint64 destChainId => uint256)) public feeFor;
    mapping(uint64 chainId => bool) public supportedChain;
    mapping(bytes32 requestId => Request) private _requests;
    mapping(uint64 srcChainId => mapping(bytes32 requestId => bool)) public fulfilled;
    uint256 public nonce;
    /// @notice The nonce each holder's next signed intent must carry.
    mapping(address holder => uint256) public intentNonce;

    /// @notice EIP-712 type of a holder's signed intent.
    bytes32 public constant BRIDGE_INTENT_TYPEHASH = keccak256(
        "BridgeIntent(bytes32 assetId,uint256 amount,uint64 destChainId,address recipient,address holder,uint256 nonce,uint256 deadline)"
    );
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    event AssetSet(
        bytes32 indexed assetId, address token, bool enabled, uint256 dailyMintLimit, uint256 largeThreshold
    );
    event ChainSet(uint64 indexed chainId, bool supported);
    event FeeSet(bytes32 indexed assetId, uint64 indexed destChainId, uint256 fee);
    event Sent(
        bytes32 indexed requestId,
        bytes32 indexed assetId,
        address indexed sender,
        address recipient,
        uint64 destChainId,
        uint256 amount,
        uint256 netAmount
    );
    event Fulfilled(
        uint64 indexed srcChainId, bytes32 indexed requestId, bytes32 indexed assetId, address recipient, uint256 amount
    );
    event Refunded(bytes32 indexed requestId, bytes32 indexed assetId, address indexed sender, uint256 amount);
    /// @notice A holder voided its next intent nonce.
    event IntentCancelled(address indexed holder, uint256 nonce);

    error ZeroAddress();
    error ZeroAmount();
    error UnknownAsset(bytes32 assetId);
    error AssetDisabled(bytes32 assetId);
    error AssetTokenTaken(address token, bytes32 assetId);
    error UnsupportedChain(uint64 chainId);
    error FeeTooHigh(uint256 amount, uint256 fee);
    error AlreadyFulfilled(uint64 srcChainId, bytes32 requestId);
    error NotPending(bytes32 requestId);
    error DailyLimitExceeded(bytes32 assetId, uint256 requested, uint256 remaining);
    error NeedsLargeApprover(uint256 amount, uint256 threshold);
    error SignatureExpired(uint256 deadline);
    error BadSignature(address holder);
    error BadNonce(address holder, uint256 expected, uint256 given);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin) external initializer {
        if (admin == address(0)) revert ZeroAddress();
        __AccessControl_init();
        __Pausable_init();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
        _grantRole(PAUSER_ROLE, admin);
        _grantRole(REFUND_ROLE, admin);
        _grantRole(LARGE_APPROVER_ROLE, admin);
    }

    // ---------------------------------------------------------------- admin

    /// @param assetId stable cross-chain id, e.g. keccak256("EEAU2028"); the same on every chain
    function setAsset(bytes32 assetId, address token, bool enabled, uint256 dailyMintLimit, uint256 largeThreshold)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (assetId == 0 || token == address(0)) revert ZeroAddress();
        bytes32 existing = assetOf[token];
        if (existing != 0 && existing != assetId) revert AssetTokenTaken(token, existing);
        Asset storage a = _assets[assetId];
        if (address(a.token) != address(0) && address(a.token) != token) delete assetOf[address(a.token)];
        a.token = IERC3643Token(token);
        a.enabled = enabled;
        a.dailyMintLimit = dailyMintLimit;
        a.largeTransferThreshold = largeThreshold;
        assetOf[token] = assetId;
        emit AssetSet(assetId, token, enabled, dailyMintLimit, largeThreshold);
    }

    function setChain(uint64 chainId, bool supported) external onlyRole(DEFAULT_ADMIN_ROLE) {
        supportedChain[chainId] = supported;
        emit ChainSet(chainId, supported);
    }

    function setFee(bytes32 assetId, uint64 destChainId, uint256 fee) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _requireAsset(assetId);
        feeFor[assetId][destChainId] = fee;
        emit FeeSet(assetId, destChainId, fee);
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /// @dev Unpausing is deliberate (admin: Safe + timelock), so a compromised
    /// pauser cannot lift a pause, as in EnforcementAgent.
    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _unpause();
    }

    // --------------------------------------------------------------- source

    /// @notice Move `amount` of `assetId` to `recipient` on `destChainId`.
    /// `recipient` must be a verified holder on the destination chain.
    function send(bytes32 assetId, uint256 amount, uint64 destChainId, address recipient)
        external
        whenNotPaused
        nonReentrant
        returns (bytes32 requestId)
    {
        return _send(msg.sender, assetId, amount, destChainId, recipient);
    }

    /// @notice Gasless send: the relay submits an intent the holder signed, paying the gas, so the
    /// holder needs no ETH. Same rules as `send`; the burn is the holder's own free tokens
    /// (HolderBurn), never the relayer's. Only RELAYER_ROLE submits, so nobody else can spend a
    /// holder's nonces.
    /// @param signature EIP-712 `BridgeIntent` signature by `intent.holder` (EOA, or ERC-1271).
    function sendWithSig(BridgeIntent calldata intent, bytes calldata signature)
        external
        whenNotPaused
        nonReentrant
        onlyRole(RELAYER_ROLE)
        returns (bytes32 requestId)
    {
        if (block.timestamp > intent.deadline) revert SignatureExpired(intent.deadline);
        uint256 expected = intentNonce[intent.holder];
        if (intent.nonce != expected) revert BadNonce(intent.holder, expected, intent.nonce);
        if (!SignatureChecker.isValidSignatureNow(intent.holder, intentDigest(intent), signature)) {
            revert BadSignature(intent.holder);
        }
        intentNonce[intent.holder] = expected + 1;
        return _send(intent.holder, intent.assetId, intent.amount, intent.destChainId, intent.recipient);
    }

    /// @notice Void the caller's next intent nonce (an intent signed but no longer wanted).
    function cancelIntent(uint256 nonce_) external {
        uint256 expected = intentNonce[msg.sender];
        if (nonce_ != expected) revert BadNonce(msg.sender, expected, nonce_);
        intentNonce[msg.sender] = expected + 1;
        emit IntentCancelled(msg.sender, nonce_);
    }

    /// @notice The EIP-712 digest a holder signs for `intent`.
    function intentDigest(BridgeIntent calldata intent) public view returns (bytes32) {
        return MessageHashUtils.toTypedDataHash(
            domainSeparator(),
            keccak256(
                abi.encode(
                    BRIDGE_INTENT_TYPEHASH,
                    intent.assetId,
                    intent.amount,
                    intent.destChainId,
                    intent.recipient,
                    intent.holder,
                    intent.nonce,
                    intent.deadline
                )
            )
        );
    }

    /// @notice EIP-712 domain: name "EigenGold TokenBridge", version "1", this chain, this proxy.
    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("EigenGold TokenBridge"), keccak256("1"), block.chainid, address(this))
        );
    }

    function _send(address holder, bytes32 assetId, uint256 amount, uint64 destChainId, address recipient)
        private
        returns (bytes32 requestId)
    {
        Asset storage a = _requireAsset(assetId);
        if (!a.enabled) revert AssetDisabled(assetId);
        if (amount == 0) revert ZeroAmount();
        if (recipient == address(0)) revert ZeroAddress();
        if (!supportedChain[destChainId] || destChainId == block.chainid) revert UnsupportedChain(destChainId);
        uint256 fee = feeFor[assetId][destChainId];
        if (fee >= amount) revert FeeTooHigh(amount, fee);

        requestId = keccak256(abi.encode(block.chainid, address(this), ++nonce));
        _requests[requestId] = Request({
            assetId: assetId,
            sender: holder,
            recipient: recipient,
            destChainId: destChainId,
            amount: amount,
            fee: fee,
            status: RequestStatus.Pending
        });
        a.sentOut += amount - fee;
        HolderBurn.burnOwn(a.token, holder, amount, requestId); // free tokens only (audit finding 1)
        emit Sent(requestId, assetId, holder, recipient, destChainId, amount, amount - fee);
    }

    /// @notice Refund a request the destination could not fulfil. The relay
    /// must first confirm it was never fulfilled there. Operational control.
    function refund(bytes32 requestId) external onlyRole(REFUND_ROLE) nonReentrant {
        Request storage r = _requests[requestId];
        if (r.status != RequestStatus.Pending) revert NotPending(requestId);
        r.status = RequestStatus.Refunded;
        Asset storage a = _assets[r.assetId];
        a.sentOut -= r.amount - r.fee;
        a.token.mint(r.sender, r.amount);
        emit Refunded(requestId, r.assetId, r.sender, r.amount);
    }

    // ---------------------------------------------------------- destination

    /// @notice Mint on this chain against a burn on `srcChainId`.
    function fulfil(uint64 srcChainId, bytes32 requestId, bytes32 assetId, address recipient, uint256 amount)
        external
        whenNotPaused
        nonReentrant
        onlyRole(OPERATOR_ROLE)
    {
        Asset storage a = _requireAsset(assetId);
        if (!a.enabled) revert AssetDisabled(assetId);
        if (!supportedChain[srcChainId] || srcChainId == block.chainid) revert UnsupportedChain(srcChainId);
        if (amount == 0) revert ZeroAmount();
        if (fulfilled[srcChainId][requestId]) revert AlreadyFulfilled(srcChainId, requestId);
        if (amount > a.largeTransferThreshold && !hasRole(LARGE_APPROVER_ROLE, msg.sender)) {
            revert NeedsLargeApprover(amount, a.largeTransferThreshold);
        }

        uint256 day = block.timestamp / 1 days;
        if (a.mintedDay != day) {
            a.mintedDay = day;
            a.mintedToday = 0;
        }
        uint256 remaining = a.dailyMintLimit - a.mintedToday;
        if (amount > remaining) revert DailyLimitExceeded(assetId, amount, remaining);
        a.mintedToday += amount;

        fulfilled[srcChainId][requestId] = true;
        a.receivedIn += amount;
        a.token.mint(recipient, amount); // reverts unless `recipient` is verified here
        emit Fulfilled(srcChainId, requestId, assetId, recipient, amount);
    }

    // ----------------------------------------------------------------- views

    function getAsset(bytes32 assetId) external view returns (Asset memory) {
        return _assets[assetId];
    }

    function getRequest(bytes32 requestId) external view returns (Request memory) {
        return _requests[requestId];
    }

    function _requireAsset(bytes32 assetId) private view returns (Asset storage a) {
        a = _assets[assetId];
        if (address(a.token) == address(0)) revert UnknownAsset(assetId);
    }

    /// @notice The guardian's instant revoke of `role` from `account` (never DEFAULT_ADMIN_ROLE or UPGRADER_ROLE).
    /// Granting is not the guardian's: it goes through the timelock.
    function guardianRevoke(bytes32 role, address account) external onlyRole(GUARDIAN_ROLE) {
        if (role == DEFAULT_ADMIN_ROLE || role == UPGRADER_ROLE) revert GuardianCannotRevoke(role);
        _revokeRole(role, account);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    uint256[43] private __gap; // one slot taken by `intentNonce` (3 Dec 2026)
}
