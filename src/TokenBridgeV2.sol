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

/// @dev The part of EigenToken the bridge reads to keep its limits within the token's cap.
interface ISupplyCapped {
    function supplyCap() external view returns (uint256);
}

/// @title TokenBridgeV2
/// @notice The second implementation of the TokenBridge proxy: TokenBridge plus the security review's fixes
/// (docs/SECURITY_REVIEW.md v0.2, SR-02 and SR-10), by UUPS upgrade through the 24-hour timelock, BEFORE any route
/// is opened (`setChain`). The launch deploys src/TokenBridge.sol unchanged. New in V2 (8 December 2026):
///   - **SR-02, a mint needs a proof of the burn.** {fulfil} (the operator's word alone) is retired. The relay calls
///     {fulfilWithProof} with a `BridgeMint` (source chain, source bridge, source nonce, request id, asset,
///     recipient, amount) signed by at least `attesterThreshold` (default 2) distinct ATTESTER_ROLE keys: watchers
///     on systems other than the relay's, each of which signs only after reading the source chain's own `Sent` and
///     `RequestNonce` logs. The request id must be the source's own `keccak256(srcChainId, srcBridge, nonce)` (the
///     source bridge registered with {setPeer}), and the EIP-712 domain binds this chain and this bridge, so one
///     attestation mints once, here only. The submitter never counts as a signer.
///   - **A genuinely different large approver.** A mint above `largeTransferThreshold` also needs a signature from
///     a LARGE_APPROVER_ROLE key that is not the submitter; a signer holding that role counts only as the approver,
///     never also as an attester.
///   - **Limits within the cap.** {setAsset} refuses a daily limit above the token's supply cap, or a large-transfer
///     threshold above the daily limit; and a mint is held to the smaller of the daily limit and the cap even if a
///     limit set before the upgrade is larger.
///   - **SR-10, refund only against the destination's void.** {refund} (the source's word alone) is retired. The
///     destination's REFUND_ROLE first voids the request there ({voidRequest}: it can then never be minted), and the
///     source refunds with {refundWithProof}, signed by the attesters over a `BridgeVoid` they read from the
///     destination. A request can no longer be both minted and refunded.
/// Server changes (server/src/token_bridge.hpp): the relay gathers the attesters' signatures and sends
/// `fulfilWithProof` / `voidRequest` + `refundWithProof` instead of `fulfil` / `refund`; attester services run apart
/// from the relay (docs/SECURITY_REVIEW.md section 9).
/// Below, V1's description, unchanged:
///
/// (V1) Issuer-run burn-and-mint bridge for EigenGold's ERC-3643 tokens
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
contract TokenBridgeV2 is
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
    /// @notice V2: attests a burn on another chain (signs `BridgeMint`) or a void on this one's peer (`BridgeVoid`).
    bytes32 public constant ATTESTER_ROLE = keccak256("ATTESTER_ROLE");

    /// @notice V2: the destination's proof of a burn on the source.
    struct BridgeMint {
        uint64 srcChainId;
        uint256 srcNonce; // the source bridge's nonce for the request
        bytes32 requestId; // keccak256(abi.encode(srcChainId, srcBridge, srcNonce))
        bytes32 assetId;
        address recipient;
        uint256 amount; // the net amount burned on the source (amount - fee)
    }

    bytes32 public constant BRIDGE_MINT_TYPEHASH = keccak256(
        "BridgeMint(uint64 srcChainId,address srcBridge,uint256 srcNonce,bytes32 requestId,bytes32 assetId,address recipient,uint256 amount)"
    );
    bytes32 public constant BRIDGE_VOID_TYPEHASH =
        keccak256("BridgeVoid(uint64 destChainId,address destBridge,bytes32 requestId)");
    /// @notice The default number of attesters per proof.
    uint8 public constant DEFAULT_ATTESTER_THRESHOLD = 2;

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

    // ---- V2 storage (8 Dec 2026): appended after intentNonce, in what was the gap's first three slots; the gap
    // shrinks from 43 to 40 and still ends where it did (script/check_storage_layout.py).

    /// @notice k: distinct attesters per proof (0 = DEFAULT_ATTESTER_THRESHOLD).
    uint8 private _attesterThreshold;
    /// @notice The bridge on each other chain (its address is part of every request id there).
    mapping(uint64 chainId => address) public peerBridge;
    /// @notice Requests from another chain voided here (never to be minted), so the source may refund them.
    mapping(uint64 srcChainId => mapping(bytes32 requestId => bool)) public voided;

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
    /// @notice V2: the operator's word alone no longer mints or refunds; use the `...WithProof` call.
    error ProofRequired();
    /// @notice No peer bridge registered for the chain.
    error NoPeer(uint64 chainId);
    /// @notice The request id is not the source's keccak256(srcChainId, srcBridge, srcNonce).
    error BadRequestId(bytes32 requestId, bytes32 expected);
    /// @notice A signer is neither an attester nor a large approver, or is the submitter.
    error BadSigner(address signer);
    error TooFewAttesters(uint256 got, uint256 need);
    error NeedsDistinctLargeApprover(uint256 amount, uint256 threshold);
    error SignersNotSorted();
    error LengthMismatch();
    error BadThreshold(uint8 k);
    /// @notice A limit above the token's supply cap, or a threshold above the daily limit.
    error LimitAboveCap(uint256 limit, uint256 cap);
    error AlreadyVoided(uint64 srcChainId, bytes32 requestId);

    event PeerSet(uint64 indexed chainId, address bridge);
    event AttesterThresholdSet(uint8 k);
    /// @notice The source nonce of a request (V2), so attesters can rebuild its id.
    event RequestNonce(bytes32 indexed requestId, uint256 nonce);
    /// @notice A request from another chain voided here (it can never be minted).
    event Voided(uint64 indexed srcChainId, bytes32 indexed requestId, address by);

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
        uint256 cap = _capOf(token);
        if (cap != 0 && dailyMintLimit > cap) revert LimitAboveCap(dailyMintLimit, cap);
        if (largeThreshold > dailyMintLimit) revert LimitAboveCap(largeThreshold, dailyMintLimit);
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

    /// @notice V2: the bridge on `chainId` (needed before any proof from or to it counts).
    function setPeer(uint64 chainId, address bridge) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (bridge == address(0)) revert ZeroAddress();
        peerBridge[chainId] = bridge;
        emit PeerSet(chainId, bridge);
    }

    /// @notice V2: k, the distinct attesters each proof needs (at least 1).
    function setAttesterThreshold(uint8 k) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (k == 0) revert BadThreshold(k);
        _attesterThreshold = k;
        emit AttesterThresholdSet(k);
    }

    /// @notice The effective k (default 2).
    function attesterThreshold() public view returns (uint256) {
        uint8 k = _attesterThreshold;
        return k == 0 ? DEFAULT_ATTESTER_THRESHOLD : k;
    }

    /// @notice The implementation's version (V1 has no such function).
    function version() external pure returns (uint256) {
        return 2;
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

        uint256 n = ++nonce;
        requestId = keccak256(abi.encode(block.chainid, address(this), n));
        emit RequestNonce(requestId, n);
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

    /// @notice V1's refund on the source's word alone: retired in V2 (SR-10). Use {refundWithProof}.
    function refund(bytes32) external pure {
        revert ProofRequired();
    }

    /// @notice Refund a request the destination has VOIDED ({voidRequest} there), proved by the attesters'
    /// signatures over `BridgeVoid(destChainId, destBridge, requestId)` (SR-10): the request can then never be minted
    /// there, so the refund cannot double the tokens.
    /// @param signers Attesters, strictly ascending by address; never the caller.
    function refundWithProof(bytes32 requestId, address[] calldata signers, bytes[] calldata sigs)
        external
        onlyRole(REFUND_ROLE)
        nonReentrant
    {
        Request storage r = _requests[requestId];
        if (r.status != RequestStatus.Pending) revert NotPending(requestId);
        address dest = peerBridge[r.destChainId];
        if (dest == address(0)) revert NoPeer(r.destChainId);
        bytes32 digest = _typed(keccak256(abi.encode(BRIDGE_VOID_TYPEHASH, r.destChainId, dest, requestId)));
        _checkSigners(digest, signers, sigs, 0, 0);
        r.status = RequestStatus.Refunded;
        Asset storage a = _assets[r.assetId];
        a.sentOut -= r.amount - r.fee;
        a.token.mint(r.sender, r.amount);
        emit Refunded(requestId, r.assetId, r.sender, r.amount);
    }

    // ---------------------------------------------------------- destination

    /// @notice V1's mint on the operator's word alone: retired in V2 (SR-02). Use {fulfilWithProof}.
    function fulfil(uint64, bytes32, bytes32, address, uint256) external pure {
        revert ProofRequired();
    }

    /// @notice Mint on this chain against a burn on `m.srcChainId`, proved by k attesters (and, above the
    /// large-transfer threshold, a distinct large approver). The relay (OPERATOR_ROLE) submits.
    /// @param signers Attesters (and the large approver), strictly ascending by address; never the caller.
    function fulfilWithProof(BridgeMint calldata m, address[] calldata signers, bytes[] calldata sigs)
        external
        whenNotPaused
        nonReentrant
        onlyRole(OPERATOR_ROLE)
    {
        Asset storage a = _requireAsset(m.assetId);
        if (!a.enabled) revert AssetDisabled(m.assetId);
        if (!supportedChain[m.srcChainId] || m.srcChainId == block.chainid) revert UnsupportedChain(m.srcChainId);
        if (m.amount == 0) revert ZeroAmount();
        if (m.recipient == address(0)) revert ZeroAddress();
        if (fulfilled[m.srcChainId][m.requestId]) revert AlreadyFulfilled(m.srcChainId, m.requestId);
        address src = peerBridge[m.srcChainId];
        if (src == address(0)) revert NoPeer(m.srcChainId);
        bytes32 expected = keccak256(abi.encode(uint256(m.srcChainId), src, m.srcNonce));
        if (m.requestId != expected) revert BadRequestId(m.requestId, expected);
        bytes32 digest = _typed(
            keccak256(
                abi.encode(
                    BRIDGE_MINT_TYPEHASH, m.srcChainId, src, m.srcNonce, m.requestId, m.assetId, m.recipient, m.amount
                )
            )
        );
        uint256 large = a.largeTransferThreshold;
        _checkSigners(digest, signers, sigs, m.amount, large);

        uint256 day = block.timestamp / 1 days;
        if (a.mintedDay != day) {
            a.mintedDay = day;
            a.mintedToday = 0;
        }
        uint256 limit = a.dailyMintLimit;
        uint256 cap = _capOf(address(a.token));
        if (cap != 0 && cap < limit) limit = cap; // a limit set before V2 may exceed the cap
        uint256 remaining = limit > a.mintedToday ? limit - a.mintedToday : 0;
        if (m.amount > remaining) revert DailyLimitExceeded(m.assetId, m.amount, remaining);
        a.mintedToday += m.amount;

        fulfilled[m.srcChainId][m.requestId] = true;
        a.receivedIn += m.amount;
        a.token.mint(m.recipient, m.amount); // reverts unless `recipient` may hold the token here
        emit Fulfilled(m.srcChainId, m.requestId, m.assetId, m.recipient, m.amount);
    }

    /// @notice Void a request from `srcChainId` that cannot be minted here (e.g. the recipient is blocked), so the
    /// source can refund it ({refundWithProof} there). It can never be minted afterwards.
    function voidRequest(uint64 srcChainId, bytes32 requestId) external onlyRole(REFUND_ROLE) {
        if (fulfilled[srcChainId][requestId]) {
            if (voided[srcChainId][requestId]) revert AlreadyVoided(srcChainId, requestId);
            revert AlreadyFulfilled(srcChainId, requestId);
        }
        fulfilled[srcChainId][requestId] = true;
        voided[srcChainId][requestId] = true;
        emit Voided(srcChainId, requestId, msg.sender);
    }

    /// @notice The EIP-712 digest attesters sign for a mint here (this chain, this bridge).
    function mintDigest(BridgeMint calldata m) external view returns (bytes32) {
        return _typed(
            keccak256(
                abi.encode(
                    BRIDGE_MINT_TYPEHASH,
                    m.srcChainId,
                    peerBridge[m.srcChainId],
                    m.srcNonce,
                    m.requestId,
                    m.assetId,
                    m.recipient,
                    m.amount
                )
            )
        );
    }

    /// @notice The EIP-712 digest attesters sign, in THIS (source) chain's domain, for a request voided on its
    /// destination.
    function voidDigest(bytes32 requestId) external view returns (bytes32) {
        Request storage r = _requests[requestId];
        return _typed(keccak256(abi.encode(BRIDGE_VOID_TYPEHASH, r.destChainId, peerBridge[r.destChainId], requestId)));
    }

    /// @dev Signers strictly ascending, each with a valid signature, none the caller. A LARGE_APPROVER_ROLE signer
    /// counts only as the large approver; every other signer must be an ATTESTER. Needs k attesters and, when
    /// `amount > large`, at least one large approver.
    function _checkSigners(bytes32 digest, address[] calldata signers, bytes[] calldata sigs, uint256 amount, uint256 large)
        private
        view
    {
        if (signers.length != sigs.length) revert LengthMismatch();
        uint256 att;
        uint256 appr;
        address prev;
        for (uint256 i; i < signers.length; ++i) {
            address sg = signers[i];
            if (sg <= prev) revert SignersNotSorted();
            prev = sg;
            if (sg == msg.sender) revert BadSigner(sg);
            if (hasRole(LARGE_APPROVER_ROLE, sg)) ++appr;
            else if (hasRole(ATTESTER_ROLE, sg)) ++att;
            else revert BadSigner(sg);
            if (!SignatureChecker.isValidSignatureNow(sg, digest, sigs[i])) revert BadSignature(sg);
        }
        uint256 k = attesterThreshold();
        if (att < k) revert TooFewAttesters(att, k);
        if (amount > large && appr == 0) revert NeedsDistinctLargeApprover(amount, large);
    }

    function _typed(bytes32 structHash) private view returns (bytes32) {
        return MessageHashUtils.toTypedDataHash(domainSeparator(), structHash);
    }

    function _capOf(address token) private view returns (uint256 cap) {
        try ISupplyCapped(token).supplyCap() returns (uint256 c) {
            cap = c;
        } catch {
            cap = 0;
        }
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

    uint256[40] private __gap; // `intentNonce` (3 Dec 2026), then V2's three slots (8 Dec 2026)
}
