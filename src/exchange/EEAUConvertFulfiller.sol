// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
// Adapted from crypto-deposit ConvertFulfillerUpgradeable (MIT, docs/AUTO_CONVERT_MINT.md).
pragma solidity 0.8.26;

import {AccessControlDefaultAdminRulesUpgradeable} from
    "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlDefaultAdminRulesUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {EIP712Upgradeable} from "@openzeppelin/contracts-upgradeable/utils/cryptography/EIP712Upgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {ITransferCompliance} from "../simple/ISimpleToken.sol";
import {IAggregatorV3} from "./IAggregatorV3.sol";
import {EEAUConvertVault} from "./EEAUConvertVault.sol";

/// @title EEAUConvertFulfiller
/// @notice Reserve Capital Holdings' on-chain exchange of USDC/USDT for EEAU (one fine ounce of
/// vault gold), both ways, following an auto-convert pattern
/// (docs/AUTO_CONVERT_MINT.md in the monorepo; docs/INVEST_FLOW.md §2 and §6.1 here).
///
///   **Buy.** A customer sends USDC or USDT to the buy vault (target EEAU). The server (FULFILLER_ROLE)
///   calls {fulfil}: the stablecoins move from the vault to RCH's treasury, and EEAU moves from
///   RCH's **sales inventory** to the customer. **This contract never mints**: EEAU is minted only
///   against vault-signed receipts (D24, VaultLedger), so a sale only moves inventory that exists.
///   **Sell-back.** A customer sends EEAU to a sell-back vault (target USDC or USDT). {fulfil} moves
///   the EEAU into RCH's inventory and pays the stablecoin from RCH's float.
///
/// **Exactly once.** A receipt is the inbound ERC-20 Transfer log, keyed on-chain as
/// `keccak256(abi.encode(block.chainid, txHash, logIndex))`. Its status moves only
/// None → Fulfilled | Refunded | Held, and Held → Fulfilled | Refunded | Forfeited, each once.
///
/// **Price.** USD per fine ounce, 8 decimals. Either a quote signed by a QUOTE_SIGNER (the price
/// the customer was shown before sending, bound to the vault, sender, asset and exact amount, used
/// once, valid until its expiry at the receipt's block time) or a price supplied by the fulfiller.
/// Either way it must lie within `maxDeviationBps` of the XAU/USD AggregatorV3 feed, which must be
/// fresh (`maxStaleness`), positive and complete, with the L2 sequencer up past its grace period
/// when a sequencer feed is set. An optional per-stablecoin peg feed stops trading in a de-pegged
/// stablecoin. The stablecoin is taken at US$1.
///
/// **Maths (exact integers; the only rounding is one floor, in RCH's favour, < 1 base unit):**
///   buy:  eeauOut   = floor( amountIn · 10^(dE+8) · 10_000 / (10^dA · price · (10_000 + buySpreadBps)) )
///   sell: stableOut = floor( amountIn · price · (10_000 − sellSpreadBps) · 10^dA / (10^(dE+8) · 10_000) )
/// with dA the stablecoin's decimals and dE EEAU's, both read from the tokens, never assumed.
/// Each event also gives the amount at the mid price (spread 0), so the books can split the
/// spread revenue exactly.
///
/// **Refunds and holds.** A receipt that can't be fulfilled (below the minimum, above the maximum,
/// stale or out-of-band price, a disabled or de-pegged asset, no KYC, inventory short …) is
/// refunded in full to its sender. A sender that is blocked or sanctioned is NEVER refunded
/// (returning sanctioned funds is itself a breach): the receipt is put on **hold**; the funds stay
/// in the vault until compliance clears it (then refund or fulfil) or the admin forfeits it to an
/// address named in a case file (e.g. a frozen account under a regulator's order).
///
/// **Trust.** The fulfiller key asserts (sender, asset, amount) from the Transfer
/// log; the chain cannot see it. Every event carries the receipt reference, so anyone can replay
/// each fulfilment and refund against the chain's own logs (three-way reconciliation). Pause stops
/// every fulfiller action.
///
/// **Compliance.** EEAU transfers pass EigenToken's blocklist, sanctions and Travel Rule hook. This
/// contract and the vaults should be Travel Rule EXEMPT for EEAU (`TravelRuleRegistry.setExempt`):
/// they are RCH's own sale and purchase infrastructure, and RCH, the VASP in the sale, keeps the
/// customer's KYC and IVMS101 data in its own books. A separate inventory wallet that
/// pays by allowance must be exempt as well. Sanctions and the blocklist still apply to the customer.
/// @custom:security-contact security@eigenearth.xyz
contract EEAUConvertFulfiller is
    AccessControlDefaultAdminRulesUpgradeable,
    PausableUpgradeable,
    EIP712Upgradeable,
    UUPSUpgradeable,
    ReentrancyGuardTransient
{
    using SafeERC20 for IERC20;

    // ------------------------------------------------------------------ roles

    /// @notice The server's key: fulfils, refunds and holds receipts.
    bytes32 public constant FULFILLER_ROLE = keccak256("FULFILLER_ROLE");
    /// @notice Signs price quotes shown to customers (a different key from the fulfiller).
    bytes32 public constant QUOTE_SIGNER_ROLE = keccak256("QUOTE_SIGNER_ROLE");
    /// @notice Lists stablecoins and sets their spreads and limits.
    bytes32 public constant ASSET_MANAGER_ROLE = keccak256("ASSET_MANAGER_ROLE");
    /// @notice Pauses (emergency). Unpausing needs the admin.
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    /// @notice Authorises upgrades. Held by the timelock.
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice The guardian (the owner's Safe; owner, 4 December 2026): revokes an operational role at once, without
    /// the timelock. It can't grant, upgrade or touch the admin; granting stays the timelock's (its delay).
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @notice The guardian may not revoke this role (the admin's and the upgrader's stay with the timelock).
    error GuardianCannotRevoke(bytes32 role);

    // -------------------------------------------------------------- constants

    /// @notice Basis-point denominator.
    uint16 public constant BPS = 10_000;
    /// @notice Hard cap on any spread (5%): even an admin error can't charge more.
    uint16 public constant MAX_SPREAD_BPS = 500;
    /// @notice Hard cap on the oracle band (10%).
    uint16 public constant MAX_DEVIATION_BPS = 1_000;
    /// @notice Decimals of every price in this contract (USD per fine ounce).
    uint8 public constant PRICE_DECIMALS = 8;
    /// @notice The largest token decimals accepted (keeps every product far inside 256 bits).
    uint8 public constant MAX_DECIMALS = 30;
    /// @notice EIP-712 type of a signed quote.
    bytes32 public constant QUOTE_TYPEHASH = keccak256(
        "Quote(bytes32 quoteId,address vault,address sender,address asset,uint256 amountIn,uint256 pricePerOz,uint64 expiry)"
    );

    // ------------------------------------------------------------------ types

    /// @notice Buy: stablecoin in, EEAU out. Sell: EEAU in, stablecoin out.
    enum Side {
        Buy,
        Sell
    }

    /// @notice A receipt's state.
    enum Status {
        None,
        Fulfilled,
        Refunded,
        Held,
        Forfeited
    }

    /// @notice Why a receipt was refunded (for the books and the customer's status page).
    enum RefundReason {
        None,
        BelowMin,
        AboveMax,
        StalePrice,
        PriceOutOfBand,
        AssetNotEligible,
        Depegged,
        NotOnboarded,
        InventoryShort,
        QuoteExpired,
        ComplianceCleared,
        CustomerRequest,
        Other
    }

    /// @notice Where the inbound Transfer log is (the idempotency and replay anchor).
    struct ReceiptRef {
        bytes32 txHash;
        uint32 logIndex;
        uint64 blockNumber;
        uint64 blockTimestamp;
    }

    /// @notice What arrived, as read from the Transfer log by the server.
    struct Receipt {
        address vault; // the vault it was sent to
        address sender; // the Transfer's `from`
        address asset; // the token received (a stablecoin for a buy, EEAU for a sell)
        uint256 amountIn; // raw units received
    }

    /// @notice The price. `quoteId == 0`: the fulfiller's own price (oracle-banded). Otherwise a
    /// quote signed by `signer` (a QUOTE_SIGNER; EOA or ERC-1271).
    struct Pricing {
        uint256 pricePerOz; // USD per fine ounce, PRICE_DECIMALS
        bytes32 quoteId;
        address signer;
        uint64 expiry;
        bytes signature;
    }

    /// @notice A listed stablecoin.
    struct AssetConfig {
        bool listed;
        bool enabled;
        uint8 decimals; // read from the token on listing
        uint16 buySpreadBps; // added to the price on a buy
        uint16 sellSpreadBps; // taken off the price on a sell-back
        uint16 maxDepegBps; // band for the peg feed (0 with no peg feed)
        address pegFeed; // optional stablecoin/USD AggregatorV3 (address(0) = none)
        uint256 buyMin; // smallest buy, in stablecoin units
        uint256 buyMax; // largest buy, in stablecoin units
        uint256 sellMin; // smallest sell-back, in EEAU units
        uint256 sellMax; // largest sell-back, in EEAU units
    }

    // ---------------------------------------------------------------- storage

    /// @notice EEAU (set once).
    IERC20 public eeau;
    /// @notice EEAU's decimals (read once from the token).
    uint8 public eeauDecimals;
    /// @notice Receives the stablecoins of every buy (RCH's treasury / receiving wallet).
    address public treasury;
    /// @notice EEAU sales inventory: pays buys (by allowance) and receives sell-backs.
    /// address(this) = this contract's own balance.
    address public eeauInventory;
    /// @notice Stablecoin float: pays sell-backs (by allowance). address(this) = own balance.
    address public stableFloat;
    /// @notice The compliance contract (TravelRuleRegistry): blocklist and sanctions screen.
    ITransferCompliance public compliance;

    /// @notice XAU/USD feed.
    IAggregatorV3 public priceFeed;
    /// @notice The feed's decimals (read when set).
    uint8 public priceFeedDecimals;
    /// @notice Largest age of the feed's answer, in seconds.
    uint64 public maxStaleness;
    /// @notice Largest gap between the price used and the feed, in bps.
    uint16 public maxDeviationBps;
    /// @notice Optional L2 sequencer uptime feed (address(0) = none, e.g. Ethereum L1).
    IAggregatorV3 public sequencerFeed;
    /// @notice Seconds after the sequencer comes back before prices are trusted.
    uint64 public sequencerGrace;

    mapping(address vault => bool) public approvedVault;
    mapping(address asset => AssetConfig) private _assets;
    mapping(address sender => bool) public paymentAgent;
    mapping(bytes32 receiptKey => Status) public statusOf;
    mapping(bytes32 receiptKey => bytes32) public heldTermsHash;
    mapping(bytes32 quoteId => bool) public quoteUsed;

    /// @notice Running totals for reconciliation, per asset: received into vaults and then
    /// released to RCH, refunded, or forfeited (`in` units of the asset).
    mapping(address asset => uint256) public totalReleasedToHouse;
    mapping(address asset => uint256) public totalRefunded;
    mapping(address asset => uint256) public totalForfeited;
    /// @notice Running totals paid out to customers, per asset.
    mapping(address asset => uint256) public totalPaidOut;

    /// @dev Reserved storage for upgrades.
    uint256[30] private __gap;

    // ----------------------------------------------------------------- events

    /// @notice One per fulfilled receipt: everything the ledger and a third-party replay need.
    /// `amountOutAtMid` is what the customer would get at spread 0; the difference from
    /// `amountOut` is RCH's spread, in `assetOut` units.
    event Fulfilled(
        bytes32 indexed receiptKey,
        address indexed sender,
        address indexed recipient,
        Side side,
        address vault,
        address assetIn,
        uint256 amountIn,
        address assetOut,
        uint256 amountOut,
        uint256 amountOutAtMid,
        uint256 pricePerOz,
        uint256 oraclePrice,
        uint16 spreadBps,
        bytes32 quoteId,
        bytes32 txHash,
        uint32 logIndex,
        uint64 blockNumber
    );
    /// @notice A receipt refunded in full to its sender.
    event Refunded(
        bytes32 indexed receiptKey,
        address indexed sender,
        address indexed asset,
        uint256 amount,
        RefundReason reason,
        bytes32 ref,
        address vault,
        bytes32 txHash,
        uint32 logIndex,
        uint64 blockNumber
    );
    /// @notice A receipt held (a blocked or sanctioned sender, or under review). Funds stay in the vault.
    event Held(
        bytes32 indexed receiptKey,
        address indexed sender,
        address indexed asset,
        uint256 amount,
        bytes32 caseRef,
        address vault,
        bytes32 txHash,
        uint32 logIndex,
        uint64 blockNumber
    );
    /// @notice A held receipt's funds released to an address named in a case file.
    event Forfeited(
        bytes32 indexed receiptKey, address indexed to, address indexed asset, uint256 amount, bytes32 caseRef
    );

    event AssetSet(address indexed asset, AssetConfig config);
    event AssetEnabledSet(address indexed asset, bool enabled);
    event VaultSet(address indexed vault, bool approved, address target);
    event PaymentAgentSet(address indexed agent, bool approved);
    event TreasurySet(address indexed previous, address indexed current);
    event InventorySet(address eeauInventory, address stableFloat);
    event ComplianceSet(address indexed previous, address indexed current);
    event PriceFeedSet(address indexed feed, uint8 decimals, uint64 maxStaleness, uint16 maxDeviationBps);
    event SequencerFeedSet(address indexed feed, uint64 grace);
    event InventoryWithdrawn(address indexed token, address indexed to, uint256 amount, bytes32 ref);

    // ----------------------------------------------------------------- errors

    error ZeroAddress();
    error ZeroAmount();
    error BadDecimals(address token, uint8 decimals);
    error BadBps(uint16 bps);
    error VaultNotApproved(address vault);
    error WrongInboundAsset(address expected, address actual);
    error AssetNotEligible(address asset);
    error BelowMin(uint256 amount, uint256 min);
    error AboveMax(uint256 amount, uint256 max);
    error BadStatus(bytes32 receiptKey, Status status);
    error TermsMismatch(bytes32 receiptKey);
    error ZeroReceiptTx();
    error FutureReceipt(uint64 blockTimestamp);
    error NotClean(address account);
    error RecipientNotAllowed(address sender, address recipient);
    error NoFeed();
    error BadOracleAnswer();
    error StalePrice(uint256 updatedAt, uint64 maxStaleness);
    error SequencerDown();
    error SequencerGrace(uint256 startedAt, uint64 grace);
    error Depegged(address asset, uint256 pegPrice);
    error PriceOutOfBand(uint256 price, uint256 oraclePrice, uint16 maxDeviationBps);
    error BadQuoteSigner(address signer);
    error BadQuoteSignature();
    error QuoteReused(bytes32 quoteId);
    error QuoteExpired(uint64 expiry, uint64 receiptTime);
    error DustOutput();
    error ShortRelease(uint256 expected, uint256 received);
    error BadReason();

    // --------------------------------------------------------- initialisation

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice Initialise behind a proxy.
    /// @param admin The single default admin (Safe + Timelock in production).
    /// @param adminDelay The two-step admin hand-over delay.
    /// @param eeau_ EEAU.
    /// @param treasury_ Receives the stablecoins of every buy.
    /// @param eeauInventory_ EEAU inventory (address(0) = this contract's own balance).
    /// @param stableFloat_ Stablecoin float for sell-backs (address(0) = this contract's own balance).
    /// @param compliance_ The TravelRuleRegistry (blocklist and sanctions screen).
    function initialize(
        address admin,
        uint48 adminDelay,
        address eeau_,
        address treasury_,
        address eeauInventory_,
        address stableFloat_,
        address compliance_
    ) external initializer {
        if (admin == address(0) || eeau_ == address(0) || treasury_ == address(0) || compliance_ == address(0)) {
            revert ZeroAddress();
        }
        __AccessControlDefaultAdminRules_init(adminDelay, admin);
        __Pausable_init();
        __EIP712_init("EEAUConvertFulfiller", "1");
        _grantRole(UPGRADER_ROLE, admin);
        _grantRole(PAUSER_ROLE, admin);
        uint8 d = IERC20Metadata(eeau_).decimals();
        if (d > MAX_DECIMALS) revert BadDecimals(eeau_, d);
        eeau = IERC20(eeau_);
        eeauDecimals = d;
        treasury = treasury_;
        eeauInventory = eeauInventory_ == address(0) ? address(this) : eeauInventory_;
        stableFloat = stableFloat_ == address(0) ? address(this) : stableFloat_;
        compliance = ITransferCompliance(compliance_);
        emit TreasurySet(address(0), treasury_);
        emit InventorySet(eeauInventory, stableFloat);
        emit ComplianceSet(address(0), compliance_);
    }

    // ------------------------------------------------------------------ admin

    /// @notice Approve (or remove) a vault. Its `target` decides the side: EEAU = buy vault; a
    /// listed stablecoin = sell-back vault for it.
    function setVault(address vault, bool approved) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (vault == address(0)) revert ZeroAddress();
        address t = EEAUConvertVault(payable(vault)).target();
        approvedVault[vault] = approved;
        emit VaultSet(vault, approved, t);
    }

    /// @notice List or update a stablecoin. Decimals are read from the token.
    function setAsset(
        address asset,
        bool enabled,
        uint16 buySpreadBps,
        uint16 sellSpreadBps,
        address pegFeed,
        uint16 maxDepegBps,
        uint256 buyMin,
        uint256 buyMax,
        uint256 sellMin,
        uint256 sellMax
    ) external onlyRole(ASSET_MANAGER_ROLE) {
        if (asset == address(0) || asset == address(eeau)) revert ZeroAddress();
        if (buySpreadBps > MAX_SPREAD_BPS) revert BadBps(buySpreadBps);
        if (sellSpreadBps > MAX_SPREAD_BPS) revert BadBps(sellSpreadBps);
        if (maxDepegBps > MAX_DEVIATION_BPS) revert BadBps(maxDepegBps);
        if (buyMin == 0 || buyMax < buyMin || sellMin == 0 || sellMax < sellMin) revert ZeroAmount();
        uint8 d = IERC20Metadata(asset).decimals();
        if (d > MAX_DECIMALS) revert BadDecimals(asset, d);
        AssetConfig memory c = AssetConfig({
            listed: true,
            enabled: enabled,
            decimals: d,
            buySpreadBps: buySpreadBps,
            sellSpreadBps: sellSpreadBps,
            maxDepegBps: maxDepegBps,
            pegFeed: pegFeed,
            buyMin: buyMin,
            buyMax: buyMax,
            sellMin: sellMin,
            sellMax: sellMax
        });
        _assets[asset] = c;
        emit AssetSet(asset, c);
    }

    /// @notice Switch a listed stablecoin on or off (off: receipts in it can only be refunded or held).
    function setAssetEnabled(address asset, bool enabled) external {
        if (!hasRole(ASSET_MANAGER_ROLE, msg.sender) && !(hasRole(PAUSER_ROLE, msg.sender) && !enabled)) {
            revert AccessControlUnauthorizedAccount(msg.sender, ASSET_MANAGER_ROLE);
        }
        if (!_assets[asset].listed) revert AssetNotEligible(asset);
        _assets[asset].enabled = enabled;
        emit AssetEnabledSet(asset, enabled);
    }

    /// @notice A payment agent may send stablecoins for a customer who receives the EEAU (D26:
    /// Mont Vallon pays RCH on the customer's instruction). Anyone else gets EEAU back to the sender only.
    function setPaymentAgent(address agent, bool approved) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (agent == address(0)) revert ZeroAddress();
        paymentAgent[agent] = approved;
        emit PaymentAgentSet(agent, approved);
    }

    /// @notice The guardian's instant removal of a payment agent (a lost or compromised payer key). Approving one
    /// stays the admin's (the timelock).
    function guardianRemovePaymentAgent(address agent) external onlyRole(GUARDIAN_ROLE) {
        paymentAgent[agent] = false;
        emit PaymentAgentSet(agent, false);
    }

    /// @notice Set RCH's receiving address for stablecoins.
    function setTreasury(address treasury_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (treasury_ == address(0)) revert ZeroAddress();
        emit TreasurySet(treasury, treasury_);
        treasury = treasury_;
    }

    /// @notice Set the EEAU inventory and the stablecoin float (address(0) = this contract).
    function setInventory(address eeauInventory_, address stableFloat_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        eeauInventory = eeauInventory_ == address(0) ? address(this) : eeauInventory_;
        stableFloat = stableFloat_ == address(0) ? address(this) : stableFloat_;
        emit InventorySet(eeauInventory, stableFloat);
    }

    /// @notice Set the compliance contract.
    function setCompliance(address compliance_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (compliance_ == address(0)) revert ZeroAddress();
        emit ComplianceSet(address(compliance), compliance_);
        compliance = ITransferCompliance(compliance_);
    }

    /// @notice Set the XAU/USD feed and its bounds.
    /// @param feed The AggregatorV3 feed.
    /// @param maxStaleness_ Largest answer age, seconds.
    /// @param maxDeviationBps_ Largest gap between the price used and the feed (≤ MAX_DEVIATION_BPS).
    function setPriceFeed(address feed, uint64 maxStaleness_, uint16 maxDeviationBps_)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (feed == address(0)) revert ZeroAddress();
        if (maxStaleness_ == 0) revert ZeroAmount();
        if (maxDeviationBps_ > MAX_DEVIATION_BPS) revert BadBps(maxDeviationBps_);
        uint8 d = IAggregatorV3(feed).decimals();
        if (d > 36) revert BadDecimals(feed, d);
        priceFeed = IAggregatorV3(feed);
        priceFeedDecimals = d;
        maxStaleness = maxStaleness_;
        maxDeviationBps = maxDeviationBps_;
        emit PriceFeedSet(feed, d, maxStaleness_, maxDeviationBps_);
    }

    /// @notice Set the L2 sequencer uptime feed (address(0) = none).
    function setSequencerFeed(address feed, uint64 grace) external onlyRole(DEFAULT_ADMIN_ROLE) {
        sequencerFeed = IAggregatorV3(feed);
        sequencerGrace = grace;
        emit SequencerFeedSet(feed, grace);
    }

    /// @notice Move tokens out of this contract's own inventory or float (never vault funds).
    function withdrawInventory(address token, address to, uint256 amount, bytes32 ref)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        IERC20(token).safeTransfer(to, amount);
        emit InventoryWithdrawn(token, to, amount, ref);
    }

    /// @notice Emergency pause of every fulfiller action.
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /// @notice Lift the pause (admin only).
    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _unpause();
    }

    // ------------------------------------------------------------- fulfilment

    /// @notice Fulfil a receipt: a buy (stablecoin in, EEAU out) or a sell-back (EEAU in,
    /// stablecoin out), decided by the vault's target.
    /// @param ref Where the inbound Transfer log is.
    /// @param r What arrived (from the log).
    /// @param recipient Who receives the output: the sender, or a customer of a payment agent.
    /// @param p The price (signed quote or the fulfiller's own, oracle-banded either way).
    /// @return key The receipt key.
    /// @return amountOut What the recipient received.
    function fulfil(ReceiptRef calldata ref, Receipt calldata r, address recipient, Pricing calldata p)
        external
        whenNotPaused
        nonReentrant
        onlyRole(FULFILLER_ROLE)
        returns (bytes32 key, uint256 amountOut)
    {
        key = _open(ref, r);
        if (recipient == address(0)) revert ZeroAddress();
        if (recipient != r.sender && !paymentAgent[r.sender]) revert RecipientNotAllowed(r.sender, recipient);
        if (!_clean(r.sender)) revert NotClean(r.sender);
        if (!_clean(recipient)) revert NotClean(recipient);

        (Side side, address stable, AssetConfig storage c) = _route(r);
        uint256 oracle = _checkedPrice(stable, c);
        uint256 price = _price(ref, r, p, oracle);
        statusOf[key] = Status.Fulfilled;

        uint16 spread;
        uint256 atMid;
        if (side == Side.Buy) {
            if (r.amountIn < c.buyMin) revert BelowMin(r.amountIn, c.buyMin);
            if (r.amountIn > c.buyMax) revert AboveMax(r.amountIn, c.buyMax);
            spread = c.buySpreadBps;
            amountOut = eeauForStable(r.amountIn, c.decimals, price, spread);
            atMid = eeauForStable(r.amountIn, c.decimals, price, 0);
            if (amountOut == 0) revert DustOutput();
            _release(r.vault, key, stable, treasury, r.amountIn);
            _pay(address(eeau), eeauInventory, recipient, amountOut);
            _emitFulfilled(key, ref, r, recipient, side, address(eeau), amountOut, atMid, price, oracle, spread, p.quoteId);
        } else {
            if (r.amountIn < c.sellMin) revert BelowMin(r.amountIn, c.sellMin);
            if (r.amountIn > c.sellMax) revert AboveMax(r.amountIn, c.sellMax);
            spread = c.sellSpreadBps;
            amountOut = stableForEeau(r.amountIn, c.decimals, price, spread);
            atMid = stableForEeau(r.amountIn, c.decimals, price, 0);
            if (amountOut == 0) revert DustOutput();
            _release(r.vault, key, address(eeau), eeauInventory, r.amountIn);
            _pay(stable, stableFloat, recipient, amountOut);
            _emitFulfilled(key, ref, r, recipient, side, stable, amountOut, atMid, price, oracle, spread, p.quoteId);
        }
        totalReleasedToHouse[r.asset] += r.amountIn;
    }

    /// @notice Refund a receipt in full to its sender. Refused for a blocked or sanctioned sender
    /// (hold it instead). A held receipt can be refunded once compliance clears the sender.
    function refund(ReceiptRef calldata ref, Receipt calldata r, RefundReason reason, bytes32 refundRef)
        external
        whenNotPaused
        nonReentrant
        onlyRole(FULFILLER_ROLE)
        returns (bytes32 key)
    {
        if (reason == RefundReason.None) revert BadReason();
        key = _open(ref, r);
        if (!_clean(r.sender)) revert NotClean(r.sender);
        statusOf[key] = Status.Refunded;
        _release(r.vault, key, r.asset, r.sender, r.amountIn);
        totalRefunded[r.asset] += r.amountIn;
        emit Refunded(
            key, r.sender, r.asset, r.amountIn, reason, refundRef, r.vault, ref.txHash, ref.logIndex, ref.blockNumber
        );
    }

    /// @notice Hold a receipt (blocked or sanctioned sender, or a compliance review). Nothing moves.
    function hold(ReceiptRef calldata ref, Receipt calldata r, bytes32 caseRef)
        external
        whenNotPaused
        onlyRole(FULFILLER_ROLE)
        returns (bytes32 key)
    {
        key = receiptKey(ref.txHash, ref.logIndex);
        if (ref.txHash == 0) revert ZeroReceiptTx();
        if (statusOf[key] != Status.None) revert BadStatus(key, statusOf[key]);
        if (!approvedVault[r.vault]) revert VaultNotApproved(r.vault);
        if (r.sender == address(0) || r.asset == address(0)) revert ZeroAddress();
        if (r.amountIn == 0) revert ZeroAmount();
        statusOf[key] = Status.Held;
        heldTermsHash[key] = keccak256(abi.encode(r));
        emit Held(key, r.sender, r.asset, r.amountIn, caseRef, r.vault, ref.txHash, ref.logIndex, ref.blockNumber);
    }

    /// @notice Release a held receipt's funds to an address named in a case file (e.g. a frozen
    /// account under a regulator's order). Admin only (the Safe + Timelock).
    function forfeit(ReceiptRef calldata ref, Receipt calldata r, address to, bytes32 caseRef)
        external
        nonReentrant
        onlyRole(DEFAULT_ADMIN_ROLE)
        returns (bytes32 key)
    {
        if (to == address(0)) revert ZeroAddress();
        key = receiptKey(ref.txHash, ref.logIndex);
        if (statusOf[key] != Status.Held) revert BadStatus(key, statusOf[key]);
        if (heldTermsHash[key] != keccak256(abi.encode(r))) revert TermsMismatch(key);
        statusOf[key] = Status.Forfeited;
        _release(r.vault, key, r.asset, to, r.amountIn);
        totalForfeited[r.asset] += r.amountIn;
        emit Forfeited(key, to, r.asset, r.amountIn, caseRef);
    }

    // ------------------------------------------------------------------ views

    /// @notice keccak256(abi.encode(block.chainid, txHash, logIndex)): unique per receipt across chains.
    function receiptKey(bytes32 txHash, uint32 logIndex) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, txHash, logIndex));
    }

    /// @notice A listed stablecoin's configuration.
    function assetConfig(address asset) external view returns (AssetConfig memory) {
        return _assets[asset];
    }

    /// @notice EEAU out for `amountIn` stablecoin units at `pricePerOz` plus `spreadBps`.
    /// floor(amountIn · 10^(dE+8) · BPS / (10^dA · price · (BPS + spread))).
    function eeauForStable(uint256 amountIn, uint8 assetDecimals, uint256 pricePerOz, uint16 spreadBps)
        public
        view
        returns (uint256)
    {
        if (pricePerOz == 0) revert BadOracleAnswer();
        return Math.mulDiv(
            amountIn,
            10 ** (uint256(eeauDecimals) + PRICE_DECIMALS) * BPS,
            10 ** uint256(assetDecimals) * pricePerOz * (uint256(BPS) + spreadBps)
        );
    }

    /// @notice Stablecoin out for `eeauIn` at `pricePerOz` less `spreadBps`.
    /// floor(eeauIn · price · (BPS − spread) · 10^dA / (10^(dE+8) · BPS)).
    function stableForEeau(uint256 eeauIn, uint8 assetDecimals, uint256 pricePerOz, uint16 spreadBps)
        public
        view
        returns (uint256)
    {
        return Math.mulDiv(
            eeauIn,
            pricePerOz * (uint256(BPS) - spreadBps) * 10 ** uint256(assetDecimals),
            10 ** (uint256(eeauDecimals) + PRICE_DECIMALS) * BPS
        );
    }

    /// @notice The XAU/USD feed price in PRICE_DECIMALS, after every staleness and sequencer check.
    function oraclePrice() public view returns (uint256) {
        IAggregatorV3 seq = sequencerFeed;
        if (address(seq) != address(0)) {
            (, int256 status, uint256 startedAt,,) = seq.latestRoundData();
            if (status != 0) revert SequencerDown();
            if (block.timestamp < startedAt + sequencerGrace) revert SequencerGrace(startedAt, sequencerGrace);
        }
        IAggregatorV3 f = priceFeed;
        if (address(f) == address(0)) revert NoFeed();
        (uint80 roundId, int256 answer,, uint256 updatedAt, uint80 answeredInRound) = f.latestRoundData();
        if (answer <= 0 || updatedAt == 0 || answeredInRound < roundId) revert BadOracleAnswer();
        if (block.timestamp > updatedAt + maxStaleness) revert StalePrice(updatedAt, maxStaleness);
        return _to8(uint256(answer), priceFeedDecimals);
    }

    /// @notice The EIP-712 digest a quote signer signs.
    function quoteDigest(
        bytes32 quoteId,
        address vault,
        address sender,
        address asset,
        uint256 amountIn,
        uint256 pricePerOz,
        uint64 expiry
    ) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(abi.encode(QUOTE_TYPEHASH, quoteId, vault, sender, asset, amountIn, pricePerOz, expiry))
        );
    }

    // --------------------------------------------------------------- internal

    /// @dev Checks a receipt can move now (None, or Held with the same terms) and returns its key.
    function _open(ReceiptRef calldata ref, Receipt calldata r) private view returns (bytes32 key) {
        if (ref.txHash == 0) revert ZeroReceiptTx();
        if (r.vault == address(0) || r.sender == address(0) || r.asset == address(0)) revert ZeroAddress();
        if (r.amountIn == 0) revert ZeroAmount();
        if (!approvedVault[r.vault]) revert VaultNotApproved(r.vault);
        key = receiptKey(ref.txHash, ref.logIndex);
        Status s = statusOf[key];
        if (s == Status.Held) {
            if (heldTermsHash[key] != keccak256(abi.encode(r))) revert TermsMismatch(key);
        } else if (s != Status.None) {
            revert BadStatus(key, s);
        }
    }

    /// @dev Side and stablecoin from the vault's target, and the inbound asset check.
    function _route(Receipt calldata r) private view returns (Side side, address stable, AssetConfig storage c) {
        address t = EEAUConvertVault(payable(r.vault)).target();
        if (t == address(eeau)) {
            side = Side.Buy;
            stable = r.asset;
        } else {
            side = Side.Sell;
            stable = t;
            if (r.asset != address(eeau)) revert WrongInboundAsset(address(eeau), r.asset);
        }
        c = _assets[stable];
        if (!c.listed || !c.enabled) revert AssetNotEligible(stable);
    }

    /// @dev The oracle price, after the peg check on the stablecoin.
    function _checkedPrice(address stable, AssetConfig storage c) private view returns (uint256 oracle) {
        oracle = oraclePrice();
        if (c.pegFeed != address(0)) {
            (uint80 rid, int256 ans,, uint256 upd, uint80 air) = IAggregatorV3(c.pegFeed).latestRoundData();
            if (ans <= 0 || upd == 0 || air < rid || block.timestamp > upd + maxStaleness) revert BadOracleAnswer();
            uint256 peg = _to8(uint256(ans), IAggregatorV3(c.pegFeed).decimals());
            uint256 one = 10 ** PRICE_DECIMALS;
            uint256 gap = peg > one ? peg - one : one - peg;
            if (gap * BPS > one * c.maxDepegBps) revert Depegged(stable, peg);
        }
    }

    /// @dev The price used: a signed quote (checked, used once) or the fulfiller's own; banded either way.
    function _price(ReceiptRef calldata ref, Receipt calldata r, Pricing calldata p, uint256 oracle)
        private
        returns (uint256 price)
    {
        if (ref.blockTimestamp > block.timestamp) revert FutureReceipt(ref.blockTimestamp);
        price = p.pricePerOz;
        if (price == 0) revert BadOracleAnswer();
        if (p.quoteId != 0) {
            if (!hasRole(QUOTE_SIGNER_ROLE, p.signer)) revert BadQuoteSigner(p.signer);
            if (quoteUsed[p.quoteId]) revert QuoteReused(p.quoteId);
            if (ref.blockTimestamp > p.expiry) revert QuoteExpired(p.expiry, ref.blockTimestamp);
            bytes32 digest = quoteDigest(p.quoteId, r.vault, r.sender, r.asset, r.amountIn, price, p.expiry);
            if (!SignatureChecker.isValidSignatureNow(p.signer, digest, p.signature)) revert BadQuoteSignature();
            quoteUsed[p.quoteId] = true;
        }
        uint256 gap = price > oracle ? price - oracle : oracle - price;
        if (gap * BPS > oracle * maxDeviationBps) revert PriceOutOfBand(price, oracle, maxDeviationBps);
    }

    /// @dev Vault → `to`, checking the full amount arrived (no fee-on-transfer surprises).
    function _release(address vault, bytes32 key, address asset, address to, uint256 amount) private {
        uint256 before = IERC20(asset).balanceOf(to);
        EEAUConvertVault(payable(vault)).releaseForFulfilment(key, asset, to, amount);
        uint256 got = IERC20(asset).balanceOf(to) - before;
        if (got != amount) revert ShortRelease(amount, got);
    }

    /// @dev Pay from this contract's balance or, by allowance, from the inventory / float wallet.
    function _pay(address token, address from, address to, uint256 amount) private {
        if (from == address(this)) IERC20(token).safeTransfer(to, amount);
        else IERC20(token).safeTransferFrom(from, to, amount);
        totalPaidOut[token] += amount;
    }

    /// @dev True if the compliance contract would accept `account` as a recipient (not blocked,
    /// not sanctioned). Fails closed: a reverting oracle counts as not clean.
    function _clean(address account) private view returns (bool) {
        try compliance.checkRecipient(account) {
            return true;
        } catch {
            return false;
        }
    }

    function _to8(uint256 v, uint8 d) private pure returns (uint256) {
        if (d == PRICE_DECIMALS) return v;
        if (d > PRICE_DECIMALS) return v / 10 ** (d - PRICE_DECIMALS);
        return v * 10 ** (PRICE_DECIMALS - d);
    }

    function _emitFulfilled(
        bytes32 key,
        ReceiptRef calldata ref,
        Receipt calldata r,
        address recipient,
        Side side,
        address assetOut,
        uint256 amountOut,
        uint256 atMid,
        uint256 price,
        uint256 oracle,
        uint16 spread,
        bytes32 quoteId
    ) private {
        emit Fulfilled(
            key,
            r.sender,
            recipient,
            side,
            r.vault,
            r.asset,
            r.amountIn,
            assetOut,
            amountOut,
            atMid,
            price,
            oracle,
            spread,
            quoteId,
            ref.txHash,
            ref.logIndex,
            ref.blockNumber
        );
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
