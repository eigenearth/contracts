// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {AccessControlDefaultAdminRulesUpgradeable} from
    "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlDefaultAdminRulesUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {ISanctionsOracle} from "../simple/ISimpleToken.sol";
import {IAggregatorV3} from "./IAggregatorV3.sol";
import {MetalPrice} from "../oracle/MetalPrice.sol";

/// @title VintageTap (the tap behind swap.eigenearth.xyz)
/// @notice Reserve Capital Holdings' permissionless, oracle-priced sale of ANY of its metal tokens for USDC or USDT,
/// straight from any wallet, with the shape of a Uniswap router (owner, 4 December 2026: "we need a tap/faucet for
/// people to be able to purchase vintage metal tokens on a non-kyc basis using USDT and USDC - same as uniswap";
/// "dont block anyone - follow the same pattern as uniswap"; "any USDT / USDC for any of our metal tokens - use our
/// standard pricing mechanism, the metal price"). docs/VINTAGE_TAP.md. The name is the first brief's; it sells vault
/// tokens (EEAU) and every vintage (EEAU2027, EEAU2028 …), and later the other metals (D18).
///
/// **Registry, no code change to grow.** Metals (`setMetal`: its Chainlink USD feed, staleness, unit, market hours;
/// XAU now, XAG, XPT, XPD and copper later) and tokens (`setToken`: the metal, the kind (vault or vintage), the
/// delivery date, the IRR, the spread, the floor and the lifetime cap).
///
/// **One way.** Stablecoins in, metal tokens out. The tap never buys back, never mints and never holds stablecoins:
/// the buyer pays RCH's receiving address (`payTo`, the Safe) directly, and the tokens come from the tap's own
/// inventory, which the Safe tops up.
///
/// **Price: the standard mechanism** (MetalPrice, the maths of EEAUConvertFulfiller and the server's Buy Now):
///   spot   = the metal's feed (US$ per unit, 8 dp), after the fulfiller's checks (sequencer, answer, staleness)
///   factor = 1 for a vault token; (1 + IRR)^(−days/365) to a vintage's 30 June delivery (fixed point, no floats)
///   out    = floor( amountIn · 10^(dT+8) · 10_000 · 10^18 / (10^dS · spot · factor · (10_000 + spreadBps)) )
///   in     = ceil ( amountOut · 10^dS · spot · factor · (10_000 + spreadBps) / (10^(dT+8) · 10_000 · 10^18) )
/// For a vault token `out` is exactly EEAUConvertFulfiller.eeauForStable at the oracle price. The stablecoin is taken
/// at US$1; a peg feed, where one exists, stops trading in a de-pegged coin. A per-token floor stops any sale below it.
///
/// **Fails closed** on any feed problem: the sequencer down or in grace; a bad, future, incomplete or stale answer;
/// the weekly metals close (Friday 21:00 to Sunday 23:00 UTC, as EEAUPriceFeed) for a market-hours metal unless
/// `tradeWhenMarketClosed`; the optional independent reference price stale or out of band.
///
/// **Controls.** No KYC, no allow-list, no geographic gate (the Uniswap pattern). Kept: the sanctions screen on the
/// caller, the recipient and the origin (fails closed); the token's own blocklist, sanctions and pauses on the way
/// out; operational limits the owner can lift (per swap, per recipient per UTC day and per UTC day in US$, a lifetime
/// total per token); an instant pause; the guardian's instant revoke (grants stay with the timelock).
///
/// **Travel Rule and rolls.** Pool-like infrastructure: Travel Rule EXEMPT per token (as the Uniswap PoolManager,
/// D31) and roll-excluded per vintage (D24(d)); unsold inventory is RCH's own stock.
/// @custom:security-contact security@eigenearth.xyz
contract VintageTap is
    AccessControlDefaultAdminRulesUpgradeable,
    PausableUpgradeable,
    UUPSUpgradeable,
    ReentrancyGuardTransient
{
    using SafeERC20 for IERC20;

    // ------------------------------------------------------------------ roles

    /// @notice The owner's Safe: lists tokens and stablecoins, sets the IRR, spread, caps and sale window, raises a
    /// floor, unpauses.
    bytes32 public constant MANAGER_ROLE = keccak256("MANAGER_ROLE");
    /// @notice Emergency: pauses the tap, or switches a token, a metal or a stablecoin off, at once.
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    /// @notice The Safe: tops up inventory and withdraws it, to `payTo` only.
    bytes32 public constant INVENTORY_ROLE = keccak256("INVENTORY_ROLE");
    /// @notice The server: posts the independent reference price per metal (optional second source).
    bytes32 public constant REFERENCE_ROLE = keccak256("REFERENCE_ROLE");
    /// @notice The guardian (the owner's Safe; owner, 4 December 2026): revokes an operational role at once, without
    /// the timelock. It can't grant, upgrade or touch the admin; granting stays the timelock's (its delay).
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    /// @notice Authorises upgrades. Held by the timelock.
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    // -------------------------------------------------------------- constants

    uint16 public constant BPS = 10_000;
    /// @notice Hard cap on the spread (5%, as the fulfiller's MAX_SPREAD_BPS).
    uint16 public constant MAX_SPREAD_BPS = 500;
    /// @notice Hard cap on the IRR (100% a year).
    uint16 public constant MAX_IRR_BPS = 10_000;
    /// @notice Hard cap on the reference band and the depeg band (10%).
    uint16 public constant MAX_DEVIATION_BPS = 1_000;
    /// @notice The owner's default public IRR for a vintage: 25%, the round's lower-return tier (TIER_TWO_BPS, D33)
    /// The deploy script passes it unless the config says otherwise.
    uint16 public constant DEFAULT_IRR_BPS = 2_500;
    uint8 public constant PRICE_DECIMALS = 8;
    uint8 public constant MAX_DECIMALS = 30;
    /// @notice The longest delivery horizon priced (10 years).
    uint256 public constant MAX_DAYS = 3_650;
    /// @notice Start of the weekly metals close from Thursday 00:00 UTC: Friday 21:00 UTC (as EEAUPriceFeed).
    uint256 public constant CLOSE_OFFSET = 1 days + 21 hours;
    /// @notice Length of the weekly close: to Sunday 23:00 UTC.
    uint256 public constant CLOSED_LENGTH = 50 hours;

    uint256 internal constant ETHEREUM = 1;
    uint256 internal constant BASE = 8453;
    uint256 internal constant ARBITRUM_ONE = 42161;

    // ------------------------------------------------------------------ types

    /// @notice A vault token (one unit of metal in the vault, e.g. EEAU: priced at spot) or a vintage (one unit
    /// delivered by its date, e.g. EEAU2028: priced at spot discounted to delivery).
    enum Kind {
        Vault,
        Vintage
    }

    /// @notice A metal and its USD price feed.
    struct MetalConfig {
        bool listed;
        bool enabled;
        bool marketHours; // closed Friday 21:00 to Sunday 23:00 UTC (the precious metals and copper)
        uint8 feedDecimals; // read from the feed
        uint64 maxStaleness; // seconds
        address feed; // Chainlink <metal>/USD AggregatorV3, or EEAUPriceFeed over it
        string unit; // "troy oz" (gold, silver, platinum, palladium), "lb" (copper, D18)
        uint256 referencePrice; // the optional independent reference, PRICE_DECIMALS
        uint64 referenceUpdatedAt;
    }

    /// @notice A metal token on sale.
    struct TokenConfig {
        bool listed;
        bool enabled;
        Kind kind;
        uint8 decimals; // read from the token
        uint16 irrBps; // vintages only; 0 for a vault token
        uint16 spreadBps;
        uint64 deliveryDate; // vintages: 30 June of the year, 00:00 UTC; 0 for a vault token
        uint64 saleEnd; // no sale at or after this time (a vintage: ≤ deliveryDate)
        bytes32 metal; // "XAU", "XAG", "XPT", "XPD", "XCU"
        uint256 floorPrice; // US$ per unit, PRICE_DECIMALS: never sell below
        uint256 maxTotal; // lifetime cap on tokens sold (token units)
        uint256 sold;
    }

    /// @notice A stablecoin accepted.
    struct StableConfig {
        bool listed;
        bool enabled;
        uint8 decimals;
        uint16 maxDepegBps;
        uint64 pegMaxAge;
        address pegFeed; // stablecoin/USD AggregatorV3, or address(0) where none exists
    }

    /// @notice Operational limits, US$ at 18 decimals (the stablecoin at US$1).
    struct Limits {
        uint256 maxPerTx;
        uint256 maxPerAddressDaily; // per recipient per UTC day
        uint256 maxGlobalDaily; // the whole tap per UTC day
    }

    /// @notice A price, with everything that made it (events and the UI).
    struct Quote {
        uint256 price; // US$ per unit incl. spread, PRICE_DECIMALS, rounded up (display)
        uint256 midPrice; // spot · factor, rounded down (spread 0)
        uint256 spot; // the metal's feed, PRICE_DECIMALS
        uint256 factor; // 1e18 for a vault token
        uint80 roundId;
        uint32 daysToDelivery;
        uint16 irrBps;
        uint16 spreadBps;
        bytes32 metal;
        Kind kind;
    }

    // ---------------------------------------------------------------- storage

    address public payTo;
    ISanctionsOracle public sanctionsOracle;
    IAggregatorV3 public sequencerFeed;
    uint64 public sequencerGrace;
    bool public tradeWhenMarketClosed;
    uint64 public referenceMaxAge; // 0 = no reference check
    uint16 public maxDeviationBps;

    Limits private _limits;
    mapping(bytes32 metal => MetalConfig) private _metals;
    mapping(address token => TokenConfig) private _tokens;
    mapping(address stable => StableConfig) private _stables;
    bytes32[] private _metalList;
    address[] private _tokenList;
    address[] private _stableList;

    mapping(uint256 day => mapping(address recipient => uint256)) public usedByAddress;
    mapping(uint256 day => uint256) public usedGlobal;

    uint256[30] private __gap;

    // ----------------------------------------------------------------- events

    /// @notice One per sale: everything the books and a third-party replay need. Prices per unit of the metal.
    event Swap(
        address indexed sender,
        address indexed recipient,
        address indexed token,
        address stable,
        uint256 amountIn,
        uint256 amountOut,
        uint256 price,
        uint256 midPrice,
        uint256 spot,
        uint256 discountFactor,
        uint16 irrBps,
        uint16 spreadBps,
        uint32 daysToDelivery,
        uint80 feedRoundId,
        bytes32 metal,
        bool exactOut,
        address payTo
    );

    event MetalSet(bytes32 indexed metal, address feed, uint8 feedDecimals, uint64 maxStaleness, bool marketHours, string unit);
    event MetalEnabledSet(bytes32 indexed metal, bool enabled);
    event TokenSet(address indexed token, TokenConfig config);
    event TokenEnabledSet(address indexed token, bool enabled);
    event IrrSet(address indexed token, uint16 irrBps, uint16 spreadBps);
    event FloorSet(address indexed token, uint256 floorPrice);
    event StableSet(address indexed stable, StableConfig config);
    event StableEnabledSet(address indexed stable, bool enabled);
    event LimitsSet(uint256 maxPerTx, uint256 maxPerAddressDaily, uint256 maxGlobalDaily);
    event PayToSet(address indexed previous, address indexed current);
    event SanctionsOracleSet(address indexed previous, address indexed current);
    event SequencerFeedSet(address indexed feed, uint64 grace);
    event MarketHoursSet(bool tradeWhenMarketClosed);
    event ReferenceConfigSet(uint64 maxAge, uint16 maxDeviationBps);
    event ReferencePriceSet(bytes32 indexed metal, uint256 price, uint64 at);
    event InventoryToppedUp(address indexed token, address indexed from, uint256 amount, bytes32 ref);
    event InventoryWithdrawn(address indexed token, address indexed to, uint256 amount, bytes32 ref);

    // ----------------------------------------------------------------- errors

    error ZeroAddress();
    error ZeroAmount();
    error BadDecimals(address token, uint8 decimals);
    error BadBps(uint16 bps);
    error BadDates(uint64 deliveryDate, uint64 saleEnd);
    error BadKind();
    error SanctionsOracleRequired(uint256 chainId);
    error GuardianCannotRevoke(bytes32 role);
    error FloorLowerNeedsAdmin(uint256 current, uint256 proposed);
    error UnknownMetal(bytes32 metal);
    error MetalOff(bytes32 metal);
    error Expired(uint256 deadline);
    error BadRecipient(address recipient);
    error TokenNotOnSale(address token);
    error StableNotAccepted(address stable);
    error SaleEnded(address token, uint64 saleEnd);
    error Sanctioned(address account);
    error MarketClosed();
    error ReferenceStale(uint64 updatedAt, uint64 maxAge);
    error PriceOutOfBand(uint256 spot, uint256 referencePrice, uint16 maxDeviationBps);
    error Depegged(address stable, uint256 pegPrice);
    error BelowFloor(uint256 price, uint256 floorPrice);
    error DustOutput();
    error InsufficientOutput(uint256 amountOut, uint256 minOut);
    error ExcessiveInput(uint256 amountIn, uint256 maxIn);
    error AboveTxCap(uint256 usd, uint256 cap);
    error AboveAddressDailyCap(address recipient, uint256 usd, uint256 cap);
    error AboveGlobalDailyCap(uint256 usd, uint256 cap);
    error AboveTokenCap(address token, uint256 amount, uint256 remaining);
    error InventoryShort(address token, uint256 amount, uint256 available);
    error ShortPayment(uint256 expected, uint256 received);
    /// @notice The payer is RCH's own receiving address: a sale to itself moves no money (found on the testnet).
    error PayerIsPayTo(address payer);
    /// @notice Sales and top-ups wait until the admin hand-over is accepted (TAP-02): while a transfer of the admin is
    /// pending, the deploying key is still the admin and could move what the tap holds.
    error AdminHandoverPending(address pendingAdmin);

    // --------------------------------------------------------- initialisation

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @param admin The DEFAULT_ADMIN (the timelock), also UPGRADER.
    /// @param adminDelay The two-step admin hand-over delay, seconds.
    /// @param payTo_ RCH's receiving address for stablecoins (the Safe).
    /// @param sanctionsOracle_ The Chainalysis SanctionsList (Base 0x3A91…739B; Ethereum and Arbitrum 0x40C5…C8fb) or
    /// our SanctionsGate. Required on Ethereum, Base and Arbitrum One.
    function initialize(address admin, uint48 adminDelay, address payTo_, address sanctionsOracle_)
        external
        initializer
    {
        if (admin == address(0) || payTo_ == address(0)) revert ZeroAddress();
        _requireSanctionsOracle(sanctionsOracle_);
        __AccessControlDefaultAdminRules_init(adminDelay, admin);
        __Pausable_init();
        _grantRole(UPGRADER_ROLE, admin);
        payTo = payTo_;
        sanctionsOracle = ISanctionsOracle(sanctionsOracle_);
        emit PayToSet(address(0), payTo_);
        emit SanctionsOracleSet(address(0), sanctionsOracle_);
    }

    // ------------------------------------------------------------ admin (timelock)

    function setPayTo(address payTo_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (payTo_ == address(0) || payTo_ == address(this)) revert ZeroAddress();
        emit PayToSet(payTo, payTo_);
        payTo = payTo_;
    }

    function setSanctionsOracle(address oracle) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _requireSanctionsOracle(oracle);
        emit SanctionsOracleSet(address(sanctionsOracle), oracle);
        sanctionsOracle = ISanctionsOracle(oracle);
    }

    /// @notice List or update a metal and its USD feed (no code change to add one).
    /// @param metal "XAU", "XAG", "XPT", "XPD", "XCU".
    /// @param feed Chainlink <metal>/USD (or EEAUPriceFeed over it).
    /// @param maxStaleness Largest age of the answer, seconds.
    /// @param marketHours Whether the weekly close applies.
    /// @param unit The unit one token is ("troy oz", "lb").
    function setMetal(bytes32 metal, address feed, uint64 maxStaleness, bool marketHours, string calldata unit)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (metal == 0 || feed == address(0)) revert ZeroAddress();
        if (maxStaleness == 0) revert ZeroAmount();
        uint8 d = IAggregatorV3(feed).decimals();
        if (d > 36) revert BadDecimals(feed, d);
        MetalConfig storage m = _metals[metal];
        if (!m.listed) {
            _metalList.push(metal);
            m.listed = true;
            m.enabled = true;
        }
        m.feed = feed;
        m.feedDecimals = d;
        m.maxStaleness = maxStaleness;
        m.marketHours = marketHours;
        m.unit = unit;
        emit MetalSet(metal, feed, d, maxStaleness, marketHours, unit);
    }

    function setSequencerFeed(address feed, uint64 grace) external onlyRole(DEFAULT_ADMIN_ROLE) {
        sequencerFeed = IAggregatorV3(feed);
        sequencerGrace = grace;
        emit SequencerFeedSet(feed, grace);
    }

    function setTradeWhenMarketClosed(bool on) external onlyRole(DEFAULT_ADMIN_ROLE) {
        tradeWhenMarketClosed = on;
        emit MarketHoursSet(on);
    }

    /// @notice The reference-price check: `maxAge` 0 switches it off.
    function setReferenceConfig(uint64 maxAge, uint16 maxDeviationBps_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (maxDeviationBps_ > MAX_DEVIATION_BPS) revert BadBps(maxDeviationBps_);
        referenceMaxAge = maxAge;
        maxDeviationBps = maxDeviationBps_;
        emit ReferenceConfigSet(maxAge, maxDeviationBps_);
    }

    function withdrawInventoryTo(address token, address to, uint256 amount, bytes32 ref)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        _withdraw(token, to, amount, ref);
    }

    // ------------------------------------------------------------- manager (Safe)

    /// @notice List or update a metal token.
    /// @param token The token (EigenToken).
    /// @param metal Its metal (listed with `setMetal`).
    /// @param kind Vault (priced at spot; irr, deliveryDate 0) or Vintage (discounted to deliveryDate).
    /// @param enabled On sale.
    /// @param irrBps The one public IRR (vintages; ≤ MAX_IRR_BPS).
    /// @param spreadBps Spread (≤ MAX_SPREAD_BPS).
    /// @param deliveryDate A vintage's 30 June, 00:00 UTC (0 for a vault token).
    /// @param saleEnd No sale at or after this (≤ deliveryDate for a vintage).
    /// @param floorPrice Never sell below this US$ price per unit (> 0). Lowering it needs the admin.
    /// @param maxTotal Lifetime cap on tokens sold.
    function setToken(
        address token,
        bytes32 metal,
        Kind kind,
        bool enabled,
        uint16 irrBps,
        uint16 spreadBps,
        uint64 deliveryDate,
        uint64 saleEnd,
        uint256 floorPrice,
        uint256 maxTotal
    ) external onlyRole(MANAGER_ROLE) {
        if (token == address(0)) revert ZeroAddress();
        if (!_metals[metal].listed) revert UnknownMetal(metal);
        if (irrBps > MAX_IRR_BPS) revert BadBps(irrBps);
        if (spreadBps > MAX_SPREAD_BPS) revert BadBps(spreadBps);
        if (kind == Kind.Vault) {
            if (irrBps != 0 || deliveryDate != 0) revert BadKind();
            if (saleEnd == 0) revert BadDates(deliveryDate, saleEnd);
        } else if (deliveryDate == 0 || saleEnd == 0 || saleEnd > deliveryDate) {
            revert BadDates(deliveryDate, saleEnd);
        }
        if (floorPrice == 0) revert ZeroAmount();
        TokenConfig storage t = _tokens[token];
        if (t.listed && floorPrice < t.floorPrice && !hasRole(DEFAULT_ADMIN_ROLE, msg.sender)) {
            revert FloorLowerNeedsAdmin(t.floorPrice, floorPrice);
        }
        uint8 d = IERC20Metadata(token).decimals();
        if (d > MAX_DECIMALS) revert BadDecimals(token, d);
        if (!t.listed) _tokenList.push(token);
        t.listed = true;
        t.enabled = enabled;
        t.kind = kind;
        t.decimals = d;
        t.irrBps = irrBps;
        t.spreadBps = spreadBps;
        t.deliveryDate = deliveryDate;
        t.saleEnd = saleEnd;
        t.metal = metal;
        t.floorPrice = floorPrice;
        t.maxTotal = maxTotal;
        emit TokenSet(token, t);
    }

    /// @notice Set a token's public IRR (vintages) and spread.
    function setIrr(address token, uint16 irrBps, uint16 spreadBps) external onlyRole(MANAGER_ROLE) {
        TokenConfig storage t = _listed(token);
        if (irrBps > MAX_IRR_BPS) revert BadBps(irrBps);
        if (spreadBps > MAX_SPREAD_BPS) revert BadBps(spreadBps);
        if (t.kind == Kind.Vault && irrBps != 0) revert BadKind();
        t.irrBps = irrBps;
        t.spreadBps = spreadBps;
        emit IrrSet(token, irrBps, spreadBps);
    }

    /// @notice Set a token's floor: the manager may raise it; lowering it needs the admin (the timelock).
    function setFloor(address token, uint256 floorPrice) external {
        TokenConfig storage t = _listed(token);
        if (floorPrice == 0) revert ZeroAmount();
        bool isAdmin = hasRole(DEFAULT_ADMIN_ROLE, msg.sender);
        if (!isAdmin && !hasRole(MANAGER_ROLE, msg.sender)) {
            revert AccessControlUnauthorizedAccount(msg.sender, MANAGER_ROLE);
        }
        if (!isAdmin && floorPrice < t.floorPrice) revert FloorLowerNeedsAdmin(t.floorPrice, floorPrice);
        t.floorPrice = floorPrice;
        emit FloorSet(token, floorPrice);
    }

    function setTokenEnabled(address token, bool enabled) external {
        _requireManagerOrPauserOff(enabled);
        _listed(token).enabled = enabled;
        emit TokenEnabledSet(token, enabled);
    }

    function setMetalEnabled(bytes32 metal, bool enabled) external {
        _requireManagerOrPauserOff(enabled);
        if (!_metals[metal].listed) revert UnknownMetal(metal);
        _metals[metal].enabled = enabled;
        emit MetalEnabledSet(metal, enabled);
    }

    /// @notice List or update a stablecoin. Decimals are read from the token, never assumed.
    /// @dev The admin's (the timelock) since the security review of 8 December 2026 (TAP-01): which coins count as
    /// payment is where the money goes, as `payTo` and lowering a floor are. MANAGER_ROLE may still switch a coin the
    /// admin listed on and off ({setStableEnabled}); it can never add one.
    function setStable(address stable, bool enabled, address pegFeed, uint16 maxDepegBps, uint64 pegMaxAge)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (stable == address(0)) revert ZeroAddress();
        if (maxDepegBps > MAX_DEVIATION_BPS) revert BadBps(maxDepegBps);
        if (pegFeed != address(0) && (maxDepegBps == 0 || pegMaxAge == 0)) revert ZeroAmount();
        uint8 d = IERC20Metadata(stable).decimals();
        if (d > MAX_DECIMALS) revert BadDecimals(stable, d);
        StableConfig storage c = _stables[stable];
        if (!c.listed) _stableList.push(stable);
        c.listed = true;
        c.enabled = enabled;
        c.decimals = d;
        c.maxDepegBps = maxDepegBps;
        c.pegMaxAge = pegMaxAge;
        c.pegFeed = pegFeed;
        emit StableSet(stable, c);
    }

    function setStableEnabled(address stable, bool enabled) external {
        _requireManagerOrPauserOff(enabled);
        if (!_stables[stable].listed) revert StableNotAccepted(stable);
        _stables[stable].enabled = enabled;
        emit StableEnabledSet(stable, enabled);
    }

    function setLimits(uint256 maxPerTx, uint256 maxPerAddressDaily, uint256 maxGlobalDaily)
        external
        onlyRole(MANAGER_ROLE)
    {
        _limits = Limits(maxPerTx, maxPerAddressDaily, maxGlobalDaily);
        emit LimitsSet(maxPerTx, maxPerAddressDaily, maxGlobalDaily);
    }

    function unpause() external {
        if (!hasRole(MANAGER_ROLE, msg.sender) && !hasRole(DEFAULT_ADMIN_ROLE, msg.sender)) {
            revert AccessControlUnauthorizedAccount(msg.sender, MANAGER_ROLE);
        }
        _unpause();
    }

    // ----------------------------------------------------------- pauser, guardian

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /// @notice The guardian's instant revoke of `role` from `account` (never DEFAULT_ADMIN_ROLE or UPGRADER_ROLE).
    /// Granting is not the guardian's: it goes through the timelock.
    function guardianRevoke(bytes32 role, address account) external onlyRole(GUARDIAN_ROLE) {
        if (role == DEFAULT_ADMIN_ROLE || role == UPGRADER_ROLE) revert GuardianCannotRevoke(role);
        _revokeRole(role, account);
    }

    // ------------------------------------------------------- inventory, reference

    function topUp(address token, uint256 amount, bytes32 ref) external onlyRole(INVENTORY_ROLE) {
        if (amount == 0) revert ZeroAmount();
        _requireNoHandover();
        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
        emit InventoryToppedUp(token, msg.sender, amount, ref);
    }

    function withdrawInventory(address token, uint256 amount, bytes32 ref) external onlyRole(INVENTORY_ROLE) {
        _withdraw(token, payTo, amount, ref);
    }

    /// @notice Post a metal's independent reference price (PRICE_DECIMALS), e.g. from the server's licensed feed.
    function setReferencePrice(bytes32 metal, uint256 price) external onlyRole(REFERENCE_ROLE) {
        if (price == 0) revert ZeroAmount();
        MetalConfig storage m = _metals[metal];
        if (!m.listed) revert UnknownMetal(metal);
        m.referencePrice = price;
        m.referenceUpdatedAt = uint64(block.timestamp);
        emit ReferencePriceSet(metal, price, uint64(block.timestamp));
    }

    // ------------------------------------------------------------------ swaps

    /// @notice Buy metal tokens with exactly `amountIn` of `stable`, paid to RCH's `payTo`.
    /// @param stable USDC or USDT (approve the tap first).
    /// @param token The metal token bought (EEAU, EEAU2028 …).
    /// @param amountIn Stablecoin paid, in its own units.
    /// @param minOut Least tokens accepted (slippage protection).
    /// @param recipient Who receives the tokens.
    /// @param deadline Unix time after which the swap fails.
    function swapExactIn(
        address stable,
        address token,
        uint256 amountIn,
        uint256 minOut,
        address recipient,
        uint256 deadline
    ) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (amountIn == 0) revert ZeroAmount();
        (TokenConfig storage t, StableConfig storage c) = _open(stable, token, recipient, deadline);
        Quote memory q = _quote(stable, t, c);
        amountOut = MetalPrice.tokensForStable(amountIn, c.decimals, t.decimals, q.spot, q.factor, q.spreadBps);
        if (amountOut == 0) revert DustOutput();
        if (amountOut < minOut) revert InsufficientOutput(amountOut, minOut);
        _settle(stable, token, t, c, amountIn, amountOut, recipient, q, false);
    }

    /// @notice Buy exactly `amountOut` tokens, paying at most `maxIn` of `stable`.
    function swapExactOut(
        address stable,
        address token,
        uint256 amountOut,
        uint256 maxIn,
        address recipient,
        uint256 deadline
    ) external nonReentrant whenNotPaused returns (uint256 amountIn) {
        if (amountOut == 0) revert ZeroAmount();
        (TokenConfig storage t, StableConfig storage c) = _open(stable, token, recipient, deadline);
        Quote memory q = _quote(stable, t, c);
        amountIn = MetalPrice.stableForTokens(amountOut, c.decimals, t.decimals, q.spot, q.factor, q.spreadBps);
        if (amountIn > maxIn) revert ExcessiveInput(amountIn, maxIn);
        _settle(stable, token, t, c, amountIn, amountOut, recipient, q, true);
    }

    // ------------------------------------------------------------------ views

    /// @notice The price of `token` now, after every feed check (reverts like a swap would).
    function quote(address stable, address token) external view returns (Quote memory) {
        return _quote(stable, _listed(token), _listedStable(stable));
    }

    /// @notice Tokens for `amountIn` of `stable` now (no caps, sanctions or inventory checked).
    function quoteExactIn(address stable, address token, uint256 amountIn)
        external
        view
        returns (uint256 amountOut, Quote memory q)
    {
        TokenConfig storage t = _listed(token);
        StableConfig storage c = _listedStable(stable);
        q = _quote(stable, t, c);
        amountOut = MetalPrice.tokensForStable(amountIn, c.decimals, t.decimals, q.spot, q.factor, q.spreadBps);
    }

    /// @notice Stablecoin needed for `amountOut` tokens now.
    function quoteExactOut(address stable, address token, uint256 amountOut)
        external
        view
        returns (uint256 amountIn, Quote memory q)
    {
        TokenConfig storage t = _listed(token);
        StableConfig storage c = _listedStable(stable);
        q = _quote(stable, t, c);
        amountIn = MetalPrice.stableForTokens(amountOut, c.decimals, t.decimals, q.spot, q.factor, q.spreadBps);
    }

    /// @notice (1 + irrBps/10_000)^(−days/365), 18 decimals (MetalPrice.discountFactor).
    function discountFactor(uint256 irrBps, uint256 days_) external pure returns (uint256) {
        return MetalPrice.discountFactor(irrBps, days_);
    }

    /// @notice Whole UTC days from today to the token's delivery date (0 for a vault token or once reached).
    function daysToDelivery(address token) public view returns (uint256) {
        return _days(_tokens[token].deliveryDate);
    }

    /// @notice Whether `t` falls in the weekly metals close (Friday 21:00 to Sunday 23:00 UTC).
    function isMarketClosed(uint256 t) public pure returns (bool) {
        uint256 r = t % 7 days;
        return r >= CLOSE_OFFSET && r < CLOSE_OFFSET + CLOSED_LENGTH;
    }

    /// @notice The metal's spot price (PRICE_DECIMALS) and round, after every feed check.
    function spotPrice(bytes32 metal) public view returns (uint256 spot, uint80 roundId) {
        MetalConfig storage m = _metals[metal];
        if (!m.listed) revert UnknownMetal(metal);
        if (!m.enabled) revert MetalOff(metal);
        MetalPrice.checkSequencer(sequencerFeed, sequencerGrace);
        if (m.marketHours && !tradeWhenMarketClosed && isMarketClosed(block.timestamp)) revert MarketClosed();
        (spot, roundId) = MetalPrice.read(IAggregatorV3(m.feed), m.feedDecimals, m.maxStaleness);
        uint64 refAge = referenceMaxAge;
        if (refAge != 0) {
            uint64 at = m.referenceUpdatedAt;
            if (at == 0 || block.timestamp > uint256(at) + refAge) revert ReferenceStale(at, refAge);
            uint256 refPrice = m.referencePrice;
            uint256 gap = spot > refPrice ? spot - refPrice : refPrice - spot;
            if (gap * BPS > refPrice * maxDeviationBps) revert PriceOutOfBand(spot, refPrice, maxDeviationBps);
        }
    }

    function metalConfig(bytes32 metal) external view returns (MetalConfig memory) {
        return _metals[metal];
    }

    function tokenConfig(address token) external view returns (TokenConfig memory) {
        return _tokens[token];
    }

    function stableConfig(address stable) external view returns (StableConfig memory) {
        return _stables[stable];
    }

    function limits() external view returns (Limits memory) {
        return _limits;
    }

    function metals() external view returns (bytes32[] memory) {
        return _metalList;
    }

    function tokens() external view returns (address[] memory) {
        return _tokenList;
    }

    function stables() external view returns (address[] memory) {
        return _stableList;
    }

    function inventory(address token) external view returns (uint256) {
        return IERC20(token).balanceOf(address(this));
    }

    function remainingToday(address recipient) external view returns (uint256 forAddress, uint256 global) {
        uint256 day = block.timestamp / 1 days;
        Limits memory l = _limits;
        uint256 a = usedByAddress[day][recipient];
        uint256 g = usedGlobal[day];
        forAddress = l.maxPerAddressDaily > a ? l.maxPerAddressDaily - a : 0;
        global = l.maxGlobalDaily > g ? l.maxGlobalDaily - g : 0;
    }

    /// @notice True if the sanctions screen passes `account` (fails closed: a reverting oracle is a hit).
    function isClear(address account) public view returns (bool) {
        ISanctionsOracle o = sanctionsOracle;
        if (address(o) == address(0)) return true;
        try o.isSanctioned(account) returns (bool hit) {
            return !hit;
        } catch {
            return false;
        }
    }

    // --------------------------------------------------------------- internal

    function _open(address stable, address token, address recipient, uint256 deadline)
        private
        view
        returns (TokenConfig storage t, StableConfig storage c)
    {
        if (block.timestamp > deadline) revert Expired(deadline);
        _requireNoHandover();
        if (recipient == address(0) || recipient == address(this)) revert BadRecipient(recipient);
        t = _tokens[token];
        if (!t.listed || !t.enabled) revert TokenNotOnSale(token);
        if (block.timestamp >= t.saleEnd) revert SaleEnded(token, t.saleEnd);
        c = _stables[stable];
        if (!c.listed || !c.enabled) revert StableNotAccepted(stable);
        if (!isClear(msg.sender)) revert Sanctioned(msg.sender);
        if (recipient != msg.sender && !isClear(recipient)) revert Sanctioned(recipient);
        // solhint-disable-next-line avoid-tx-origin
        if (tx.origin != msg.sender && tx.origin != recipient && !isClear(tx.origin)) revert Sanctioned(tx.origin);
    }

    function _quote(address stable, TokenConfig storage t, StableConfig storage c)
        private
        view
        returns (Quote memory q)
    {
        _checkPeg(stable, c);
        q.metal = t.metal;
        q.kind = t.kind;
        (q.spot, q.roundId) = spotPrice(t.metal);
        uint256 d = t.kind == Kind.Vintage ? _days(t.deliveryDate) : 0;
        q.daysToDelivery = uint32(d);
        q.irrBps = t.irrBps;
        q.spreadBps = t.spreadBps;
        q.factor = t.kind == Kind.Vintage ? MetalPrice.discountFactor(t.irrBps, d) : 1e18;
        q.midPrice = Math.mulDiv(q.spot, q.factor, 1e18);
        q.price = MetalPrice.priceWithSpread(q.spot, q.factor, t.spreadBps);
        // The floor on the exact price (rounded down), so the effective price paid is never below it.
        uint256 exactDown = Math.mulDiv(q.spot, q.factor * (uint256(BPS) + t.spreadBps), 1e18 * uint256(BPS));
        if (exactDown < t.floorPrice) revert BelowFloor(exactDown, t.floorPrice);
    }

    function _settle(
        address stable,
        address token,
        TokenConfig storage t,
        StableConfig storage c,
        uint256 amountIn,
        uint256 amountOut,
        address recipient,
        Quote memory q,
        bool exactOut
    ) private {
        uint256 usd = _usd18(amountIn, c.decimals);
        Limits memory l = _limits;
        if (usd > l.maxPerTx) revert AboveTxCap(usd, l.maxPerTx);
        uint256 day = block.timestamp / 1 days;
        uint256 a = usedByAddress[day][recipient] + usd;
        if (a > l.maxPerAddressDaily) revert AboveAddressDailyCap(recipient, a, l.maxPerAddressDaily);
        uint256 g = usedGlobal[day] + usd;
        if (g > l.maxGlobalDaily) revert AboveGlobalDailyCap(g, l.maxGlobalDaily);
        uint256 sold = t.sold + amountOut;
        if (sold > t.maxTotal) revert AboveTokenCap(token, amountOut, t.maxTotal - t.sold);
        uint256 have = IERC20(token).balanceOf(address(this));
        if (have < amountOut) revert InventoryShort(token, amountOut, have);
        usedByAddress[day][recipient] = a;
        usedGlobal[day] = g;
        t.sold = sold;

        address to = payTo;
        if (msg.sender == to) revert PayerIsPayTo(msg.sender);
        uint256 before = IERC20(stable).balanceOf(to);
        IERC20(stable).safeTransferFrom(msg.sender, to, amountIn);
        uint256 got = IERC20(stable).balanceOf(to) - before;
        if (got != amountIn) revert ShortPayment(amountIn, got);

        IERC20(token).safeTransfer(recipient, amountOut);

        emit Swap(
            msg.sender,
            recipient,
            token,
            stable,
            amountIn,
            amountOut,
            q.price,
            q.midPrice,
            q.spot,
            q.factor,
            q.irrBps,
            q.spreadBps,
            q.daysToDelivery,
            q.roundId,
            q.metal,
            exactOut,
            to
        );
    }

    function _checkPeg(address stable, StableConfig storage c) private view {
        address pf = c.pegFeed;
        if (pf == address(0)) return;
        (uint256 peg,) = MetalPrice.read(IAggregatorV3(pf), IAggregatorV3(pf).decimals(), c.pegMaxAge);
        uint256 one = 10 ** PRICE_DECIMALS;
        uint256 gap = peg > one ? peg - one : one - peg;
        if (gap * BPS > one * c.maxDepegBps) revert Depegged(stable, peg);
    }

    function _usd18(uint256 amount, uint8 d) private pure returns (uint256) {
        if (d == 18) return amount;
        if (d < 18) return amount * 10 ** (18 - d);
        return Math.mulDiv(amount, 1, 10 ** (d - 18), Math.Rounding.Ceil);
    }

    function _days(uint64 deliveryDate) private view returns (uint256 d) {
        if (deliveryDate == 0) return 0;
        uint256 due = uint256(deliveryDate) / 1 days;
        uint256 today = block.timestamp / 1 days;
        d = due > today ? due - today : 0;
        if (d > MAX_DAYS) d = MAX_DAYS;
    }

    function _listed(address token) private view returns (TokenConfig storage t) {
        t = _tokens[token];
        if (!t.listed) revert TokenNotOnSale(token);
    }

    function _listedStable(address stable) private view returns (StableConfig storage c) {
        c = _stables[stable];
        if (!c.listed) revert StableNotAccepted(stable);
    }

    /// @dev No sale and no top-up while an admin hand-over is pending (TAP-02).
    function _requireNoHandover() private view {
        (address pending,) = pendingDefaultAdmin();
        if (pending != address(0)) revert AdminHandoverPending(pending);
    }

    function _requireManagerOrPauserOff(bool enabled) private view {
        if (!hasRole(MANAGER_ROLE, msg.sender) && !(hasRole(PAUSER_ROLE, msg.sender) && !enabled)) {
            revert AccessControlUnauthorizedAccount(msg.sender, MANAGER_ROLE);
        }
    }

    function _requireSanctionsOracle(address oracle) private view {
        if (oracle == address(0)) {
            if (block.chainid == ETHEREUM || block.chainid == BASE || block.chainid == ARBITRUM_ONE) {
                revert SanctionsOracleRequired(block.chainid);
            }
        } else if (oracle.code.length == 0) {
            revert ZeroAddress();
        }
    }

    function _withdraw(address token, address to, uint256 amount, bytes32 ref) private {
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        IERC20(token).safeTransfer(to, amount);
        emit InventoryWithdrawn(token, to, amount, ref);
    }

    /// @inheritdoc UUPSUpgradeable
    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}
}
