// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IERC20, IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {IAggregatorV3} from "./IAggregatorV3.sol";
import {MetalPrice} from "../oracle/MetalPrice.sol";
import {
    IUniswapV3Factory,
    IUniswapV3Pool,
    IUniswapV3SwapCallback,
    INonfungiblePositionManager,
    INonfungiblePositionManagerPositions
} from "./uniswap/IUniswapV3.sol";

interface IVaultPoolPausedView {
    function paused() external view returns (bool);
}

/// @title VaultPoolKeeper: keeps EigenGold's vault-metal pools at our price, and earns the pool fee
/// @notice docs/VAULT_POOLS_PLAN.md. Every pool pairs a VAULT token (EEAU, EEAG, EEPT, EEPD: one fine troy ounce in
/// RCH's vault, D18) with a QUOTE token, of one of three kinds:
///   - **Usd**: USDC or USDT0. Fair = the metal's US$ price per ounce from the pool's feed (Chainlink XAU/USD and
///     XAG/USD through EEAUPriceFeed or directly; for XPT and XPD our server's MetalPushFeed), with the staleness and
///     L2 sequencer checked here;
///   - **Vintage**: the metal's 2027 vintage. Fair = the roll formula, one vault ounce = 1 / (1 + IRR)^(days to the
///     vintage's 30 June / 365) vintage ounces, IRR the metal's BASE cost of capital; closes at the sale end;
///   - **Peg**: an outside gold token redeemable for one ounce (XAUt0, PAXG). Fair = one ounce per ounce.
/// In RollPoolKeeper's pattern (`due()` / `poke(ids)`), so that the
/// pools EARN (owner, 12 Dec 2026: "make sure we make money"):
///   - **Re-anchor, never trade at a stale price** (Track): off fair by more than `bandBps` → our liquidity is
///     WITHDRAWN, the price moved to fair through the range it leaves (free where only our liquidity was; another
///     provider's liquidity is traded with from inventory, price limit exactly fair, capped), and minted again around
///     FAIR. The band is set at or above the fee plus the feed's deviation threshold, so the keeper never chases noise.
///   - **Recenter**: within the band but the tick is more than `recenterTicks` from our range's centre → withdrawn and
///     minted again around the pool's own tick.
///   - **Pull, fail closed** (and after a pull only a price PUBLISHED AFTER it re-anchors, so a feed's Friday answer,
///     still "fresh" by market hours at the Sunday reopen, never prices our liquidity): the price unreadable or stale (a feed frozen at the weekend, the sequencer down), the
///     pool off fair beyond `haltBps`, the daily repricing cap (`maxDailyMoveBps`) reached, or the vintage closed →
///     our liquidity is withdrawn and nothing is quoted until fair is readable again (then a re-anchor). The server
///     may also pull (`pull`, KEEPER) for a while when the feed differs from its own spot.
///   - **Skew**: when one token is more than `maxSkewBps` of a pool's holdings (at fair) we quote ONE-SIDED, only
///     the side that sells what we hold too much of.
///   - **Fees to the Treasury**: every fee our positions earn is collected to `treasury` (the Safe) before any
///     liquidity is withdrawn, and by `collectFees` at any time (`FeesCollected`, booked by the server).
/// No heartbeat self-trades. A swap only moves the price TOWARDS fair; `pool.swap` is paid in the callback, accepted
/// only from the pool being swapped in; the position manager gets an exact allowance per mint, cleared after; each pool
/// keeps its own inventory; inventory and fees leave only to `treasury`. The guardian revokes a role at once.
contract VaultPoolKeeper is
    AccessControlUpgradeable,
    PausableUpgradeable,
    UUPSUpgradeable,
    ReentrancyGuardTransient,
    IUniswapV3SwapCallback
{
    using SafeERC20 for IERC20;

    // ------------------------------------------------------------------ roles

    bytes32 public constant MANAGER_ROLE = keccak256("MANAGER_ROLE");
    bytes32 public constant KEEPER_ROLE = keccak256("KEEPER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant INVENTORY_ROLE = keccak256("INVENTORY_ROLE");
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    uint16 public constant BPS = 10_000;
    uint16 public constant MAX_BAND_BPS = 500;
    uint16 public constant MAX_HALT_BPS = 3_000;
    uint16 public constant MAX_SEED_TOL_BPS = 100;
    uint16 public constant MAX_IRR_BPS = 10_000;
    int24 public constant MAX_HALF_WIDTH_TICKS = 20_000;
    uint32 public constant MIN_RECENTER_GAP = 5 minutes;
    uint32 public constant MAX_STALENESS = 7 days;
    uint32 public constant MAX_HOLD = 1 days;
    uint256 public constant SWAP_GAS_RESERVE = 500_000;
    uint256 public constant RECENTER_GAS_RESERVE = 900_000;

    // ------------------------------------------------------------------ types

    enum Action {
        None,
        Track, // re-anchor around fair
        Recenter,
        Skip,
        Pull // withdraw our liquidity, quote nothing (fail closed)
    }

    enum Kind {
        Usd,
        Vintage,
        Peg
    }

    /// @notice Per-pool parameters. Amounts in the QUOTE token's units.
    struct Params {
        uint16 bandBps; // re-anchor beyond this (≥ fee + the feed's deviation threshold)
        uint16 haltBps; // beyond this: pull, never reprice
        int24 halfWidthTicks;
        int24 recenterTicks;
        uint32 minRecenterGap;
        uint16 lpShareBps; // share of inventory minted (the rest is the trading reserve)
        uint128 maxTradeQuote; // cap on one trade against another provider's liquidity
        uint128 dailyCapQuote;
        uint16 maxDailyMoveBps; // repricing per UTC day, summed; beyond: pull
        uint16 maxSkewBps; // one token above this share of holdings: one-sided quotes
    }

    struct Pricing {
        Kind kind;
        bytes32 metal;
        address feed;
        uint32 maxStaleness;
        uint64 delivery;
        uint64 endsAt;
    }

    struct Pool {
        address pool;
        address vault;
        address quote;
        bool vaultIsToken0;
        bool enabled;
        bool seeded;
        int24 tickSpacing;
        uint24 fee;
        uint8 vaultDecimals;
        uint8 quoteDecimals;
        uint8 feedDecimals;
        uint256 positionId;
        int24 tickLower;
        int24 tickUpper;
        uint64 lastTrade;
        uint64 lastRecenter;
        uint64 day;
        uint64 holdUntil;
        uint128 usedToday;
        uint16 movedToday;
        uint128 invVault;
        uint128 invQuote;
        Pricing pricing;
        Params params;
    }

    // ---------------------------------------------------------------- storage

    address public treasury;
    INonfungiblePositionManager public positionManager;
    IAggregatorV3 public sequencer;
    uint64 public sequencerGrace;
    Pool[] private _pools;
    mapping(address pool => uint256 idPlusOne) public poolIdPlusOne;
    mapping(bytes32 metal => uint16 irrBps) public metalRate;
    bytes32 private constant ACTIVE_POOL_SLOT = keccak256("eigengold.VaultPoolKeeper.activePool");

    // ----------------------------------------------------------------- events

    event PoolAdded(uint256 indexed id, address indexed pool, address vault, address quote, Kind kind, bytes32 metal);
    event ParamsSet(uint256 indexed id, uint16 bandBps, uint16 haltBps, uint16 maxDailyMoveBps, uint16 maxSkewBps);
    event PricingSet(uint256 indexed id, Kind kind, address feed, uint64 delivery);
    event PoolEnabledSet(uint256 indexed id, bool enabled);
    event MetalRateSet(bytes32 indexed metal, uint16 irrBps);
    event Initialised(uint256 indexed id, uint160 sqrtPriceX96, uint256 fairWad);
    event Tracked(
        uint256 indexed id,
        bool zeroForOne,
        uint256 amountIn,
        uint256 amountOut,
        uint160 sqrtBefore,
        uint160 sqrtAfter,
        uint256 fairWad
    );
    event Recentered(
        uint256 indexed id,
        uint256 oldPositionId,
        uint256 newPositionId,
        int24 tickLower,
        int24 tickUpper,
        uint128 liquidity,
        uint256 amount0,
        uint256 amount1
    );
    event Pulled(uint256 indexed id, bytes32 reason, uint64 holdUntil);
    event FeesCollected(uint256 indexed id, address indexed pool, uint256 amount0, uint256 amount1);
    event Funded(uint256 indexed id, uint256 vaultAmount, uint256 quoteAmount);
    event InventoryWithdrawn(uint256 indexed id, uint256 vaultAmount, uint256 quoteAmount, bytes32 ref);
    event Skipped(uint256 indexed id, bytes32 reason);

    // ----------------------------------------------------------------- errors

    error ZeroAddress();
    error UnknownPool(uint256 id);
    error PoolExists(address pool);
    error PoolTokensMismatch(address pool);
    error BadParams();
    error BadPricing();
    error RateTooHigh(uint16 irrBps);
    error NotActivePool(address caller);
    error GuardianCannotRevoke(bytes32 role);
    error PriceUnavailable();
    error PriceOff(address pool, uint160 sqrtPriceX96, uint160 expected, int256 deviationBps);
    error NothingToMint();
    error SwapOutOfGas();
    error Exceeds(uint256 want, uint256 have);

    // --------------------------------------------------------- initialisation

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @param admin DEFAULT_ADMIN and UPGRADER (the timelock). @param treasury_ The Safe (fees, withdrawn inventory).
    /// @param npm_ Uniswap v3 NonfungiblePositionManager. @param sequencer_ L2 sequencer uptime feed or address(0).
    /// @param grace Seconds after the sequencer is back before prices are used (> 0 with a sequencer).
    function initialize(address admin, address treasury_, address npm_, address sequencer_, uint64 grace)
        external
        initializer
    {
        if (admin == address(0) || treasury_ == address(0) || npm_ == address(0)) revert ZeroAddress();
        if ((sequencer_ == address(0)) != (grace == 0)) revert BadPricing();
        __AccessControl_init();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        __Pausable_init();
        _grantRole(UPGRADER_ROLE, admin);
        treasury = treasury_;
        positionManager = INonfungiblePositionManager(npm_);
        sequencer = IAggregatorV3(sequencer_);
        sequencerGrace = grace;
    }

    // ---------------------------------------------------------------- manager

    function setMetalRate(bytes32 metal, uint16 irrBps) external onlyRole(MANAGER_ROLE) {
        if (irrBps > MAX_IRR_BPS) revert RateTooHigh(irrBps);
        metalRate[metal] = irrBps;
        emit MetalRateSet(metal, irrBps);
    }

    /// @notice Register a pool: the factory's pool for (vault, quote, fee), created here if missing; initialised at
    /// fair at EXECUTION time when fair is readable (otherwise `seed` does it).
    function addPool(address vault, address quote, uint24 fee, Pricing calldata pr, Params calldata p)
        external
        onlyRole(MANAGER_ROLE)
        returns (uint256 id)
    {
        if (vault == address(0) || quote == address(0)) revert ZeroAddress();
        IUniswapV3Factory f_ = IUniswapV3Factory(INonfungiblePositionManagerPositions(address(positionManager)).factory());
        address pool = f_.getPool(vault, quote, fee);
        if (pool == address(0)) pool = f_.createPool(vault, quote, fee);
        if (poolIdPlusOne[pool] != 0) revert PoolExists(pool);
        address t0 = IUniswapV3Pool(pool).token0();
        address t1 = IUniswapV3Pool(pool).token1();
        bool v0 = t0 == vault;
        if (!((v0 && t1 == quote) || (t0 == quote && t1 == vault))) revert PoolTokensMismatch(pool);
        _checkParams(p);
        id = _pools.length;
        Pool storage s = _pools.push();
        s.pool = pool;
        s.vault = vault;
        s.quote = quote;
        s.vaultIsToken0 = v0;
        s.enabled = true;
        s.tickSpacing = IUniswapV3Pool(pool).tickSpacing();
        s.fee = fee;
        s.vaultDecimals = IERC20Metadata(vault).decimals();
        s.quoteDecimals = IERC20Metadata(quote).decimals();
        s.params = p;
        poolIdPlusOne[pool] = id + 1;
        _setPricing(s, id, pr);
        emit PoolAdded(id, pool, vault, quote, pr.kind, pr.metal);
        emit ParamsSet(id, p.bandBps, p.haltBps, p.maxDailyMoveBps, p.maxSkewBps);
        _initialiseIfNeeded(id, s);
    }

    function setParams(uint256 id, Params calldata p) external onlyRole(MANAGER_ROLE) {
        _checkParams(p);
        _pool(id).params = p;
        emit ParamsSet(id, p.bandBps, p.haltBps, p.maxDailyMoveBps, p.maxSkewBps);
    }

    function setPoolEnabled(uint256 id, bool enabled) external {
        if (!(hasRole(MANAGER_ROLE, msg.sender) || (!enabled && hasRole(PAUSER_ROLE, msg.sender)))) {
            revert AccessControlUnauthorizedAccount(msg.sender, MANAGER_ROLE);
        }
        _pool(id).enabled = enabled;
        emit PoolEnabledSet(id, enabled);
    }

    function unpause() external {
        if (!hasRole(MANAGER_ROLE, msg.sender) && !hasRole(DEFAULT_ADMIN_ROLE, msg.sender)) {
            revert AccessControlUnauthorizedAccount(msg.sender, MANAGER_ROLE);
        }
        _unpause();
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function guardianRevoke(bytes32 role, address account) external onlyRole(GUARDIAN_ROLE) {
        if (role == DEFAULT_ADMIN_ROLE || role == UPGRADER_ROLE) revert GuardianCannotRevoke(role);
        _revokeRole(role, account);
    }

    // --------------------------------------------------------------- inventory

    /// @notice More inventory for a pool, pulled from the caller (the Safe approves first). Manager or Safe.
    function fund(uint256 id, uint256 vaultAmount, uint256 quoteAmount) external nonReentrant {
        _onlyManagerOrInventory();
        _fund(id, _pool(id), vaultAmount, quoteAmount);
    }

    /// @notice The first liquidity: funds the pool, initialises it at fair if needed, re-anchors it at fair (a price
    /// someone else set is moved back through the empty range) and refuses unless within `tolBps` of fair.
    function seed(uint256 id, uint256 vaultAmount, uint256 quoteAmount, uint16 tolBps)
        external
        whenNotPaused
        nonReentrant
    {
        _onlyManagerOrInventory();
        if (tolBps > MAX_SEED_TOL_BPS) revert BadParams();
        Pool storage s = _pool(id);
        if (s.positionId != 0 || !s.enabled) revert BadParams();
        _fund(id, s, vaultAmount, quoteAmount);
        (bool ok, uint256 fw) = _fair(s);
        if (!ok) revert PriceUnavailable();
        _initialiseIfNeeded(id, s);
        s.seeded = true;
        int256 d = _reanchor(id, s, fw);
        if (uint256(d < 0 ? -d : d) > tolBps) {
            (uint160 sp,,,,,,) = IUniswapV3Pool(s.pool).slot0();
            revert PriceOff(s.pool, sp, _sqrt(s, fw), d);
        }
    }

    /// @notice A pool's inventory (outside its position) to `treasury`.
    function withdrawInventory(uint256 id, uint256 vaultAmount, uint256 quoteAmount, bytes32 ref)
        external
        onlyRole(INVENTORY_ROLE)
        nonReentrant
    {
        Pool storage s = _pool(id);
        if (vaultAmount > s.invVault) revert Exceeds(vaultAmount, s.invVault);
        if (quoteAmount > s.invQuote) revert Exceeds(quoteAmount, s.invQuote);
        s.invVault -= uint128(vaultAmount);
        s.invQuote -= uint128(quoteAmount);
        if (vaultAmount != 0) IERC20(s.vault).safeTransfer(treasury, vaultAmount);
        if (quoteAmount != 0) IERC20(s.quote).safeTransfer(treasury, quoteAmount);
        emit InventoryWithdrawn(id, vaultAmount, quoteAmount, ref);
    }

    /// @notice Withdraws a pool's position into its inventory and switches the pool off. Works while paused.
    function closePosition(uint256 id) external onlyRole(INVENTORY_ROLE) nonReentrant {
        Pool storage s = _pool(id);
        _withdrawPosition(id, s);
        s.enabled = false;
        emit PoolEnabledSet(id, false);
    }

    // ------------------------------------------------------------------ keeper

    /// @notice The pools needing work now (Track, Recenter or Pull). Free: the job sends nothing when empty.
    function due() external view returns (uint256[] memory ids, Action[] memory actions) {
        uint256 n = _pools.length;
        ids = new uint256[](n);
        actions = new Action[](n);
        uint256 k;
        if (!paused()) {
            for (uint256 i; i < n; ++i) {
                (Action a,,) = _decide(i);
                if (a == Action.Track || a == Action.Recenter || a == Action.Pull) {
                    ids[k] = i;
                    actions[k++] = a;
                }
            }
        }
        assembly ("memory-safe") {
            mstore(ids, k)
            mstore(actions, k)
        }
    }

    function decide(uint256 id) external view returns (Action action, bytes32 reason, int256 deviationBps) {
        _pool(id);
        return _decide(id);
    }

    function poke(uint256[] calldata ids) external onlyRole(KEEPER_ROLE) whenNotPaused nonReentrant {
        for (uint256 j; j < ids.length; ++j) {
            uint256 id = ids[j];
            Pool storage s = _pool(id);
            (Action a, bytes32 reason, int256 dev) = _decide(id);
            if (a == Action.Pull) {
                _withdrawPosition(id, s);
                s.lastRecenter = uint64(block.timestamp);
                emit Pulled(id, reason, 0);
            } else if (a == Action.Track || a == Action.Recenter) {
                if (gasleft() < RECENTER_GAS_RESERVE) revert SwapOutOfGas();
                (, uint256 fw) = _fair(s);
                if (a == Action.Track) {
                    _rollDay(s);
                    s.movedToday += uint16(uint256(dev < 0 ? -dev : dev));
                    _reanchor(id, s, fw);
                } else {
                    _withdrawPosition(id, s);
                    (, int24 tick,,,,,) = IUniswapV3Pool(s.pool).slot0();
                    _mintAround(id, s, tick, fw);
                }
            } else if (a == Action.Skip) {
                emit Skipped(id, reason);
            }
        }
    }

    /// @notice The server's guard (KEEPER): withdraw our liquidity and quote nothing for `holdSeconds` (≤ 1 day), e.g.
    /// when the feed differs from the server's own spot. Fail closed: it never moves a price or sends value anywhere.
    function pull(uint256[] calldata ids, uint32 holdSeconds, bytes32 reason)
        external
        onlyRole(KEEPER_ROLE)
        nonReentrant
    {
        if (holdSeconds > MAX_HOLD) revert BadParams();
        for (uint256 j; j < ids.length; ++j) {
            Pool storage s = _pool(ids[j]);
            _withdrawPosition(ids[j], s);
            s.lastRecenter = uint64(block.timestamp);
            s.holdUntil = uint64(block.timestamp + holdSeconds);
            emit Pulled(ids[j], reason, s.holdUntil);
        }
    }

    /// @notice Collects every listed pool's earned fees to `treasury`. Anyone: it only ever pays the Treasury.
    function collectFees(uint256[] calldata ids) external nonReentrant {
        for (uint256 j; j < ids.length; ++j) {
            _collectFees(ids[j], _pool(ids[j]));
        }
    }

    /// @inheritdoc IUniswapV3SwapCallback
    function uniswapV3SwapCallback(int256 amount0Delta, int256 amount1Delta, bytes calldata) external {
        address p = _getActive();
        if (msg.sender != p || p == address(0)) revert NotActivePool(msg.sender);
        if (amount0Delta > 0) IERC20(IUniswapV3Pool(p).token0()).safeTransfer(p, uint256(amount0Delta));
        if (amount1Delta > 0) IERC20(IUniswapV3Pool(p).token1()).safeTransfer(p, uint256(amount1Delta));
    }

    // ------------------------------------------------------------------ views

    function poolCount() external view returns (uint256) {
        return _pools.length;
    }

    /// @notice Fair now (whole quote per whole vault token, 18 decimals; `ok` false when stale or unreadable) and the
    /// pool's fair square-root price.
    function fairOf(uint256 id) external view returns (bool ok, uint256 fairWad, uint160 sqrtPriceX96) {
        Pool storage s = _pool(id);
        (ok, fairWad) = _fair(s);
        if (ok) sqrtPriceX96 = _sqrt(s, fairWad);
    }

    /// @notice A pool's position and inventory.
    function positionOf(uint256 id)
        external
        view
        returns (uint256 positionId, uint128 liquidity, int24 lower, int24 upper, uint128 invVault, uint128 invQuote)
    {
        Pool storage s = _pool(id);
        positionId = s.positionId;
        if (positionId != 0) {
            (,,,,,,, liquidity,,,,) = INonfungiblePositionManagerPositions(address(positionManager)).positions(positionId);
        }
        return (positionId, liquidity, s.tickLower, s.tickUpper, s.invVault, s.invQuote);
    }

    /// @notice floor(sqrt(token1 per token0, raw) · 2^96) for `fairWad` whole quote per whole vault token.
    function sqrtPriceX96Of(uint256 fairWad, bool vaultIsToken0, uint8 vaultDec, uint8 quoteDec)
        public
        pure
        returns (uint160)
    {
        uint256 num = fairWad * 10 ** uint256(quoteDec);
        uint256 den = 10 ** (18 + uint256(vaultDec));
        uint256 x = vaultIsToken0 ? Math.mulDiv(num, 1 << 192, den) : Math.mulDiv(den, 1 << 192, num);
        return uint160(Math.sqrt(x));
    }

    // --------------------------------------------------------------- internal

    function _pool(uint256 id) internal view returns (Pool storage) {
        if (id >= _pools.length) revert UnknownPool(id);
        return _pools[id];
    }

    function _sqrt(Pool storage s, uint256 fw) internal view returns (uint160) {
        return sqrtPriceX96Of(fw, s.vaultIsToken0, s.vaultDecimals, s.quoteDecimals);
    }

    function _setPricing(Pool storage s, uint256 id, Pricing calldata pr) internal {
        if (pr.kind == Kind.Usd) {
            if (pr.feed == address(0) || pr.maxStaleness == 0 || pr.maxStaleness > MAX_STALENESS) revert BadPricing();
            s.feedDecimals = IAggregatorV3(pr.feed).decimals();
        } else if (pr.kind == Kind.Vintage) {
            if (pr.delivery == 0 || pr.metal == 0 || pr.endsAt == 0 || pr.endsAt > pr.delivery) revert BadPricing();
        } else if (pr.feed != address(0)) {
            revert BadPricing();
        }
        s.pricing = pr;
        emit PricingSet(id, pr.kind, pr.feed, pr.delivery);
    }

    function _checkParams(Params calldata p) internal pure {
        if (p.bandBps == 0 || p.bandBps > MAX_BAND_BPS) revert BadParams();
        if (p.haltBps <= p.bandBps || p.haltBps > MAX_HALT_BPS) revert BadParams();
        if (p.halfWidthTicks <= 0 || p.halfWidthTicks > MAX_HALF_WIDTH_TICKS) revert BadParams();
        if (p.recenterTicks <= 0 || p.recenterTicks >= p.halfWidthTicks) revert BadParams();
        if (p.minRecenterGap < MIN_RECENTER_GAP) revert BadParams();
        if (p.lpShareBps == 0 || p.lpShareBps > BPS) revert BadParams();
        if (p.maxTradeQuote == 0 || p.dailyCapQuote < p.maxTradeQuote) revert BadParams();
        if (p.maxDailyMoveBps < p.bandBps) revert BadParams();
        if (p.maxSkewBps <= BPS / 2 || p.maxSkewBps > BPS) revert BadParams();
    }

    function _sequencerUp() internal view returns (bool) {
        if (address(sequencer) == address(0)) return true;
        try sequencer.latestRoundData() returns (uint80, int256 status, uint256 startedAt, uint256, uint80) {
            return status == 0 && startedAt != 0 && block.timestamp >= startedAt + sequencerGrace;
        } catch {
            return false;
        }
    }

    /// @dev Fair, never reverting: whole quote tokens per whole vault token at 18 decimals.
    function _fair(Pool storage s) internal view returns (bool ok, uint256 fairWad) {
        (ok, fairWad,) = _fairAt(s);
    }

    /// @dev Fair and the time of the answer it comes from (block time for the kinds without a feed).
    function _fairAt(Pool storage s) internal view returns (bool ok, uint256 fairWad, uint256 at) {
        Pricing storage pr = s.pricing;
        if (pr.kind == Kind.Peg) return (true, 1e18, block.timestamp);
        if (pr.kind == Kind.Vintage) {
            uint256 days_ = block.timestamp >= pr.delivery ? 0 : (uint256(pr.delivery) - block.timestamp) / 1 days;
            return (true, Math.mulDiv(1e18, 1e18, MetalPrice.discountFactor(metalRate[pr.metal], days_)), block.timestamp);
        }
        if (!_sequencerUp()) return (false, 0, 0);
        try IAggregatorV3(pr.feed).latestRoundData() returns (
            uint80 rid, int256 answer, uint256, uint256 updatedAt, uint80 ansIn
        ) {
            if (answer <= 0 || updatedAt == 0 || updatedAt > block.timestamp || ansIn < rid) return (false, 0, 0);
            if (block.timestamp > updatedAt + pr.maxStaleness) return (false, 0, 0);
            return (true, Math.mulDiv(uint256(answer), 1e18, 10 ** uint256(s.feedDecimals)), updatedAt);
        } catch {
            return (false, 0, 0);
        }
    }

    function _deviationBps(uint160 s, uint160 f) internal pure returns (int256) {
        uint256 q = Math.mulDiv(uint256(s), 1e18, f);
        q = Math.mulDiv(q, q, 1e18);
        return (int256(q) - 1e18) * int256(uint256(BPS)) / 1e18;
    }

    function _tokenPaused(address t) internal view returns (bool) {
        try IVaultPoolPausedView(t).paused() returns (bool p) {
            return p;
        } catch {
            return false;
        }
    }

    function _decide(uint256 id) internal view returns (Action, bytes32, int256) {
        Pool storage s = _pools[id];
        bool placed = s.positionId != 0;
        if (!s.enabled) return (Action.Skip, "disabled", 0);
        if (!s.seeded) return (Action.Skip, "not seeded", 0);
        if (_tokenPaused(s.vault) || _tokenPaused(s.quote)) return (Action.Skip, "token paused", 0);
        if (s.pricing.endsAt != 0 && block.timestamp >= s.pricing.endsAt) {
            return (placed ? Action.Pull : Action.None, "closed", 0);
        }
        (bool ok, uint256 fw, uint256 at) = _fairAt(s);
        if (!ok) return (placed ? Action.Pull : Action.None, "price unavailable", 0);
        if (!placed && block.timestamp < s.holdUntil) return (Action.None, "held", 0);
        if (!placed && at <= s.lastRecenter) return (Action.None, "waiting for a new price", 0);
        (uint160 sp, int24 tick,,,,,) = IUniswapV3Pool(s.pool).slot0();
        int256 dev = _deviationBps(sp, _sqrt(s, fw));
        uint256 absDev = uint256(dev < 0 ? -dev : dev);
        // Placed: beyond the halt is a dislocation or a feed fault: pull, never reprice. Not placed (pulled at a
        // weekend or a fault): the pool's own price is stale and says nothing; re-anchor once fair is readable.
        if (placed && absDev > s.params.haltBps) return (Action.Pull, "halt: off fair", dev);
        if (!placed || absDev > s.params.bandBps) {
            if (placed && block.timestamp < uint256(s.lastRecenter) + s.params.minRecenterGap) {
                return (Action.None, "re-anchor cooling", dev);
            }
            uint256 moved = s.day == block.timestamp / 1 days ? s.movedToday : 0;
            if (moved + absDev > s.params.maxDailyMoveBps) {
                return (placed ? Action.Pull : Action.None, "daily move cap", dev);
            }
            return (Action.Track, placed ? bytes32("out of band") : bytes32("re-anchor after pull"), dev);
        }
        int24 centre = (s.tickLower + s.tickUpper) / 2;
        int24 off = tick > centre ? tick - centre : centre - tick;
        if (off > s.params.recenterTicks) {
            if (block.timestamp < uint256(s.lastRecenter) + s.params.minRecenterGap) {
                return (Action.None, "recenter cooling", dev);
            }
            return (Action.Recenter, "off centre", dev);
        }
        return (Action.None, "in band", dev);
    }

    function _quoteValue(Pool storage s, address token, uint256 amount, uint256 fw) internal view returns (uint256) {
        if (token == s.quote) return amount;
        return Math.mulDiv(amount, fw * 10 ** uint256(s.quoteDecimals), 10 ** (18 + uint256(s.vaultDecimals)));
    }

    function _rollDay(Pool storage s) internal {
        uint64 today = uint64(block.timestamp / 1 days);
        if (s.day != today) {
            s.day = today;
            s.usedToday = 0;
            s.movedToday = 0;
        }
    }

    /// @dev A swap from the pool's inventory towards fair, price limit exactly fair, within the trade caps. Where the
    /// range holds no liquidity the price moves there for nothing.
    function _swapTowards(uint256 id, Pool storage s, uint256 fw) internal {
        uint160 f = _sqrt(s, fw);
        (uint160 sp,,,,,,) = IUniswapV3Pool(s.pool).slot0();
        if (sp == f) return;
        bool zeroForOne = sp > f;
        bool vaultIn = zeroForOne == s.vaultIsToken0;
        _rollDay(s);
        uint256 room = Math.min(s.params.maxTradeQuote, s.params.dailyCapQuote - s.usedToday);
        if (vaultIn) {
            room = Math.mulDiv(room, 10 ** (18 + uint256(s.vaultDecimals)), fw * 10 ** uint256(s.quoteDecimals));
        }
        uint256 amt = Math.min(room, vaultIn ? s.invVault : s.invQuote);
        if (amt == 0) {
            emit Skipped(id, "cap or inventory");
            return;
        }
        if (gasleft() < SWAP_GAS_RESERVE) revert SwapOutOfGas();
        _setActive(s.pool);
        uint256 g = gasleft();
        try IUniswapV3Pool(s.pool).swap(address(this), zeroForOne, int256(amt), f, "") returns (int256 a0, int256 a1) {
            _setActive(address(0));
            (int256 inD, int256 outD) = zeroForOne ? (a0, a1) : (a1, a0);
            uint256 paid = uint256(inD);
            uint256 got = uint256(-outD);
            if (vaultIn) {
                s.invVault -= uint128(paid);
                s.invQuote += uint128(got);
            } else {
                s.invQuote -= uint128(paid);
                s.invVault += uint128(got);
            }
            s.usedToday += uint128(vaultIn ? _quoteValue(s, s.vault, paid, fw) : paid);
            s.lastTrade = uint64(block.timestamp);
            (uint160 afterP,,,,,,) = IUniswapV3Pool(s.pool).slot0();
            emit Tracked(id, zeroForOne, paid, got, sp, afterP, fw);
        } catch {
            _setActive(address(0));
            if (gasleft() <= g / 63) revert SwapOutOfGas();
            emit Skipped(id, "swap reverted");
        }
    }

    /// @dev Recentre around FAIR: withdraw, move the price to fair through the range it leaves,
    /// mint around the fair tick. Returns the deviation left (bp).
    function _reanchor(uint256 id, Pool storage s, uint256 fw) internal returns (int256 dev) {
        _withdrawPosition(id, s);
        _swapTowards(id, s, fw);
        (uint160 sp, int24 tick,,,,,) = IUniswapV3Pool(s.pool).slot0();
        dev = _deviationBps(sp, _sqrt(s, fw));
        _mintAround(id, s, tick - _ticksOf(dev), fw);
    }

    /// @dev ln(1 + d/10^4) / ln(1.0001) for d in bp (|d| ≤ MAX_HALT_BPS): x − x²/2·10^4 + x³/3·10^8, within a tick.
    function _ticksOf(int256 x) internal pure returns (int24) {
        return int24(x - x * x / 20_000 + x * x * x / 300_000_000);
    }

    /// @dev Fees earned by the position to `treasury` (the position manager accrues them first).
    function _collectFees(uint256 id, Pool storage s) internal {
        uint256 pid = s.positionId;
        if (pid == 0) return;
        (uint256 f0, uint256 f1) = INonfungiblePositionManagerPositions(address(positionManager)).collect(
            INonfungiblePositionManagerPositions.CollectParams({
                tokenId: pid, recipient: treasury, amount0Max: type(uint128).max, amount1Max: type(uint128).max
            })
        );
        if (f0 != 0 || f1 != 0) emit FeesCollected(id, s.pool, f0, f1);
    }

    /// @dev Fees to the Treasury, then the whole position into the pool's inventory; burns the token.
    function _withdrawPosition(uint256 id, Pool storage s) internal {
        uint256 pid = s.positionId;
        if (pid == 0) return;
        _collectFees(id, s);
        INonfungiblePositionManagerPositions npm = INonfungiblePositionManagerPositions(address(positionManager));
        (,,,,,,, uint128 liq,,,,) = npm.positions(pid);
        if (liq > 0) {
            npm.decreaseLiquidity(
                INonfungiblePositionManagerPositions.DecreaseLiquidityParams({
                    tokenId: pid, liquidity: liq, amount0Min: 0, amount1Min: 0, deadline: block.timestamp
                })
            );
        }
        (uint256 a0, uint256 a1) = npm.collect(
            INonfungiblePositionManagerPositions.CollectParams({
                tokenId: pid, recipient: address(this), amount0Max: type(uint128).max, amount1Max: type(uint128).max
            })
        );
        npm.burn(pid);
        s.positionId = 0;
        s.tickLower = 0;
        s.tickUpper = 0;
        s.invVault += uint128(s.vaultIsToken0 ? a0 : a1);
        s.invQuote += uint128(s.vaultIsToken0 ? a1 : a0);
    }

    /// @dev Mints at centre ± halfWidthTicks from lpShareBps of the inventory; one-sided when one token is more than
    /// maxSkewBps of the holdings at fair (only the side that sells the token held in excess).
    function _mintAround(uint256 id, Pool storage s, int24 centre, uint256 fw) internal {
        int24 sp_ = s.tickSpacing;
        int24 lo = _floorTick(centre - s.params.halfWidthTicks, sp_);
        int24 hi = _floorTick(centre + s.params.halfWidthTicks, sp_) + sp_;
        uint256 dv = Math.mulDiv(s.invVault, s.params.lpShareBps, BPS);
        uint256 dq = Math.mulDiv(s.invQuote, s.params.lpShareBps, BPS);
        {
            uint256 vv = _quoteValue(s, s.vault, s.invVault, fw);
            uint256 tot = vv + s.invQuote;
            if (tot != 0) {
                (, int24 tick,,,,,) = IUniswapV3Pool(s.pool).slot0();
                int24 w = hi - lo;
                if (vv * BPS > tot * s.params.maxSkewBps) {
                    // too much vault: quote only the side that sells it
                    dq = 0;
                    if (s.vaultIsToken0) (lo, hi) = (_floorTick(tick, sp_) + sp_, _floorTick(tick, sp_) + sp_ + w);
                    else (lo, hi) = (_floorTick(tick, sp_) - w, _floorTick(tick, sp_));
                } else if (uint256(s.invQuote) * BPS > tot * s.params.maxSkewBps) {
                    dv = 0;
                    if (s.vaultIsToken0) (lo, hi) = (_floorTick(tick, sp_) - w, _floorTick(tick, sp_));
                    else (lo, hi) = (_floorTick(tick, sp_) + sp_, _floorTick(tick, sp_) + sp_ + w);
                }
            }
        }
        (address t0, address t1) = s.vaultIsToken0 ? (s.vault, s.quote) : (s.quote, s.vault);
        (uint256 d0, uint256 d1) = s.vaultIsToken0 ? (dv, dq) : (dq, dv);
        if (d0 == 0 && d1 == 0) revert NothingToMint();
        address npm = address(positionManager);
        IERC20(t0).forceApprove(npm, d0);
        IERC20(t1).forceApprove(npm, d1);
        (uint256 tokenId, uint128 liq, uint256 a0, uint256 a1) = positionManager.mint(
            INonfungiblePositionManager.MintParams({
                token0: t0,
                token1: t1,
                fee: s.fee,
                tickLower: lo,
                tickUpper: hi,
                amount0Desired: d0,
                amount1Desired: d1,
                amount0Min: 0,
                amount1Min: 0,
                recipient: address(this),
                deadline: block.timestamp
            })
        );
        IERC20(t0).forceApprove(npm, 0);
        IERC20(t1).forceApprove(npm, 0);
        s.invVault -= uint128(s.vaultIsToken0 ? a0 : a1);
        s.invQuote -= uint128(s.vaultIsToken0 ? a1 : a0);
        s.positionId = tokenId;
        s.tickLower = lo;
        s.tickUpper = hi;
        s.lastRecenter = uint64(block.timestamp);
        emit Recentered(id, 0, tokenId, lo, hi, liq, a0, a1);
    }

    function _onlyManagerOrInventory() internal view {
        if (!hasRole(MANAGER_ROLE, msg.sender) && !hasRole(INVENTORY_ROLE, msg.sender)) {
            revert AccessControlUnauthorizedAccount(msg.sender, INVENTORY_ROLE);
        }
    }

    function _fund(uint256 id, Pool storage s, uint256 vaultAmount, uint256 quoteAmount) internal {
        if (vaultAmount != 0) IERC20(s.vault).safeTransferFrom(msg.sender, address(this), vaultAmount);
        if (quoteAmount != 0) IERC20(s.quote).safeTransferFrom(msg.sender, address(this), quoteAmount);
        s.invVault += uint128(vaultAmount);
        s.invQuote += uint128(quoteAmount);
        emit Funded(id, vaultAmount, quoteAmount);
    }

    function _initialiseIfNeeded(uint256 id, Pool storage s) internal {
        (uint160 sp,,,,,,) = IUniswapV3Pool(s.pool).slot0();
        if (sp != 0) return;
        (bool ok, uint256 fw) = _fair(s);
        if (!ok) return;
        uint160 f = _sqrt(s, fw);
        IUniswapV3Pool(s.pool).initialize(f);
        emit Initialised(id, f, fw);
    }

    function _floorTick(int24 t, int24 spacing) internal pure returns (int24) {
        int24 q = t / spacing;
        if (t < 0 && t % spacing != 0) q -= 1;
        return q * spacing;
    }

    function _setActive(address p) private {
        bytes32 slot = ACTIVE_POOL_SLOT;
        assembly ("memory-safe") {
            tstore(slot, p)
        }
    }

    function _getActive() private view returns (address p) {
        bytes32 slot = ACTIVE_POOL_SLOT;
        assembly ("memory-safe") {
            p := tload(slot)
        }
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    uint256[40] private __gap;
}
