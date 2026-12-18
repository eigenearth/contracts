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
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {MetalPrice} from "../oracle/MetalPrice.sol";
import {IUniswapV3Pool, IUniswapV3SwapCallback} from "./uniswap/IUniswapV3.sol";

interface IPausedView {
    function paused() external view returns (bool);
}

/// @title RollPoolKeeper: keeps EigenGold's Uniswap v3 roll pools at the fair roll ratio, with an hourly heartbeat
/// @notice docs/ROLL_POOLS_PLAN.md. A roll pool holds two consecutive vintages of one metal (EEAU2027/EEAU2028 …).
/// Its fair price is a CONSTANT: price(far)/price(near) = (1 + IRR)^(−gap/365), gap = the days between the two
/// 30 Junes; spot and today's date cancel out. IRR is the metal's BASE cost of capital only (owner, 7 December 2026:
/// "uniswap pools run at our lowest cost of capital - the vip / boost piece is for customer acquisition"): this
/// contract keeps ONE rate per metal and nothing else.
///
/// The keeper holds the market maker's inventory of each vintage on this chain. `due()` (a free view) lists the pools
/// that need work; `poke(ids)` (KEEPER_ROLE, servers' hourly job through the KMS) does, per pool:
///   - out of band (|price / fair − 1| > bandBps): a TRACKING trade towards fair, its price limit EXACTLY fair, so v3
///     stops there ("the trade should accurately reflect");
///   - in band, heartbeat on, no trade in the pool for `heartbeat` seconds: a BEAT of `beatIn` tokens, direction
///     alternating (inventory-neutral over two beats), its limit fair ± beatBps. A beat is a self-trade
///     (UNISWAP_TRADING_PLAN B6, §7.5): OFF on mainnet for now by the owner's decision R1 (7 December 2026, "leave off
///     for the time"). `heartbeatOn` is the ceiling, per pool, the Safe's; the server's admin switch also gates
///     whether the keeper job sends a beat (server/src/roll_heartbeat.hpp).;
///   - anything else: skip, no gas.
/// A pool whose token is paused (emergency or a D24 roll round), past the near vintage's sale end, or whose swap
/// reverts is skipped with an event: one bad pool never fails the run.
///
/// Safety is here, not in the server: a swap only ever moves the price TOWARDS fair (or within the beat's tiny band);
/// caps per trade and per pool per UTC day; `pool.swap` is called directly and paid in the callback, accepted only
/// from the pool this contract is swapping in (no router, no allowance); inventory leaves
/// only to `treasury`. The guardian revokes a role at once; granting is the timelock's.
contract RollPoolKeeper is
    AccessControlDefaultAdminRulesUpgradeable,
    PausableUpgradeable,
    UUPSUpgradeable,
    ReentrancyGuardTransient,
    IUniswapV3SwapCallback
{
    using SafeERC20 for IERC20;

    // ------------------------------------------------------------------ roles

    /// @notice The Safe: adds pools, sets each metal's base rate and each pool's parameters, unpauses.
    bytes32 public constant MANAGER_ROLE = keccak256("MANAGER_ROLE");
    /// @notice servers' keeper job (KMS mn-pool-keeper): `poke` only.
    bytes32 public constant KEEPER_ROLE = keccak256("KEEPER_ROLE");
    /// @notice Emergency stop (the ops key, the Safe).
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    /// @notice The Safe: withdraws inventory, to `treasury` only.
    bytes32 public constant INVENTORY_ROLE = keccak256("INVENTORY_ROLE");
    /// @notice Revokes an operational role at once (never the admin or the upgrader).
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    uint16 public constant BPS = 10_000;
    uint16 public constant MAX_IRR_BPS = 10_000;
    uint16 public constant MAX_BAND_BPS = 1_000;
    uint16 public constant MAX_BEAT_BPS = 100;
    uint32 public constant MIN_HEARTBEAT = 15 minutes;
    /// @notice Gas a swap must have before it starts. A swap moves two EigenTokens whose transfer hooks (sanctions
    /// oracle, Travel Rule) run several calls deep; an out-of-gas deep inside is re-thrown by the token and the pool as
    /// an ordinary revert ("TF"), which the 63/64 check below cannot see. Measured on Base and Arbitrum forks: a whole
    /// tracking poke used 212,853 gas. Unused gas is refunded, so the reserve costs nothing; it only makes a gas
    /// estimate land where every swap has room (the fork's estimate settled where the token's hook ran out).
    uint256 public constant SWAP_GAS_RESERVE = 500_000;

    // ------------------------------------------------------------------ types

    /// @notice What `poke` would do to a pool now.
    enum Action {
        None,
        Track,
        Beat,
        Skip
    }

    /// @notice The parameters the manager sets per pool. Amounts in token units (18 decimals).
    struct Params {
        uint16 bandBps; // the deadband on price: no tracking trade within it
        uint16 beatBps; // a beat's price limit, fair ± this
        uint32 heartbeat; // seconds without a trade before a beat
        bool heartbeatOn; // the ceiling (owner R1, 7 Dec 2026: off for now); the server's admin switch gates the job too
        uint128 beatInNear; // a beat that sells the near vintage sells this many
        uint128 beatInFar; // a beat that sells the far vintage sells this many
        uint128 maxTradeIn; // cap on one tracking trade's input
        uint128 dailyCapIn; // cap on the pool's total input per UTC day (tracking and beats)
    }

    struct Pool {
        address pool;
        address near; // the earlier vintage (worth more)
        address far; // the later vintage
        bytes32 metal; // "XAU", "XAG", "XPT", "XPD"
        uint64 nearDelivery; // 30 June of the near year, 00:00 UTC
        uint64 farDelivery;
        uint64 nearSaleEnd; // no trading from here (the near leg's sale end, 31 May; D24 withdrawal)
        bool farIsToken0;
        bool enabled;
        bool nextBeatSellsNear;
        uint160 fairSqrtPriceX96; // token1 per token0
        uint64 lastTrade; // this keeper's last swap in the pool
        uint64 day; // UTC day of `usedToday`
        uint128 usedToday;
        Params params;
    }

    // ---------------------------------------------------------------- storage

    address public treasury;
    Pool[] private _pools;
    mapping(address pool => uint256 idPlusOne) public poolIdPlusOne;
    mapping(bytes32 metal => uint16 irrBps) public metalRate;
    /// @dev Transient slot: the pool this contract is swapping in, for the callback (solc 0.8.26 has no `transient`
    /// variables, so EIP-1153 by hand; cleared after each swap).
    bytes32 private constant ACTIVE_POOL_SLOT = keccak256("eigengold.RollPoolKeeper.activePool");

    // ----------------------------------------------------------------- events

    event PoolAdded(uint256 indexed id, address indexed pool, address near, address far, bytes32 metal);
    event ParamsSet(uint256 indexed id, Params params);
    event PoolEnabledSet(uint256 indexed id, bool enabled);
    event MetalRateSet(bytes32 indexed metal, uint16 irrBps);
    event FairSet(uint256 indexed id, uint256 fairRatioWad, uint160 fairSqrtPriceX96);
    event Tracked(uint256 indexed id, bool zeroForOne, uint256 amountIn, uint256 amountOut, uint160 sqrtBefore, uint160 sqrtAfter);
    event Beat(uint256 indexed id, bool zeroForOne, uint256 amountIn, uint256 amountOut, uint160 sqrtBefore, uint160 sqrtAfter);
    event Skipped(uint256 indexed id, bytes32 reason);
    event TreasurySet(address indexed previous, address indexed current);
    event InventoryWithdrawn(address indexed token, uint256 amount, bytes32 ref);

    // ----------------------------------------------------------------- errors

    error ZeroAddress();
    error UnknownPool(uint256 id);
    error PoolExists(address pool);
    error PoolTokensMismatch(address pool);
    error BadDates();
    error BadParams();
    error RateTooHigh(uint16 irrBps);
    error NotActivePool(address caller);
    error GuardianCannotRevoke(bytes32 role);
    error PriceOff(address pool, uint160 sqrtPriceX96, uint160 expected, int256 deviationBps);
    error SwapOutOfGas();

    // --------------------------------------------------------- initialisation

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @param admin DEFAULT_ADMIN and UPGRADER (the timelock).
    /// @param adminDelay The two-step admin hand-over delay, seconds.
    /// @param treasury_ Where inventory may be withdrawn to (the seeding Safe).
    function initialize(address admin, uint48 adminDelay, address treasury_) external initializer {
        if (admin == address(0) || treasury_ == address(0)) revert ZeroAddress();
        __AccessControlDefaultAdminRules_init(adminDelay, admin);
        __Pausable_init();
        _grantRole(UPGRADER_ROLE, admin);
        treasury = treasury_;
        emit TreasurySet(address(0), treasury_);
    }

    // ------------------------------------------------------------------ admin

    function setTreasury(address treasury_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (treasury_ == address(0)) revert ZeroAddress();
        emit TreasurySet(treasury, treasury_);
        treasury = treasury_;
    }

    // ---------------------------------------------------------------- manager

    /// @notice The metal's pool rate: its BASE cost of capital (<METAL>_COST_OF_CAPITAL_BPS), never a boost or tier
    /// rate. Recomputes every pool of the metal. pause the pools for a rate step.
    function setMetalRate(bytes32 metal, uint16 irrBps) external onlyRole(MANAGER_ROLE) {
        if (irrBps > MAX_IRR_BPS) revert RateTooHigh(irrBps);
        metalRate[metal] = irrBps;
        emit MetalRateSet(metal, irrBps);
        for (uint256 i; i < _pools.length; ++i) {
            if (_pools[i].metal == metal) _setFair(i);
        }
    }

    /// @notice Register a roll pool. The pool must exist (its tokens are read from it), so the manager adds it after
    /// the seeding Safe's create-initialise-mint multicall.
    function addPool(
        address pool,
        address near,
        address far,
        bytes32 metal,
        uint64 nearDelivery,
        uint64 farDelivery,
        uint64 nearSaleEnd,
        Params calldata p
    ) external onlyRole(MANAGER_ROLE) returns (uint256 id) {
        if (pool == address(0) || near == address(0) || far == address(0)) revert ZeroAddress();
        if (poolIdPlusOne[pool] != 0) revert PoolExists(pool);
        if (farDelivery <= nearDelivery || nearSaleEnd > nearDelivery) revert BadDates();
        address t0 = IUniswapV3Pool(pool).token0();
        address t1 = IUniswapV3Pool(pool).token1();
        bool farIs0 = t0 == far;
        if (!((t0 == near && t1 == far) || (farIs0 && t1 == near))) revert PoolTokensMismatch(pool);
        _checkParams(p);
        id = _pools.length;
        Pool storage s = _pools.push();
        s.pool = pool;
        s.near = near;
        s.far = far;
        s.metal = metal;
        s.nearDelivery = nearDelivery;
        s.farDelivery = farDelivery;
        s.nearSaleEnd = nearSaleEnd;
        s.farIsToken0 = farIs0;
        s.enabled = true;
        s.nextBeatSellsNear = true;
        s.params = p;
        poolIdPlusOne[pool] = id + 1;
        emit PoolAdded(id, pool, near, far, metal);
        emit ParamsSet(id, p);
        _setFair(id);
    }

    function setParams(uint256 id, Params calldata p) external onlyRole(MANAGER_ROLE) {
        _checkParams(p);
        _pool(id).params = p;
        emit ParamsSet(id, p);
    }

    function setPoolEnabled(uint256 id, bool enabled) external {
        // The pauser may switch a pool off at once; only the manager switches it back on.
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

    // --------------------------------------------------------- pauser, guardian

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function guardianRevoke(bytes32 role, address account) external onlyRole(GUARDIAN_ROLE) {
        if (role == DEFAULT_ADMIN_ROLE || role == UPGRADER_ROLE) revert GuardianCannotRevoke(role);
        _revokeRole(role, account);
    }

    // --------------------------------------------------------------- inventory

    /// @notice Inventory arrives by plain transfer; it leaves only to `treasury`.
    function withdrawInventory(address token, uint256 amount, bytes32 ref) external onlyRole(INVENTORY_ROLE) {
        IERC20(token).safeTransfer(treasury, amount);
        emit InventoryWithdrawn(token, amount, ref);
    }

    // ------------------------------------------------------------------ keeper

    /// @notice The pools needing work now and what each needs (Track or Beat). Free: servers' job calls this first
    /// and sends nothing when it is empty.
    function due() external view returns (uint256[] memory ids, Action[] memory actions) {
        uint256 n = _pools.length;
        ids = new uint256[](n);
        actions = new Action[](n);
        uint256 k;
        if (paused()) return (_trim(ids, 0), _trimA(actions, 0));
        for (uint256 i; i < n; ++i) {
            (Action a,,) = _decide(i);
            if (a == Action.Track || a == Action.Beat) {
                ids[k] = i;
                actions[k++] = a;
            }
        }
        return (_trim(ids, k), _trimA(actions, k));
    }

    /// @notice What `poke` would do to one pool now, and why (for the page and the alarms).
    function decide(uint256 id) external view returns (Action action, bytes32 reason, int256 deviationBps) {
        _pool(id);
        return _decide(id);
    }

    /// @notice Work the listed pools: one transaction per chain per hour at most (servers' job).
    function poke(uint256[] calldata ids) external onlyRole(KEEPER_ROLE) whenNotPaused nonReentrant {
        for (uint256 j; j < ids.length; ++j) {
            uint256 id = ids[j];
            Pool storage s = _pool(id);
            (Action a, bytes32 reason,) = _decide(id);
            if (a == Action.Track) _track(id, s);
            else if (a == Action.Beat) _beat(id, s);
            else emit Skipped(id, reason);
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

    /// @notice Reverts unless `pool`'s price is within `tolBps` of `expected` and it has liquidity in range. The
    /// seeding Safe's batch calls this right after its create-initialise-mint, so a pool someone else initialised
    /// at another price reverts the whole batch instead of minting at their price.
    function checkPrice(address pool, uint160 expected, uint16 tolBps) external view {
        (uint160 sp,,,,,,) = IUniswapV3Pool(pool).slot0();
        int256 d = _deviationBps(sp, expected);
        if (uint256(d < 0 ? -d : d) > tolBps || IUniswapV3Pool(pool).liquidity() == 0) {
            revert PriceOff(pool, sp, expected, d);
        }
    }

    function poolCount() external view returns (uint256) {
        return _pools.length;
    }

    function poolAt(uint256 id) external view returns (Pool memory) {
        return _pool(id);
    }

    /// @notice The fair ratio (near tokens per far token, 18 decimals) and the fair square-root price (token1 per
    /// token0) of a pool.
    function fairOf(uint256 id) external view returns (uint256 ratioWad, uint160 sqrtPriceX96) {
        Pool storage s = _pool(id);
        return (fairRatio(metalRate[s.metal], s.nearDelivery, s.farDelivery), s.fairSqrtPriceX96);
    }

    /// @notice (1 + irr)^(−gap/365), gap = whole days between the deliveries: MetalPrice.discountFactor, the tap's
    /// and Buy Now's own maths.
    function fairRatio(uint16 irrBps, uint64 nearDelivery, uint64 farDelivery) public pure returns (uint256) {
        return MetalPrice.discountFactor(irrBps, (uint256(farDelivery) - nearDelivery) / 1 days);
    }

    /// @notice floor(sqrt(price) · 2^96) for a price of token1 per token0 at 18 decimals (both tokens 18 decimals).
    function sqrtPriceX96Of(uint256 priceWad) public pure returns (uint160) {
        return uint160(Math.sqrt(Math.mulDiv(priceWad, 1 << 192, 1e18)));
    }

    // --------------------------------------------------------------- internal

    function _pool(uint256 id) internal view returns (Pool storage) {
        if (id >= _pools.length) revert UnknownPool(id);
        return _pools[id];
    }

    function _checkParams(Params calldata p) internal pure {
        if (p.bandBps == 0 || p.bandBps > MAX_BAND_BPS || p.beatBps == 0 || p.beatBps > MAX_BEAT_BPS) {
            revert BadParams();
        }
        if (p.beatBps >= p.bandBps) revert BadParams(); // a beat must stay inside the band
        if (p.heartbeat < MIN_HEARTBEAT) revert BadParams();
    }

    function _setFair(uint256 id) internal {
        Pool storage s = _pools[id];
        uint256 r = fairRatio(metalRate[s.metal], s.nearDelivery, s.farDelivery); // near per far
        uint256 price = s.farIsToken0 ? r : Math.mulDiv(1e18, 1e18, r); // token1 per token0
        s.fairSqrtPriceX96 = sqrtPriceX96Of(price);
        emit FairSet(id, r, s.fairSqrtPriceX96);
    }

    /// @dev Signed deviation of the pool price from fair, in bps of price: (s/f)^2 − 1.
    function _deviationBps(uint160 s, uint160 f) internal pure returns (int256) {
        uint256 q = Math.mulDiv(uint256(s), 1e18, f);
        q = Math.mulDiv(q, q, 1e18);
        return (int256(q) - 1e18) * int256(uint256(BPS)) / 1e18;
    }

    function _tokenPaused(address t) internal view returns (bool) {
        try IPausedView(t).paused() returns (bool p) {
            return p;
        } catch {
            return false;
        }
    }

    function _lastActivity(Pool storage s) internal view returns (uint256 last) {
        last = s.lastTrade;
        (,, uint16 idx,,,,) = IUniswapV3Pool(s.pool).slot0();
        (uint32 ts,,,) = IUniswapV3Pool(s.pool).observations(idx);
        if (ts > last) last = ts;
    }

    function _decide(uint256 id) internal view returns (Action, bytes32, int256) {
        Pool storage s = _pools[id];
        if (!s.enabled) return (Action.Skip, "disabled", 0);
        if (block.timestamp >= s.nearSaleEnd) return (Action.Skip, "near leg closed", 0);
        if (_tokenPaused(s.near) || _tokenPaused(s.far)) return (Action.Skip, "token paused", 0);
        if (IUniswapV3Pool(s.pool).liquidity() == 0) return (Action.Skip, "no liquidity", 0);
        (uint160 sp,,,,,,) = IUniswapV3Pool(s.pool).slot0();
        int256 dev = _deviationBps(sp, s.fairSqrtPriceX96);
        uint256 absDev = uint256(dev < 0 ? -dev : dev);
        if (s.usedToday >= s.params.dailyCapIn && s.day == block.timestamp / 1 days) {
            return (Action.Skip, "daily cap", dev);
        }
        if (absDev > s.params.bandBps) {
            // price above fair → sell token0 (zeroForOne); the keeper needs inventory of the token it sells
            address tin = (sp > s.fairSqrtPriceX96) == s.farIsToken0 ? s.far : s.near;
            if (IERC20(tin).balanceOf(address(this)) == 0) return (Action.Skip, "no inventory", dev);
            return (Action.Track, "out of band", dev);
        }
        if (!s.params.heartbeatOn) return (Action.None, "in band", dev);
        if (block.timestamp < _lastActivity(s) + s.params.heartbeat) return (Action.None, "traded recently", dev);
        return (Action.Beat, "heartbeat due", dev);
    }

    function _useCap(Pool storage s, uint256 want) internal returns (uint256) {
        uint64 today = uint64(block.timestamp / 1 days);
        if (s.day != today) {
            s.day = today;
            s.usedToday = 0;
        }
        uint256 room = s.params.dailyCapIn - s.usedToday;
        return want < room ? want : room;
    }

    function _swap(Pool storage s, bool zeroForOne, uint256 amountIn, uint160 limit)
        internal
        returns (bool ok, uint256 paid, uint256 got, uint160 before, uint160 afterP)
    {
        (before,,,,,,) = IUniswapV3Pool(s.pool).slot0();
        if (gasleft() < SWAP_GAS_RESERVE) revert SwapOutOfGas();
        _setActive(s.pool);
        uint256 g = gasleft();
        try IUniswapV3Pool(s.pool).swap(address(this), zeroForOne, int256(amountIn), limit, "") returns (
            int256 a0, int256 a1
        ) {
            ok = true;
            (int256 inD, int256 outD) = zeroForOne ? (a0, a1) : (a1, a0);
            paid = uint256(inD);
            got = uint256(-outD);
        } catch {
            // A swap that ran out of gas is not a pool's refusal: revert the whole poke, so a gas estimate (which
            // would otherwise settle on a limit where the caught swap always fails) and the sender retry with more.
            if (gasleft() <= g / 63) revert SwapOutOfGas();
        }
        _setActive(address(0));
        (afterP,,,,,,) = IUniswapV3Pool(s.pool).slot0();
        if (ok) {
            s.usedToday += uint128(paid);
            s.lastTrade = uint64(block.timestamp);
        }
    }

    function _track(uint256 id, Pool storage s) internal {
        (uint160 sp,,,,,,) = IUniswapV3Pool(s.pool).slot0();
        bool zeroForOne = sp > s.fairSqrtPriceX96; // price above fair: sell token0, price falls to fair
        address tin = zeroForOne == s.farIsToken0 ? s.far : s.near;
        uint256 amt = Math.min(s.params.maxTradeIn, IERC20(tin).balanceOf(address(this)));
        amt = _useCap(s, amt);
        if (amt == 0) {
            emit Skipped(id, "cap or inventory");
            return;
        }
        (bool ok, uint256 paid, uint256 got, uint160 b, uint160 a) = _swap(s, zeroForOne, amt, s.fairSqrtPriceX96);
        if (!ok) {
            emit Skipped(id, "swap reverted");
            return;
        }
        emit Tracked(id, zeroForOne, paid, got, b, a);
    }

    function _beat(uint256 id, Pool storage s) internal {
        (uint160 sp,,,,,,) = IUniswapV3Pool(s.pool).slot0();
        uint256 half = (uint256(s.params.beatBps) + 1) / 2; // sqrt moves half as much as price
        uint160 down = uint160(Math.mulDiv(s.fairSqrtPriceX96, BPS - half, BPS));
        uint160 up = uint160(Math.mulDiv(s.fairSqrtPriceX96, BPS + half, BPS, Math.Rounding.Ceil));
        bool sellNear = s.nextBeatSellsNear;
        bool zeroForOne = sellNear != s.farIsToken0; // selling token0 iff the token sold is token0
        // If the preferred direction has no room (the price already sits at that edge), go the other way.
        if ((zeroForOne && sp <= down) || (!zeroForOne && sp >= up)) {
            sellNear = !sellNear;
            zeroForOne = !zeroForOne;
        }
        address tin = sellNear ? s.near : s.far;
        uint256 amt = Math.min(sellNear ? s.params.beatInNear : s.params.beatInFar, IERC20(tin).balanceOf(address(this)));
        amt = _useCap(s, amt);
        if (amt == 0) {
            emit Skipped(id, "cap or inventory");
            return;
        }
        (bool ok, uint256 paid, uint256 got, uint160 b, uint160 a) = _swap(s, zeroForOne, amt, zeroForOne ? down : up);
        if (!ok) {
            emit Skipped(id, "swap reverted");
            return;
        }
        s.nextBeatSellsNear = !sellNear;
        emit Beat(id, zeroForOne, paid, got, b, a);
    }

    function _trim(uint256[] memory a, uint256 n) internal pure returns (uint256[] memory) {
        assembly ("memory-safe") {
            mstore(a, n)
        }
        return a;
    }

    function _trimA(Action[] memory a, uint256 n) internal pure returns (Action[] memory) {
        assembly ("memory-safe") {
            mstore(a, n)
        }
        return a;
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

    uint256[44] private __gap;
}
