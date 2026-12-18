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

import {ISanctionsOracle} from "../simple/ISimpleToken.sol";
import {RollPoolKeeper} from "./RollPoolKeeper.sol";
import {IUniswapV3Pool} from "./uniswap/IUniswapV3.sol";

/// @title VintageRollDesk: vintage ↔ vintage at the fixed roll ratio, RCH's inventory the counterparty
/// @notice Owner, 7 December 2026: "we really should add this to swap then too given that it is formulaic - so we now
/// have USD stable coin <-> eigen, tether / other gold <-> eigen, vintage <-> vintage". swap.eigenearth.xyz rolls a
/// holder's vintage into the next (or back) at the pool's fair ratio less a spread, beside the Uniswap roll pools
/// (docs/ROLL_POOLS_PLAN.md section 8A).
///
/// ONE PRICE SOURCE: the desk has no rate of its own. Each pair is a RollPoolKeeper pool id, and the price is the
/// keeper's `fairOf(id)`: (1 + base cost of capital)^(−gap/365), MetalPrice.discountFactor, the keeper's one rate
/// per metal (never a boost or tier rate). Change the rate in the keeper and the pools and the desk move together.
///
/// NEVER CHEAPER THAN THE POOLS IN AN ARBITRAGEABLE WAY: the keeper lets a pool drift up to `bandBps` from fair
/// before it trades, and a pool swap pays the pool fee. Buying at the desk at fair·(1 + spread) and selling into a
/// pool at most fair·(1 + band)·(1 − fee) loses unless spread < band − fee, so the desk refuses any quote whose
/// spread is below the pool's band plus its fee (`SpreadBelowPools`), read live from the keeper and the pool.
///
/// Why a new contract and not a VintageTap upgrade: the tap's runtime code is 23,169 bytes of EIP-170's 24,576, so a
/// roll path would not fit; the tap prices off USD feeds with US$ limits, while a roll needs no feed at all; and an
/// upgrade of a live proxy (storage layout, the timelock's 24 h) carries more risk than a ~250-line contract that is
/// paused, audited and retired on its own. Sanctions, pause, the guardian and the inventory rules copy the tap's.
contract VintageRollDesk is
    AccessControlDefaultAdminRulesUpgradeable,
    PausableUpgradeable,
    UUPSUpgradeable,
    ReentrancyGuardTransient
{
    using SafeERC20 for IERC20;

    bytes32 public constant MANAGER_ROLE = keccak256("MANAGER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant INVENTORY_ROLE = keccak256("INVENTORY_ROLE");
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    uint16 public constant BPS = 10_000;
    uint16 public constant MAX_SPREAD_BPS = 500;
    uint256 internal constant WAD = 1e18;

    uint256 internal constant BASE = 8453;
    uint256 internal constant ARBITRUM_ONE = 42161;
    uint256 internal constant ETHEREUM = 1;

    struct Pair {
        bool enabled;
        uint16 spreadBps; // proposed 50 (0.50%, as the facility's brokerage), never below band + pool fee
        uint128 maxPerTx; // tokens in, 18 decimals
        uint128 maxPerDay; // tokens in per UTC day, both directions together
        uint64 day;
        uint128 usedToday;
    }

    struct Quote {
        uint256 amountOut;
        uint256 fairRatioWad; // near per far
        uint16 spreadBps;
        uint16 floorBps; // band + pool fee: the lowest spread allowed now
        address tokenIn;
        address tokenOut;
    }

    RollPoolKeeper public keeper;
    ISanctionsOracle public sanctionsOracle;
    address public treasury;
    mapping(uint256 keeperPoolId => Pair) private _pairs;

    event PairSet(uint256 indexed id, bool enabled, uint16 spreadBps, uint128 maxPerTx, uint128 maxPerDay);
    event Rolled(
        uint256 indexed id,
        address indexed payer,
        address indexed recipient,
        address tokenIn,
        uint256 amountIn,
        address tokenOut,
        uint256 amountOut,
        uint256 fairRatioWad,
        uint16 spreadBps
    );
    event TreasurySet(address indexed previous, address indexed current);
    event SanctionsOracleSet(address indexed previous, address indexed current);
    event InventoryWithdrawn(address indexed token, uint256 amount, bytes32 ref);

    error ZeroAddress();
    error SanctionsOracleRequired();
    error PairOff(uint256 id);
    error SpreadTooHigh(uint16 spreadBps);
    error SpreadBelowPools(uint16 spreadBps, uint16 floorBps);
    error NearLegClosed(uint256 id, uint64 saleEnd);
    error Sanctioned(address account);
    error AboveTxCap(uint256 amount, uint256 cap);
    error AboveDailyCap(uint256 amount, uint256 room);
    error InventoryShort(address token, uint256 amount, uint256 available);
    error InsufficientOutput(uint256 amountOut, uint256 minOut);
    error DustOutput();
    error GuardianCannotRevoke(bytes32 role);
    error UnknownPool(address pool);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin, uint48 adminDelay, address keeper_, address sanctionsOracle_, address treasury_)
        external
        initializer
    {
        if (admin == address(0) || keeper_ == address(0) || treasury_ == address(0)) revert ZeroAddress();
        _requireSanctionsOracle(sanctionsOracle_);
        __AccessControlDefaultAdminRules_init(adminDelay, admin);
        __Pausable_init();
        _grantRole(UPGRADER_ROLE, admin);
        keeper = RollPoolKeeper(keeper_);
        sanctionsOracle = ISanctionsOracle(sanctionsOracle_);
        treasury = treasury_;
        emit TreasurySet(address(0), treasury_);
        emit SanctionsOracleSet(address(0), sanctionsOracle_);
    }

    // ------------------------------------------------------------------ admin

    function setTreasury(address treasury_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (treasury_ == address(0)) revert ZeroAddress();
        emit TreasurySet(treasury, treasury_);
        treasury = treasury_;
    }

    function setSanctionsOracle(address oracle) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _requireSanctionsOracle(oracle);
        emit SanctionsOracleSet(address(sanctionsOracle), oracle);
        sanctionsOracle = ISanctionsOracle(oracle);
    }

    /// @notice List or change a pair (a keeper pool id). The spread is checked against the pools now, and again on
    /// every roll (the band or the fee may change later).
    function setPair(uint256 id, bool enabled, uint16 spreadBps, uint128 maxPerTx, uint128 maxPerDay)
        external
        onlyRole(MANAGER_ROLE)
    {
        _setPair(id, enabled, spreadBps, maxPerTx, maxPerDay);
    }

    /// @notice As {setPair}, naming the pool instead of its id: a seeding batch scheduled a day ahead cannot know the
    /// id the keeper will give its pool, so it names the pool and the id is read at execution (unknown pools revert).
    function setPairByPool(address pool, bool enabled, uint16 spreadBps, uint128 maxPerTx, uint128 maxPerDay)
        external
        onlyRole(MANAGER_ROLE)
    {
        uint256 idPlusOne = keeper.poolIdPlusOne(pool);
        if (idPlusOne == 0) revert UnknownPool(pool);
        _setPair(idPlusOne - 1, enabled, spreadBps, maxPerTx, maxPerDay);
    }

    function _setPair(uint256 id, bool enabled, uint16 spreadBps, uint128 maxPerTx, uint128 maxPerDay) internal {
        if (spreadBps > MAX_SPREAD_BPS) revert SpreadTooHigh(spreadBps);
        uint16 floor = floorBps(id);
        if (spreadBps < floor) revert SpreadBelowPools(spreadBps, floor);
        Pair storage p = _pairs[id];
        (p.enabled, p.spreadBps, p.maxPerTx, p.maxPerDay) = (enabled, spreadBps, maxPerTx, maxPerDay);
        emit PairSet(id, enabled, spreadBps, maxPerTx, maxPerDay);
    }

    /// @notice The pauser may switch a pair off at once.
    function switchOff(uint256 id) external onlyRole(PAUSER_ROLE) {
        Pair storage p = _pairs[id];
        p.enabled = false;
        emit PairSet(id, false, p.spreadBps, p.maxPerTx, p.maxPerDay);
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function unpause() external {
        if (!hasRole(MANAGER_ROLE, msg.sender) && !hasRole(DEFAULT_ADMIN_ROLE, msg.sender)) {
            revert AccessControlUnauthorizedAccount(msg.sender, MANAGER_ROLE);
        }
        _unpause();
    }

    function guardianRevoke(bytes32 role, address account) external onlyRole(GUARDIAN_ROLE) {
        if (role == DEFAULT_ADMIN_ROLE || role == UPGRADER_ROLE) revert GuardianCannotRevoke(role);
        _revokeRole(role, account);
    }

    /// @notice Inventory arrives by plain transfer; it leaves only to `treasury`.
    function withdrawInventory(address token, uint256 amount, bytes32 ref) external onlyRole(INVENTORY_ROLE) {
        IERC20(token).safeTransfer(treasury, amount);
        emit InventoryWithdrawn(token, amount, ref);
    }

    // ------------------------------------------------------------------ rolls

    /// @notice Roll `amountIn` of one vintage of a pair into the other, exact in. `sellNear` true: near → far.
    function roll(uint256 id, bool sellNear, uint256 amountIn, uint256 minOut, address recipient)
        external
        whenNotPaused
        nonReentrant
        returns (uint256 amountOut)
    {
        if (recipient == address(0)) revert ZeroAddress();
        _checkSanctions(msg.sender);
        if (recipient != msg.sender) _checkSanctions(recipient);
        Quote memory q = quote(id, sellNear, amountIn);
        amountOut = q.amountOut;
        if (amountOut == 0) revert DustOutput();
        if (amountOut < minOut) revert InsufficientOutput(amountOut, minOut);
        Pair storage p = _pairs[id];
        if (amountIn > p.maxPerTx) revert AboveTxCap(amountIn, p.maxPerTx);
        uint64 today = uint64(block.timestamp / 1 days);
        if (p.day != today) (p.day, p.usedToday) = (today, 0);
        uint256 room = p.maxPerDay - p.usedToday;
        if (amountIn > room) revert AboveDailyCap(amountIn, room);
        p.usedToday += uint128(amountIn);
        uint256 have = IERC20(q.tokenOut).balanceOf(address(this));
        if (have < amountOut) revert InventoryShort(q.tokenOut, amountOut, have);
        IERC20(q.tokenIn).safeTransferFrom(msg.sender, address(this), amountIn);
        IERC20(q.tokenOut).safeTransfer(recipient, amountOut);
        emit Rolled(id, msg.sender, recipient, q.tokenIn, amountIn, q.tokenOut, amountOut, q.fairRatioWad, q.spreadBps);
    }

    /// @notice What a roll gives now, with the price that made it. Reverts if the pair is off, the near leg's sale
    /// has ended, or the spread has fallen below the pools' floor.
    ///   near → far: out = in / ratio · (1 − spread)     far → near: out = in · ratio · (1 − spread)
    /// One floor each, in RCH's favour.
    function quote(uint256 id, bool sellNear, uint256 amountIn) public view returns (Quote memory q) {
        Pair storage p = _pairs[id];
        if (!p.enabled) revert PairOff(id);
        RollPoolKeeper.Pool memory kp = keeper.poolAt(id);
        if (block.timestamp >= kp.nearSaleEnd) revert NearLegClosed(id, kp.nearSaleEnd);
        q.floorBps = floorBps(id);
        if (p.spreadBps < q.floorBps) revert SpreadBelowPools(p.spreadBps, q.floorBps);
        (q.fairRatioWad,) = keeper.fairOf(id);
        q.spreadBps = p.spreadBps;
        (q.tokenIn, q.tokenOut) = sellNear ? (kp.near, kp.far) : (kp.far, kp.near);
        uint256 keep = uint256(BPS) - p.spreadBps;
        q.amountOut = sellNear
            ? Math.mulDiv(amountIn, WAD * keep, q.fairRatioWad * BPS)
            : Math.mulDiv(amountIn, q.fairRatioWad * keep, WAD * BPS);
    }

    /// @notice The lowest spread allowed for a pair now: the keeper's band on that pool plus the pool's fee, in bps.
    function floorBps(uint256 id) public view returns (uint16) {
        RollPoolKeeper.Pool memory kp = keeper.poolAt(id);
        uint256 feeBps = Math.ceilDiv(IUniswapV3Pool(kp.pool).fee(), 100); // 500 (0.05%) → 5 bps
        return uint16(kp.params.bandBps + feeBps);
    }

    function pairOf(uint256 id) external view returns (Pair memory) {
        return _pairs[id];
    }

    // --------------------------------------------------------------- internal

    function _checkSanctions(address a) internal view {
        if (address(sanctionsOracle) != address(0) && sanctionsOracle.isSanctioned(a)) revert Sanctioned(a);
    }

    function _requireSanctionsOracle(address oracle) internal view {
        if (oracle == address(0) && (block.chainid == BASE || block.chainid == ARBITRUM_ONE || block.chainid == ETHEREUM)) {
            revert SanctionsOracleRequired();
        }
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    uint256[45] private __gap;
}
