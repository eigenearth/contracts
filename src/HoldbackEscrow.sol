// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {IERC3643Token} from "./interfaces/IERC3643.sol";
import {ProRata} from "./lib/ProRata.sol";

/// @title HoldbackEscrow
/// @notice Holds every miner's Holdback tokens for one vintage (one ERC-3643
/// token, one ring-fenced vintage series of the Issuer) and cancels part of them when a miner falls short.
///
/// Gold Delivery Letter cl. 4 / White Paper §9 / decision D3:
///   1. a miner's shortfall first cancels its own Holdback, one token per ounce;
///   2. any remainder is shared pro rata across all the other miners' Holdbacks;
///   3. what is still uncovered goes to the capped Top-Up (returned, not handled here);
///   4. on settlement the remaining Holdback is released to the miner.
/// Decision D4 (recoveries repay investors first, then Top-Ups, then Holdback
/// draws) needs to know who covered whom, so draws are recorded per mine.
///
/// @dev The escrow must be a T-REX agent of the token to burn, and T-REX 4.1.6
/// agents can burn any holder. This contract only ever burns or transfers its
/// own balance: investors' tokens are never burned (D3). Tested as an invariant.
contract HoldbackEscrow is Initializable, AccessControlUpgradeable, UUPSUpgradeable {
    bytes32 public constant CREDITOR_ROLE = keccak256("CREDITOR_ROLE");
    bytes32 public constant SETTLER_ROLE = keccak256("SETTLER_ROLE");
    bytes32 public constant RELEASER_ROLE = keccak256("RELEASER_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// Cancellation reasons (event field; free-form for other reasons).
    bytes32 public constant REASON_OWN_SHORTFALL = "OWN_SHORTFALL"; // cl. 4.1
    bytes32 public constant REASON_POOLED_SHORTFALL = "POOLED_SHORTFALL"; // cl. 4.2
    bytes32 public constant REASON_DEFAULT_CLAIM = "DEFAULT_CLAIM"; // cl. 6.2
    bytes32 public constant REASON_TOPUP_DEDUCTION = "TOPUP_DEDUCTION"; // cl. 5.5(a)
    bytes32 public constant REASON_FRAUD = "FRAUD"; // deliberate misreporting (D5); see EnforcementAgent

    /// Bounds the settlement loop. The pilot pool is 5–8 mines.
    uint256 public constant MAX_MINES = 100;

    struct MineHoldback {
        bool registered;
        uint256 credited; // total ever credited
        uint256 balance; // still held
        uint256 cancelledOwn; // cancelled for this mine's own shortfall or claims
        uint256 drawnForOthers; // cancelled to cover other mines (D4: repaid from recoveries)
        uint256 coveredByOthers; // this mine's shortfall covered by others' Holdbacks
        uint256 released; // released to the miner on settlement
        uint256 drawnForPool; // cancelled by the cross-series MutualPool to cover a position in any series
    }

    /// Bucket of a cancellation, so a replay never needs to parse the reason (C3).
    enum Bucket {
        Own,
        Drawn
    }

    IERC3643Token public token;
    uint256 public totalHeld;
    mapping(bytes32 mineId => MineHoldback) private _mines;
    bytes32[] private _mineIds;
    /// Series this escrow belongs to (C1, C26), e.g. keccak256("EEAU2028").
    bytes32 public seriesId;
    /// Attribution matrix (C5, R-35): Holdback of `drawer` cancelled to cover
    /// `covered`. In {applyShortfalls} `covered` is a mine of this escrow; in
    /// {drawFor} it is the MutualPool's position key (any series).
    mapping(bytes32 drawer => mapping(bytes32 covered => uint256)) public drawn;

    event EscrowInitialized(address indexed token, bytes32 indexed seriesId);
    event MineRegistered(bytes32 indexed mineId, uint256 index);
    event HoldbackCredited(
        bytes32 indexed mineId, uint256 amount, uint256 balanceBefore, uint256 balanceAfter, uint256 totalHeldAfter
    );
    event HoldbackCancelled(
        bytes32 indexed mineId,
        uint256 amount,
        uint256 balanceBefore,
        uint256 balanceAfter,
        bytes32 indexed reason,
        bytes32 indexed coversMineId,
        Bucket bucket,
        uint256 totalHeldAfter
    );
    event HoldbackDrawn(bytes32 indexed drawerMineId, bytes32 indexed coveredKey, uint256 amount, uint256 drawnAfter);
    event ShortfallCovered(
        bytes32 indexed mineId,
        uint256 shortfall,
        uint256 ownCovered,
        uint256 pooledCovered,
        uint256 uncovered,
        uint256 coveredByOthersAfter
    );
    event HoldbackReleased(
        bytes32 indexed mineId,
        address indexed to,
        uint256 amount,
        uint256 balanceBefore,
        uint256 balanceAfter,
        uint256 releasedAfter,
        uint256 totalHeldAfter
    );
    event ShortfallsApplied(uint256 totalShortfall, uint256 coveredOwn, uint256 coveredPooled, uint256 uncovered);

    error ZeroAddress();
    error ZeroAmount();
    error UnknownMine(bytes32 mineId);
    error TooManyMines();
    error UnbackedCredit(uint256 requested, uint256 unallocated);
    error InsufficientHoldback(bytes32 mineId, uint256 requested, uint256 balance);
    error LengthMismatch();
    error DuplicateMine(bytes32 mineId);
    error TransferFailed();
    error PooledReasonNotAllowed();
    error SeriesAlreadySet();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address token_, address admin) external initializer {
        if (token_ == address(0) || admin == address(0)) revert ZeroAddress();
        __AccessControl_init();
        token = IERC3643Token(token_);
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
    }

    /// @notice Tie the escrow to its series once (C1). Also the upgrade path
    /// for escrows deployed before the series id existed.
    function initializeSeries(bytes32 seriesId_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (seriesId != 0) revert SeriesAlreadySet();
        if (seriesId_ == 0) revert ZeroAmount();
        seriesId = seriesId_;
        emit EscrowInitialized(address(token), seriesId_);
    }

    // ---------------------------------------------------------------- credit

    /// @notice Record `amount` Holdback tokens for `mineId`. The tokens must
    /// already be held by this contract and not allocated to another mine, so
    /// the ledger can never exceed the escrow's real balance.
    function credit(bytes32 mineId, uint256 amount) external onlyRole(CREDITOR_ROLE) {
        if (amount == 0) revert ZeroAmount();
        uint256 free = unallocated();
        if (amount > free) revert UnbackedCredit(amount, free);

        MineHoldback storage m = _mines[mineId];
        if (!m.registered) {
            if (_mineIds.length >= MAX_MINES) revert TooManyMines();
            m.registered = true;
            _mineIds.push(mineId);
            emit MineRegistered(mineId, _mineIds.length - 1);
        }
        uint256 before = m.balance;
        m.credited += amount;
        m.balance = before + amount;
        totalHeld += amount;
        emit HoldbackCredited(mineId, amount, before, before + amount, totalHeld);
    }

    // ---------------------------------------------------------------- cancel

    /// @notice Cancel part of one mine's Holdback for that mine's own account,
    /// e.g. a default claim (cl. 6.2) or an unpaid Top-Up (cl. 5.5(a)).
    /// Shortfalls at settlement go through {applyShortfalls} instead.
    function cancel(bytes32 mineId, uint256 amount, bytes32 reason) external onlyRole(SETTLER_ROLE) {
        if (reason == REASON_POOLED_SHORTFALL) revert PooledReasonNotAllowed();
        MineHoldback storage m = _requireMine(mineId);
        if (amount == 0) revert ZeroAmount();
        if (amount > m.balance) revert InsufficientHoldback(mineId, amount, m.balance);
        m.cancelledOwn += amount;
        _burn(mineId, m, amount, reason, mineId, Bucket.Own);
    }

    /// @notice Cross-series pooled draw (D19): cancel `amount` of `drawerMineId`'s
    /// Holdback to cover `coveredKey`, a position of the MutualPool in any
    /// series. The pool computes the amounts (pro rata by value) and records the
    /// inter-series transfer the cancellation funds.
    function drawFor(bytes32 drawerMineId, bytes32 coveredKey, uint256 amount) external onlyRole(SETTLER_ROLE) {
        MineHoldback storage m = _requireMine(drawerMineId);
        if (amount == 0) revert ZeroAmount();
        if (amount > m.balance) revert InsufficientHoldback(drawerMineId, amount, m.balance);
        m.drawnForPool += amount;
        uint256 after_ = drawn[drawerMineId][coveredKey] += amount;
        _burn(drawerMineId, m, amount, REASON_POOLED_SHORTFALL, coveredKey, Bucket.Drawn);
        emit HoldbackDrawn(drawerMineId, coveredKey, amount, after_);
    }

    /// @notice Apply the vintage's settlement shortfalls in one batch.
    /// @param failed mines that fell short (unique)
    /// @param shortfalls ounces (in token units) neither delivered nor paid for, per mine
    /// @return uncovered per failed mine, still uncovered after every Holdback (to the Top-Up)
    /// @dev One batch, not one call per mine: own Holdbacks are used first for
    /// every failed mine, then the pooled remainder is shared pro rata over the
    /// Holdbacks left. Calling per mine would make the result depend on order.
    /// "Pro rata" is read as pro rata to each Holdback still held after step 1.
    function applyShortfalls(bytes32[] calldata failed, uint256[] calldata shortfalls)
        external
        onlyRole(SETTLER_ROLE)
        returns (uint256[] memory uncovered)
    {
        uint256 n = failed.length;
        if (n != shortfalls.length) revert LengthMismatch();
        uncovered = new uint256[](n);

        // Step 1: each failed mine's own Holdback.
        uint256 total;
        uint256 coveredOwn;
        uint256 residual;
        for (uint256 i; i < n; ++i) {
            for (uint256 k; k < i; ++k) {
                if (failed[k] == failed[i]) revert DuplicateMine(failed[i]);
            }
            MineHoldback storage m = _requireMine(failed[i]);
            uint256 own = Math.min(shortfalls[i], m.balance);
            if (own > 0) {
                m.cancelledOwn += own;
                _burn(failed[i], m, own, REASON_OWN_SHORTFALL, failed[i], Bucket.Own);
            }
            uncovered[i] = shortfalls[i] - own; // residual for now
            total += shortfalls[i];
            coveredOwn += own;
            residual += uncovered[i];
        }
        uint256[] memory covered = new uint256[](n);
        if (residual > 0) {
            // Step 2: share the residual pro rata over every Holdback still held.
            uint256 pool = totalHeld;
            uint256 pooled = Math.min(residual, pool);
            // Attribute the pooled cover back to the failed mines, pro rata to residual.
            covered = ProRata.split(pooled, uncovered, uncovered);
            if (pooled > 0) _drawPooled(pooled, pool, failed, covered);
            for (uint256 i; i < n; ++i) {
                if (covered[i] == 0) continue;
                _mines[failed[i]].coveredByOthers += covered[i];
                uncovered[i] -= covered[i];
            }
            residual = pooled;
        }
        for (uint256 i; i < n; ++i) {
            uint256 own = shortfalls[i] - covered[i] - uncovered[i];
            emit ShortfallCovered(
                failed[i], shortfalls[i], own, covered[i], uncovered[i], _mines[failed[i]].coveredByOthers
            );
        }
        // residual now holds the pooled amount (zero when nothing was pooled).
        emit ShortfallsApplied(total, coveredOwn, residual, total - coveredOwn - residual);
    }

    // --------------------------------------------------------------- release

    /// @notice Release part or all of a mine's remaining Holdback to the miner
    /// on settlement (cl. 4.3). `to` must pass the token's identity and
    /// compliance checks. Conversion to EEAU runs through vintage settlement.
    function release(bytes32 mineId, address to, uint256 amount) external onlyRole(RELEASER_ROLE) {
        MineHoldback storage m = _requireMine(mineId);
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        uint256 before = m.balance;
        if (amount > before) revert InsufficientHoldback(mineId, amount, before);
        m.balance = before - amount;
        m.released += amount;
        totalHeld -= amount;
        if (!token.transfer(to, amount)) revert TransferFailed();
        emit HoldbackReleased(mineId, to, amount, before, before - amount, m.released, totalHeld);
    }

    // ----------------------------------------------------------------- views

    function holdbackOf(bytes32 mineId) external view returns (MineHoldback memory) {
        return _mines[mineId];
    }

    function mineIds() external view returns (bytes32[] memory) {
        return _mineIds;
    }

    function mineCount() external view returns (uint256) {
        return _mineIds.length;
    }

    /// @notice Tokens held by the escrow but not credited to any mine.
    function unallocated() public view returns (uint256) {
        return token.balanceOf(address(this)) - totalHeld;
    }

    // -------------------------------------------------------------- internal

    function _drawPooled(uint256 amount, uint256 pool, bytes32[] calldata failed, uint256[] memory covered) private {
        uint256 len = _mineIds.length;
        uint256[] memory bal = new uint256[](len);
        for (uint256 j; j < len; ++j) {
            bal[j] = _mines[_mineIds[j]].balance;
        }
        uint256[] memory draws = amount == pool ? bal : ProRata.split(amount, bal, bal);
        // Who covered whom (C5): each draw attributed to the failed mines pro rata to their cover.
        uint256[][] memory cell = ProRata.matrix(draws, covered);
        for (uint256 j; j < len; ++j) {
            if (draws[j] == 0) continue;
            bytes32 drawer = _mineIds[j];
            MineHoldback storage m = _mines[drawer];
            m.drawnForOthers += draws[j];
            _burn(drawer, m, draws[j], REASON_POOLED_SHORTFALL, bytes32(0), Bucket.Drawn);
            for (uint256 i; i < failed.length; ++i) {
                uint256 c = cell[j][i];
                if (c == 0) continue;
                uint256 after_ = drawn[drawer][failed[i]] += c;
                emit HoldbackDrawn(drawer, failed[i], c, after_);
            }
        }
    }

    /// @dev The only place tokens are burned, and only from this contract.
    function _burn(bytes32 mineId, MineHoldback storage m, uint256 amount, bytes32 reason, bytes32 covers, Bucket b)
        private
    {
        uint256 before = m.balance;
        m.balance = before - amount;
        totalHeld -= amount;
        token.burn(address(this), amount);
        emit HoldbackCancelled(mineId, amount, before, before - amount, reason, covers, b, totalHeld);
    }

    function _requireMine(bytes32 mineId) private view returns (MineHoldback storage m) {
        m = _mines[mineId];
        if (!m.registered) revert UnknownMine(mineId);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    uint256[44] private __gap;
}
