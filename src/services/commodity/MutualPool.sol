// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {ProRata} from "../../lib/ProRata.sol";
import {ICommoditySeries, IMutualPoolView} from "./ICommoditySeries.sol";
import {PoolLedger} from "./PoolLedger.sol";
import {PoolSettlement} from "./PoolSettlement.sol";
import {
    PoolState,
    PoolPos,
    Member,
    Support,
    Ref,
    Transfer,
    POOL_BPS,
    DEFAULT_GROUP,
    TREASURY_CLAIMANT,
    seriesKeyOf,
    posKeyOf
} from "./PoolTypes.sol";

/// @title MutualPool
/// @notice Settles every commodity series of a **pool group** for one vintage
/// year in one batch, sharing losses across metals (D3 as extended by D19):
///   1. each failed mine's own Holdback, in its own metal;
///   2. then every other Holdback in the group, across metals, pro rata by
///      value at reference prices; a cross-metal draw counts at
///      (1 − haircut) of its value (board-set haircut for relative price moves);
///   3. then Top-Ups across metals, pro rata by the value of each eligible
///      miner's own volume, capped at 10% of it in value (several, not joint);
///   4. then tokenholders, through each series' recovery index.
/// Recoveries (D4): investors first, then (if `reserveSubrogation`) the
/// Treasury for reserve it applied, then Top-Up payers, then Holdback
/// contributors, each across metals pro rata by value, then the failed miner.
///
/// Each series still owes its own metal. Support across metals moves as value:
/// (a) cancellation of the contributing series' Holdback tokens, which frees
/// metal there, and (b) an **inter-series transfer obligation** (a swap of that
/// metal into the short metal, bridged by the Treasury soft layer), settled
/// later on attestation. No swap runs here.
///
/// Pool scope is a parameter: each series joins a group (default "ALL", every
/// metal). A same-metal-only pool is one group per metal.
///
/// Ledger identity per series (tested as an invariant):
///   tokensOutstanding − holderGold
///     = Σ holdersOwed + Σ transfers in pending + rollPending + cashPending.
contract MutualPool is Initializable, AccessControlUpgradeable, UUPSUpgradeable, IMutualPoolView {
    bytes32 public constant SETTLER_ROLE = keccak256("SETTLER_ROLE"); // calculation agent
    bytes32 public constant PRICE_ROLE = keccak256("PRICE_ROLE"); // attested reference prices
    bytes32 public constant BOARD_ROLE = keccak256("BOARD_ROLE"); // haircut, subrogation
    bytes32 public constant ATTESTOR_ROLE = keccak256("ATTESTOR_ROLE"); // Top-Up gold credits
    bytes32 public constant TREASURY_ROLE = keccak256("TREASURY_ROLE"); // cash, reserve, transfers
    bytes32 public constant OPERATOR_ROLE = keccak256("OPERATOR_ROLE"); // recoveries
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    PoolState private _st;

    event MemberAdded(
        bytes32 indexed seriesKey, address indexed service, uint16 year, bytes32 indexed group, bytes32 commodity
    );
    event RefPriceSet(bytes32 indexed commodity, uint256 usd18, bytes32 ref);
    event HaircutSet(uint16 bps);
    event ReserveSubrogationSet(bool enabled);
    event TreasurySet(address treasury);
    event TransferSettled(uint256 indexed id, bytes32 docId);
    event ReserveApplied(bytes32 indexed seriesKey, uint256 units, bytes32 ref);
    event RecoveryApplied(
        bytes32 indexed pos,
        uint256 units,
        uint256 toHolders,
        uint256 toReserve,
        uint256 toTopUps,
        uint256 toDraws,
        uint256 toFailed,
        bytes32 docId
    );
    event Claimed(bytes32 indexed seriesKey, bytes32 indexed claimant, address indexed to, uint256 units);

    error ZeroAddress();
    error AlreadyMember();
    error UnknownMember(bytes32 seriesKey);
    error WrongStage(uint8 stage);
    error NotFullyApplied(uint256 left);
    error AlreadySettled(uint256 id);
    error BadBps(uint16 bps);
    error NothingToClaim();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin, address treasury_) external initializer {
        if (admin == address(0)) revert ZeroAddress();
        __AccessControl_init();
        _st.treasury = treasury_;
        _st.reserveSubrogation = true;
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(BOARD_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
    }

    // ================================================================ admin

    /// @notice Add a commodity series (service × year) to a pool group
    /// (0 = the default group, every metal).
    function addMember(address service, uint16 year, bytes32 group) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (service == address(0)) revert ZeroAddress();
        bytes32 key = seriesKeyOf(service, year);
        if (_st.members[key].listed) revert AlreadyMember();
        if (group == 0) group = DEFAULT_GROUP;
        if (_st.groupStage[group][year] != 0) revert WrongStage(_st.groupStage[group][year]);
        bytes32 c = ICommoditySeries(service).commodity();
        _st.members[key] = Member({listed: true, service: service, year: year, group: group, commodity: c});
        _st.groupMembers[group][year].push(key);
        emit MemberAdded(key, service, year, group, c);
    }

    function setTreasury(address treasury_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _st.treasury = treasury_;
        emit TreasurySet(treasury_);
    }

    /// @notice Attested reference price per whole unit (stand-in for LBMA/COMEX).
    function setRefPrice(bytes32 commodity, uint256 usd18, bytes32 ref) external onlyRole(PRICE_ROLE) {
        _st.refPrice[commodity] = usd18;
        emit RefPriceSet(commodity, usd18, ref);
    }

    function setHaircut(uint16 bps) external onlyRole(BOARD_ROLE) {
        if (bps >= POOL_BPS) revert BadBps(bps);
        _st.haircutBps = bps;
        emit HaircutSet(bps);
    }

    function setReserveSubrogation(bool enabled) external onlyRole(BOARD_ROLE) {
        _st.reserveSubrogation = enabled;
        emit ReserveSubrogationSet(enabled);
    }

    // ===================================================== settlement, Top-Ups

    /// @notice Settle every series of `group` for `year` in one batch, after
    /// every series' make-whole window (plus force majeure) has passed.
    function settle(bytes32 group, uint16 year, bytes32 ref) external onlyRole(SETTLER_ROLE) {
        PoolSettlement.settle(_st, group, year, ref);
    }

    /// @notice A Top-Up received: gold credited at the refiner (ATTESTOR) or
    /// cash at the fixing on the day paid, with no 1.05 factor (TREASURY).
    function payTopUp(
        bytes32 series,
        uint256 tokenId,
        uint256 units,
        bool cash,
        uint256 amount,
        bytes32 currency,
        bytes32 docId
    ) external {
        _checkRole(cash ? TREASURY_ROLE : ATTESTOR_ROLE);
        PoolSettlement.payTopUp(_st, series, tokenId, units, cash, amount, currency, docId);
    }

    /// @notice After the Top-Up date (plus force majeure): deduct unpaid Top-Ups
    /// from each payer's own Holdback (DL 5.5(a)); bar a mine still unpaid from
    /// new vintages (DL 5.5(b)). Never a default.
    function closeTopUps(bytes32 group, uint16 year, bytes32 ref) external onlyRole(SETTLER_ROLE) {
        PoolSettlement.closeTopUps(_st, group, year, ref);
    }

    // ============================================== transfers, reserve, recoveries

    /// @notice The swap behind an inter-series transfer has settled (attested):
    /// the short series' holders are credited with its metal.
    function settleTransfer(uint256 id, bytes32 docId) external onlyRole(TREASURY_ROLE) {
        Transfer storage t = _st.transfers[id];
        if (t.settled) revert AlreadySettled(id);
        t.settled = true;
        Member storage to = _st.members[t.toSeries];
        _st.pp[t.coveredPos].transferIn -= t.toUnits;
        _st.seriesTransferIn[t.toSeries] -= t.toUnits;
        ICommoditySeries(to.service).poolAdjust(to.year, int256(t.toUnits), 0, docId);
        emit TransferSettled(id, docId);
    }

    /// @notice The Treasury reserve made holders whole (after Holdbacks and
    /// Top-Ups, Treasury.makeHoldersWhole): reduce what holders are owed.
    function applyReserve(bytes32 series, uint256 units, bytes32 ref) external onlyRole(TREASURY_ROLE) {
        Member storage mem = _member(series);
        // D15/D27(b): the reserve comes AFTER the Top-Up, so only once Top-Ups are closed
        // (audit finding 3: applied earlier it shrank holdersOwed and excused the Top-Up).
        uint8 stage = _st.groupStage[mem.group][mem.year];
        if (stage != 2) revert WrongStage(stage);
        uint256[] memory ids = ICommoditySeries(mem.service).minesOf(mem.year);
        uint256 left = units;
        for (uint256 k; k < ids.length && left > 0; ++k) {
            bytes32 pos = posKeyOf(series, ids[k]);
            PoolPos storage pp = _st.pp[pos];
            uint256 take = Math.min(left, pp.holdersOwed);
            if (take == 0) continue;
            pp.reserveCovered += take;
            PoolLedger.coverHolders(_st, pos, pp, take, 2);
            left -= take;
        }
        if (left != 0) revert NotFullyApplied(left);
        ICommoditySeries(mem.service).poolAdjust(mem.year, int256(units), 0, ref);
        emit ReserveApplied(series, units, ref);
    }

    /// @notice A recovery for a failed mine (late gold, an administrator's
    /// dividend turned into metal), applied in D4 order.
    function recordRecovery(bytes32 series, uint256 tokenId, uint256 units, bytes32 docId)
        external
        onlyRole(OPERATOR_ROLE)
    {
        Member storage mem = _member(series);
        if (_st.groupStage[mem.group][mem.year] == 0) revert WrongStage(0);
        bytes32 pos = posKeyOf(series, tokenId);
        PoolPos storage pp = _st.pp[pos];
        uint256 left = units;
        uint256 toHolders = Math.min(left, pp.holdersOwed);
        if (toHolders > 0) {
            PoolLedger.coverHolders(_st, pos, pp, toHolders, 3);
            ICommoditySeries(mem.service).poolAdjust(mem.year, int256(toHolders), 0, docId);
            left -= toHolders;
        }
        uint256 toReserve;
        if (_st.reserveSubrogation) {
            toReserve = Math.min(left, pp.reserveCovered - pp.reserveRepaid);
            if (toReserve > 0) {
                pp.reserveRepaid += toReserve;
                PoolLedger.credit(_st, series, TREASURY_CLAIMANT, toReserve);
                left -= toReserve;
            }
        }
        uint256 toTopUps = _repaySupports(series, pos, true, left);
        left -= toTopUps;
        uint256 toDraws = _repaySupports(series, pos, false, left);
        left -= toDraws;
        if (left > 0) PoolLedger.credit(_st, series, pos, left);
        pp.recovered += units;
        ICommoditySeries(mem.service).poolRecovered(mem.year, tokenId, units, docId);
        emit RecoveryApplied(pos, units, toHolders, toReserve, toTopUps, toDraws, left, docId);
    }

    /// @notice Pay a claimant position (or the Treasury) from the series'
    /// settlement asset. Anyone may trigger it; it pays the rightful wallet.
    function claim(bytes32 series, bytes32 claimant) external {
        uint256 units = _st.claims[series][claimant];
        if (units == 0) revert NothingToClaim();
        _st.claims[series][claimant] = 0;
        address to;
        if (claimant == TREASURY_CLAIMANT) {
            to = _st.treasury;
        } else {
            PoolPos storage c = _st.pp[claimant];
            Member storage cm = _st.members[c.series];
            (,,, to) = ICommoditySeries(cm.service).positionBrief(cm.year, c.tokenId);
        }
        if (to == address(0)) revert ZeroAddress();
        Member storage mem = _member(series);
        ICommoditySeries(mem.service).poolPay(mem.year, to, units, claimant);
        emit Claimed(series, claimant, to, units);
    }

    // ================================================================ views

    function seriesKey(address service, uint16 year) external pure returns (bytes32) {
        return seriesKeyOf(service, year);
    }

    function posKey(bytes32 series, uint256 tokenId) external pure returns (bytes32) {
        return posKeyOf(series, tokenId);
    }

    function topUpOutstanding(address service, uint16 year, uint256 tokenId) external view returns (uint256) {
        PoolPos storage pp = _st.pp[posKeyOf(seriesKeyOf(service, year), tokenId)];
        return pp.topUpDue - pp.topUpPaid - pp.topUpDeducted;
    }

    function treasury() external view returns (address) {
        return _st.treasury;
    }

    function haircutBps() external view returns (uint16) {
        return _st.haircutBps;
    }

    function reserveSubrogation() external view returns (bool) {
        return _st.reserveSubrogation;
    }

    function member(bytes32 series) external view returns (Member memory) {
        return _st.members[series];
    }

    function membersOf(bytes32 group, uint16 year) external view returns (bytes32[] memory) {
        return _st.groupMembers[group][year];
    }

    function groupStage(bytes32 group, uint16 year) external view returns (uint8) {
        return _st.groupStage[group][year];
    }

    function refPrice(bytes32 commodity) external view returns (uint256) {
        return _st.refPrice[commodity];
    }

    function position(bytes32 pos) external view returns (PoolPos memory) {
        return _st.pp[pos];
    }

    function supportsOf(bytes32 coveredPos) external view returns (Support[] memory) {
        return _st.supportList[coveredPos];
    }

    function payerRefs(bytes32 payerPos) external view returns (Ref[] memory) {
        return _st.payerRefs[payerPos];
    }

    function transfer(uint256 id) external view returns (Transfer memory) {
        return _st.transfers[id];
    }

    function transferCount() external view returns (uint256) {
        return _st.transfers.length;
    }

    function seriesHoldersOwed(bytes32 series) external view returns (uint256) {
        return _st.seriesHoldersOwed[series];
    }

    function seriesTransferIn(bytes32 series) external view returns (uint256) {
        return _st.seriesTransferIn[series];
    }

    function claims(bytes32 series, bytes32 claimant) external view returns (uint256) {
        return _st.claims[series][claimant];
    }

    // ============================================================= internal

    /// @dev D4 buckets 2 and 3: supporters of one kind, pro rata by value still unrepaid.
    function _repaySupports(bytes32 series, bytes32 pos, bool topUp, uint256 availUnits)
        private
        returns (uint256 used)
    {
        if (availUnits == 0) return 0;
        Support[] storage ss = _st.supportList[pos];
        uint256 n = ss.length;
        uint256[] memory rem = new uint256[](n);
        uint256 total;
        for (uint256 i; i < n; ++i) {
            if (ss[i].topUp == topUp) {
                rem[i] = ss[i].paidUsd - ss[i].repaidUsd;
                total += rem[i];
            }
        }
        if (total == 0) return 0;
        Member storage mem = _st.members[series];
        uint256 price = _st.refPrice[mem.commodity];
        uint256 one = ICommoditySeries(mem.service).seriesView(mem.year).one;
        uint256 payUsd = Math.min(Math.mulDiv(availUnits, price, one), total);
        uint256[] memory shares = ProRata.split(payUsd, rem, rem);
        uint256 last = n;
        for (uint256 i; i < n; ++i) {
            if (shares[i] == 0) continue;
            uint256 u = Math.min(Math.mulDiv(shares[i], one, price), availUnits - used);
            ss[i].repaidUsd += shares[i];
            last = i;
            if (u == 0) continue;
            used += u;
            PoolLedger.credit(_st, series, ss[i].supporter, u);
        }
        // A bucket only partly repaid keeps the rounding dust: nothing passes to
        // a later bucket while this one is still owed (D4).
        if (payUsd < total && used < availUnits && last < n) {
            PoolLedger.credit(_st, series, ss[last].supporter, availUnits - used);
            used = availUnits;
        }
    }

    function _member(bytes32 series) private view returns (Member storage m) {
        m = _st.members[series];
        if (!m.listed) revert UnknownMember(series);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    uint256[36] private __gap;
}
