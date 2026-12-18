// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {HoldbackEscrow} from "../../HoldbackEscrow.sol";
import {ProRata} from "../../lib/ProRata.sol";
import {ICommoditySeries, Stage} from "./ICommoditySeries.sol";
import {PoolLedger} from "./PoolLedger.sol";
import {
    PoolState, PoolPos, Member, Support, Ref, Row, POOL_BPS, TOPUP_CAP_BPS, posKeyOf, usdOf
} from "./PoolTypes.sol";

interface ITreasurySettlement {
    function recordSettlement(
        bytes32 vintageId,
        uint256 holderDeficit,
        uint256 nonDefaultingOwed,
        uint256 defaultingOwed,
        bytes32 ref
    ) external;
}

/// @title PoolSettlement
/// @notice Settlement and Top-Ups of the MutualPool, linked library
/// (DELEGATECALL on the pool's storage). See MutualPool for the rules.
library PoolSettlement {
    enum Mode {
        Gold,
        Cash,
        Deduct
    }

    event PooledDraw(
        bytes32 indexed drawerPos,
        bytes32 indexed coveredPos,
        uint256 drawerUnits,
        uint256 grossUsd,
        uint256 netUsd,
        uint256 coveredUnits
    );
    event TopUpAssessed(bytes32 indexed payerPos, bytes32 indexed coveredPos, uint256 valueUsd);
    event TopUpDue(bytes32 indexed payerPos, uint256 units, uint256 valueUsd);
    event TopUpPaid(
        bytes32 indexed payerPos, uint256 units, bool cash, uint256 amount, bytes32 currency, bytes32 docId
    );
    event TopUpClosed(bytes32 indexed payerPos, uint256 unpaid, uint256 deducted, bool barred);
    event GroupSettled(
        bytes32 indexed group, uint16 indexed year, uint256 shortfallUsd, uint256 topUpUsd, uint256 uncoveredUsd
    );
    event TopUpsClosed(bytes32 indexed group, uint16 indexed year);

    error WrongStage(uint8 stage);
    error TooEarly(bytes32 seriesKey);
    error NoPrice(bytes32 commodity);
    error ExceedsDue(uint256 units, uint256 due);
    error Underpaid(uint256 paid, uint256 required);
    error NotFullyApplied(uint256 left);
    error UnknownMember(bytes32 seriesKey);

    // =========================================================== settlement

    function settle(PoolState storage st, bytes32 group, uint16 year, bytes32 ref) external {
        if (st.groupStage[group][year] != 0) revert WrongStage(st.groupStage[group][year]);
        bytes32[] memory ms = st.groupMembers[group][year];
        Row[] memory r = _book(st, ms, year);

        // 1. Own Holdback first, in the mine's own metal.
        uint256 shortfallUsd;
        for (uint256 i; i < r.length; ++i) {
            PoolPos storage pp = st.pp[r[i].pos];
            pp.series = r[i].series;
            pp.tokenId = r[i].id;
            if (r[i].shortfall == 0) continue;
            pp.shortfall = r[i].shortfall;
            shortfallUsd += usdOf(r[i].shortfall, r[i].price, r[i].one);
            uint256 own = Math.min(r[i].shortfall, r[i].bal);
            if (own > 0) {
                HoldbackEscrow(r[i].escrow).cancel(bytes32(r[i].id), own, "OWN_SHORTFALL");
                r[i].bal -= own;
                pp.ownCovered = own;
            }
            r[i].residual = r[i].shortfall - own;
        }
        // 2. Every other Holdback in the group, across metals, pro rata by value.
        _poolDraws(st, r, year, ref);
        // 3. Top-Ups across metals.
        uint256 topUpUsd = _assessTopUps(st, r);
        // 4. What is left is owed to holders.
        uint256 uncoveredUsd;
        for (uint256 i; i < r.length; ++i) {
            if (r[i].residual == 0) continue;
            st.pp[r[i].pos].holdersOwed = r[i].residual;
            st.seriesHoldersOwed[r[i].series] += r[i].residual;
            uncoveredUsd += usdOf(r[i].residual, r[i].price, r[i].one);
        }
        for (uint256 m; m < ms.length; ++m) {
            ICommoditySeries svc = ICommoditySeries(st.members[ms[m]].service);
            uint256[] memory ids = svc.minesOf(year);
            uint256[] memory sf = new uint256[](ids.length);
            for (uint256 k; k < ids.length; ++k) {
                sf[k] = st.pp[posKeyOf(ms[m], ids[k])].shortfall;
            }
            svc.poolSettle(year, ids, sf, ref);
        }
        st.groupStage[group][year] = 1;
        emit GroupSettled(group, year, shortfallUsd, topUpUsd, uncoveredUsd);
    }

    // ============================================================== Top-Ups

    function payTopUp(
        PoolState storage st,
        bytes32 series,
        uint256 tokenId,
        uint256 units,
        bool cash,
        uint256 amount,
        bytes32 currency,
        bytes32 docId
    ) external {
        Member storage mem = st.members[series];
        if (!mem.listed) revert UnknownMember(series);
        uint8 stage = st.groupStage[mem.group][mem.year];
        if (stage == 0) revert WrongStage(stage);
        bytes32 pos = posKeyOf(series, tokenId);
        PoolPos storage pp = st.pp[pos];
        uint256 due = pp.topUpDue - pp.topUpPaid - pp.topUpDeducted;
        if (units == 0 || units > due) revert ExceedsDue(units, due);
        ICommoditySeries svc = ICommoditySeries(mem.service);
        if (cash) {
            uint256 one = svc.seriesView(mem.year).one;
            uint256 required = Math.mulDiv(units, svc.fixingAt(currency, block.timestamp), one, Math.Rounding.Ceil);
            if (amount < required) revert Underpaid(amount, required);
        }
        uint256 left = _applyTopUp(st, series, pos, units, cash ? Mode.Cash : Mode.Gold, docId);
        if (left > st.payerRefs[pos].length) revert NotFullyApplied(left); // rounding dust only
        pp.topUpPaid += units;
        if (stage == 2 && pp.topUpPaid + pp.topUpDeducted == pp.topUpDue) svc.poolBar(tokenId, false);
        emit TopUpPaid(pos, units, cash, amount, currency, docId);
    }

    function closeTopUps(PoolState storage st, bytes32 group, uint16 year, bytes32 ref) external {
        if (st.groupStage[group][year] != 1) revert WrongStage(st.groupStage[group][year]);
        bytes32[] memory ms = st.groupMembers[group][year];
        for (uint256 m; m < ms.length; ++m) {
            ICommoditySeries.SeriesView memory sv = ICommoditySeries(st.members[ms[m]].service).seriesView(year);
            // D21(d): force majeure never delays the pool.
            if (block.timestamp <= sv.topUpDue) revert TooEarly(ms[m]);
        }
        for (uint256 m; m < ms.length; ++m) {
            _closeSeries(st, ms[m], year);
        }
        for (uint256 m; m < ms.length; ++m) {
            ICommoditySeries(st.members[ms[m]].service).poolStage(year, Stage.TopUpsClosed);
            _reportToTreasury(st, ms[m], year, ref);
        }
        st.groupStage[group][year] = 2;
        emit TopUpsClosed(group, year);
    }

    // ============================================================= internal

    function _book(PoolState storage st, bytes32[] memory ms, uint16 year) private view returns (Row[] memory r) {
        uint256 n;
        for (uint256 m; m < ms.length; ++m) {
            n += ICommoditySeries(st.members[ms[m]].service).minesOf(year).length;
        }
        r = new Row[](n);
        uint256 k;
        for (uint256 m; m < ms.length; ++m) {
            Member storage mem = st.members[ms[m]];
            ICommoditySeries svc = ICommoditySeries(mem.service);
            ICommoditySeries.SeriesView memory sv = svc.seriesView(year);
            if (sv.stage != Stage.Open) revert WrongStage(uint8(sv.stage));
            // D21(d): settle on time; ounces held up by force majeure are shortfall
            // like any other, and the mine's later metal comes in as recoveries.
            if (block.timestamp <= sv.makeWholeDue) revert TooEarly(ms[m]);
            uint256 price = st.refPrice[mem.commodity];
            if (price == 0) revert NoPrice(mem.commodity);
            uint256[] memory ids = svc.minesOf(year);
            for (uint256 i; i < ids.length; ++i) {
                (uint256 issued, uint256 sf, uint8 defaults,) = svc.positionBrief(year, ids[i]);
                Row memory row = r[k++];
                row.series = ms[m];
                row.pos = posKeyOf(ms[m], ids[i]);
                row.id = ids[i];
                row.price = price;
                row.one = sv.one;
                row.escrow = sv.escrow;
                row.issued = issued;
                row.shortfall = sf;
                row.bal = HoldbackEscrow(sv.escrow).holdbackOf(bytes32(ids[i])).balance;
                row.eligible = sf == 0 && defaults == 0 && issued > 0; // G13 default reading
            }
        }
    }

    /// @dev Step 2. Each drawer gives the same share θ of its Holdback, θ set
    /// so the net value (after cross-metal haircuts) meets the residual
    /// shortfall value, or θ = 1 if the pool is too small.
    function _poolDraws(PoolState storage st, Row[] memory r, uint16 year, bytes32 ref) private {
        uint256 n = r.length;
        uint256[] memory resUsd = new uint256[](n);
        uint256 demand;
        for (uint256 i; i < n; ++i) {
            resUsd[i] = usdOf(r[i].residual, r[i].price, r[i].one);
            demand += resUsd[i];
        }
        if (demand == 0) return;
        uint16 hc = st.haircutBps;
        uint256 capacity; // net value if every Holdback were drawn, × BPS
        for (uint256 d; d < n; ++d) {
            if (r[d].bal == 0) continue;
            uint256 hcSum;
            for (uint256 f; f < n; ++f) {
                if (resUsd[f] > 0 && r[f].series != r[d].series) hcSum += resUsd[f] * hc;
            }
            capacity += usdOf(r[d].bal, r[d].price, r[d].one) * (POOL_BPS - hcSum / demand);
        }
        capacity /= POOL_BPS;
        uint256[] memory grossUsd = new uint256[](n);
        uint256 totalGross;
        for (uint256 d; d < n; ++d) {
            if (r[d].bal == 0) continue;
            uint256 units = capacity <= demand ? r[d].bal : Math.mulDiv(r[d].bal, demand, capacity);
            grossUsd[d] = usdOf(units, r[d].price, r[d].one);
            totalGross += grossUsd[d];
        }
        if (totalGross == 0) return;
        uint256[] memory big = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            big[i] = totalGross;
        }
        uint256[][] memory cell = ProRata.matrix(grossUsd, ProRata.split(totalGross, resUsd, big));
        for (uint256 d; d < n; ++d) {
            if (grossUsd[d] == 0) continue;
            for (uint256 f; f < n; ++f) {
                if (cell[d][f] > 0 && r[f].residual > 0) _draw(st, r, d, f, cell[d][f], year, ref);
            }
        }
    }

    /// @dev Recovery repayment basis for a draw is its gross value (what the
    /// contributor gave up); owner may prefer net of the haircut.
    function _draw(
        PoolState storage st,
        Row[] memory r,
        uint256 d,
        uint256 f,
        uint256 cellUsd,
        uint16 year,
        bytes32 ref
    ) private {
        uint256 x = Math.min(Math.mulDiv(cellUsd, r[d].one, r[d].price), r[d].bal);
        if (x == 0) return;
        bool same = r[d].series == r[f].series;
        uint256 gross = usdOf(x, r[d].price, r[d].one);
        uint256 net = same ? gross : Math.mulDiv(gross, POOL_BPS - st.haircutBps, POOL_BPS);
        uint256 fUnits = same ? x : Math.mulDiv(net, r[f].one, r[f].price);
        fUnits = Math.min(fUnits, r[f].residual);
        if (fUnits == 0) return;
        r[d].bal -= x;
        r[f].residual -= fUnits;
        HoldbackEscrow(r[d].escrow).drawFor(bytes32(r[d].id), r[f].pos, x);
        st.pp[r[f].pos].pooledCovered += fUnits;
        if (!same) {
            // The contributing series' freed metal is earmarked for the swap.
            ICommoditySeries(st.members[r[d].series].service).poolAdjust(year, -int256(x), 0, ref);
            PoolLedger.newTransfer(st, r[d].series, r[f].series, r[f].pos, x, fUnits, net);
        }
        st.supportList[r[f].pos].push(
            Support({supporter: r[d].pos, topUp: false, assessedUsd: gross, paidUsd: gross, repaidUsd: 0})
        );
        emit PooledDraw(r[d].pos, r[f].pos, x, gross, net, fUnits);
    }

    /// @dev Step 3: Top-Ups by value, capped at 10% of own volume value.
    function _assessTopUps(PoolState storage st, Row[] memory r) private returns (uint256 totalUsd) {
        uint256 n = r.length;
        uint256[] memory resUsd = new uint256[](n);
        uint256[] memory w = new uint256[](n);
        uint256[] memory caps = new uint256[](n);
        uint256 demand;
        for (uint256 i; i < n; ++i) {
            resUsd[i] = usdOf(r[i].residual, r[i].price, r[i].one);
            demand += resUsd[i];
            if (r[i].eligible) {
                w[i] = usdOf(r[i].issued, r[i].price, r[i].one);
                caps[i] = Math.mulDiv(w[i], TOPUP_CAP_BPS, POOL_BPS);
            }
        }
        if (demand == 0) return 0;
        uint256[] memory dueUsd = ProRata.waterfill(demand, w, caps);
        for (uint256 i; i < n; ++i) {
            totalUsd += dueUsd[i];
        }
        if (totalUsd == 0) return 0;
        uint256[][] memory cell = ProRata.matrix(dueUsd, ProRata.split(totalUsd, resUsd, resUsd));
        for (uint256 e; e < n; ++e) {
            if (dueUsd[e] == 0) continue;
            // Rounds down, so the 10% cap holds in units too.
            uint256 units = Math.mulDiv(dueUsd[e], r[e].one, r[e].price);
            st.pp[r[e].pos].topUpDue = units;
            emit TopUpDue(r[e].pos, units, dueUsd[e]);
            for (uint256 f; f < n; ++f) {
                if (cell[e][f] == 0) continue;
                st.payerRefs[r[e].pos].push(Ref({covered: r[f].pos, idx: st.supportList[r[f].pos].length}));
                st.supportList[r[f].pos].push(
                    Support({supporter: r[e].pos, topUp: true, assessedUsd: cell[e][f], paidUsd: 0, repaidUsd: 0})
                );
                emit TopUpAssessed(r[e].pos, r[f].pos, cell[e][f]);
            }
        }
    }

    /// @dev Apply `units` of a payer's metal to the failed positions it was
    /// assessed for, in order. Returns units left unapplied.
    function _applyTopUp(
        PoolState storage st,
        bytes32 payerSeries,
        bytes32 payerPos,
        uint256 units,
        Mode mode,
        bytes32 ref
    ) private returns (uint256 left) {
        left = units;
        Member storage pm = st.members[payerSeries];
        uint256 pPrice = st.refPrice[pm.commodity];
        uint256 pOne = ICommoditySeries(pm.service).seriesView(pm.year).one;
        Ref[] storage refs = st.payerRefs[payerPos];
        for (uint256 i; i < refs.length && left > 0; ++i) {
            Support storage sp = st.supportList[refs[i].covered][refs[i].idx];
            PoolPos storage pf = st.pp[refs[i].covered];
            if (pf.holdersOwed == 0 || sp.paidUsd >= sp.assessedUsd) continue;
            Member storage fm = st.members[pf.series];
            bool same = pf.series == payerSeries;
            uint256 fPrice = st.refPrice[fm.commodity];
            uint256 fOne = same ? pOne : ICommoditySeries(fm.service).seriesView(fm.year).one;
            uint256 t = Math.min(left, Math.mulDiv(sp.assessedUsd - sp.paidUsd, pOne, pPrice));
            t = Math.min(t, same ? pf.holdersOwed : Math.mulDiv(pf.holdersOwed * fPrice, pOne, fOne * pPrice));
            if (t == 0) continue;
            uint256 val = usdOf(t, pPrice, pOne);
            uint256 fUnits = same ? t : Math.min(Math.mulDiv(val, fOne, fPrice), pf.holdersOwed);
            sp.paidUsd = Math.min(sp.paidUsd + val, sp.assessedUsd);
            left -= t;
            PoolLedger.coverHolders(st, refs[i].covered, pf, fUnits, 1);
            if (same) {
                if (mode == Mode.Gold) ICommoditySeries(fm.service).poolAdjust(fm.year, int256(fUnits), 0, ref);
                else if (mode == Mode.Cash) ICommoditySeries(fm.service).poolAdjust(fm.year, 0, int256(fUnits), ref);
                // Deduct: the cancelled Holdback tokens lower tokensOutstanding instead.
            } else {
                if (mode == Mode.Deduct) ICommoditySeries(pm.service).poolAdjust(pm.year, -int256(t), 0, ref);
                PoolLedger.newTransfer(st, payerSeries, pf.series, refs[i].covered, t, fUnits, val);
            }
        }
    }

    function _closeSeries(PoolState storage st, bytes32 series, uint16 year) private {
        ICommoditySeries svc = ICommoditySeries(st.members[series].service);
        address escrow = svc.seriesView(year).escrow;
        uint256[] memory ids = svc.minesOf(year);
        for (uint256 k; k < ids.length; ++k) {
            bytes32 pos = posKeyOf(series, ids[k]);
            PoolPos storage pp = st.pp[pos];
            uint256 unpaid = pp.topUpDue - pp.topUpPaid - pp.topUpDeducted;
            if (unpaid == 0) continue;
            uint256 bal = HoldbackEscrow(escrow).holdbackOf(bytes32(ids[k])).balance;
            uint256 used;
            if (bal > 0) {
                uint256 try_ = Math.min(unpaid, bal);
                used = try_ - _applyTopUp(st, series, pos, try_, Mode.Deduct, "TOPUP_DEDUCTION");
                if (used > 0) {
                    HoldbackEscrow(escrow).cancel(bytes32(ids[k]), used, "TOPUP_DEDUCTION");
                    pp.topUpDeducted += used;
                }
            }
            bool bar = unpaid > used && _stillOwed(st, pos);
            if (bar) svc.poolBar(ids[k], true);
            emit TopUpClosed(pos, unpaid, used, bar);
        }
    }

    function _stillOwed(PoolState storage st, bytes32 payerPos) private view returns (bool) {
        Ref[] storage refs = st.payerRefs[payerPos];
        for (uint256 i; i < refs.length; ++i) {
            if (st.pp[refs[i].covered].holdersOwed > 0) return true;
        }
        return false;
    }

    /// @dev Treasury application order (Treasury.sol): what holders are still
    /// owed, then what non-defaulting miners are owed (oz18 at reference price).
    function _reportToTreasury(PoolState storage st, bytes32 series, uint16 year, bytes32 ref) private {
        Member storage mem = st.members[series];
        ICommoditySeries svc = ICommoditySeries(mem.service);
        ICommoditySeries.SeriesView memory sv = svc.seriesView(year);
        if (st.treasury == address(0) || sv.treasuryVintageId == 0) return;
        uint256[] memory ids = svc.minesOf(year);
        uint256 owedUsd;
        for (uint256 k; k < ids.length; ++k) {
            Support[] storage ss = st.supportList[posKeyOf(series, ids[k])];
            for (uint256 i; i < ss.length; ++i) {
                owedUsd += ss[i].paidUsd - ss[i].repaidUsd;
            }
        }
        ITreasurySettlement(st.treasury).recordSettlement(
            sv.treasuryVintageId,
            Math.mulDiv(st.seriesHoldersOwed[series], 1e18, sv.one),
            Math.mulDiv(owedUsd, 1e18, st.refPrice[mem.commodity]),
            0,
            ref
        );
    }
}
