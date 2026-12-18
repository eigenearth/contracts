// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {PoolState, PoolPos, Transfer} from "./PoolTypes.sol";

/// @title PoolLedger
/// @notice Small shared ledger steps of the MutualPool (internal, inlined).
library PoolLedger {
    event HoldersCovered(bytes32 indexed pos, uint256 units, uint256 holdersOwedAfter, uint8 source);
    event ClaimCredited(bytes32 indexed seriesKey, bytes32 indexed claimant, uint256 units, uint256 claimAfter);
    event TransferCreated(
        uint256 indexed id,
        bytes32 indexed fromSeries,
        bytes32 indexed toSeries,
        bytes32 coveredPos,
        uint256 fromUnits,
        uint256 toUnits,
        uint256 valueUsd
    );

    /// @dev source: 1 Top-Up, 2 reserve, 3 recovery.
    function coverHolders(PoolState storage st, bytes32 pos, PoolPos storage pp, uint256 units, uint8 source)
        internal
    {
        pp.holdersOwed -= units;
        st.seriesHoldersOwed[pp.series] -= units;
        emit HoldersCovered(pos, units, pp.holdersOwed, source);
    }

    function credit(PoolState storage st, bytes32 series, bytes32 claimant, uint256 units) internal {
        uint256 after_ = st.claims[series][claimant] += units;
        emit ClaimCredited(series, claimant, units, after_);
    }

    /// @dev Record an inter-series transfer obligation: `fromUnits` of the
    /// contributing series' metal owed as `toUnits` of the short series' metal.
    function newTransfer(
        PoolState storage st,
        bytes32 from,
        bytes32 to,
        bytes32 covered,
        uint256 fromUnits,
        uint256 toUnits,
        uint256 usd
    ) internal {
        st.transfers.push(
            Transfer({
                fromSeries: from,
                toSeries: to,
                coveredPos: covered,
                fromUnits: fromUnits,
                toUnits: toUnits,
                valueUsd: usd,
                settled: false
            })
        );
        st.pp[covered].transferIn += toUnits;
        st.seriesTransferIn[to] += toUnits;
        emit TransferCreated(st.transfers.length - 1, from, to, covered, fromUnits, toUnits, usd);
    }
}
