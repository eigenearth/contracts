// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

/// @title ProRata
/// @notice Exact pro rata splits in integer units. Every split sums exactly to
/// its total: amounts round down, then the leftover units (fewer than the
/// number of parts) go one each, in order, to parts with room. Used for pooled
/// Holdback draws, Top-Up shares and their attribution to failed mines.
library ProRata {
    error SumMismatch(uint256 rows, uint256 cols);

    /// @notice Split `total` pro rata to `weights`, never giving a part more
    /// than its `caps` entry (pass caps = weights to cap at the weight).
    /// @dev Requires total ≤ Σ caps and weights > 0 wherever caps > 0.
    function split(uint256 total, uint256[] memory weights, uint256[] memory caps)
        internal
        pure
        returns (uint256[] memory parts)
    {
        uint256 n = weights.length;
        parts = new uint256[](n);
        uint256 sumW;
        for (uint256 i; i < n; ++i) {
            sumW += weights[i];
        }
        if (sumW == 0 || total == 0) return parts;
        uint256 given;
        for (uint256 i; i < n; ++i) {
            uint256 p = Math.mulDiv(total, weights[i], sumW);
            if (p > caps[i]) p = caps[i];
            parts[i] = p;
            given += p;
        }
        // Hand out what rounding (or a cap) left, in order, to parts with room.
        for (uint256 i; given < total && i < n; ++i) {
            uint256 room = caps[i] - parts[i];
            if (room == 0) continue;
            uint256 add = Math.min(room, total - given);
            parts[i] += add;
            given += add;
        }
    }

    /// @notice Water-fill: split `total` pro rata to `weights`, each part capped
    /// at its `caps` entry, re-spreading what a capped part cannot take over the
    /// parts still below their cap (Top-Up re-spread, DL 5.1–5.2). The result
    /// sums to min(total, Σ caps).
    function waterfill(uint256 total, uint256[] memory weights, uint256[] memory caps)
        internal
        pure
        returns (uint256[] memory parts)
    {
        uint256 n = weights.length;
        parts = new uint256[](n);
        bool[] memory full = new bool[](n);
        uint256 sumCaps;
        for (uint256 i; i < n; ++i) {
            sumCaps += caps[i];
            if (caps[i] == 0 || weights[i] == 0) full[i] = true;
        }
        uint256 remaining = Math.min(total, sumCaps);
        for (uint256 round; round <= n && remaining > 0; ++round) {
            uint256 sumW;
            for (uint256 i; i < n; ++i) {
                if (!full[i]) sumW += weights[i];
            }
            if (sumW == 0) break;
            bool capped;
            uint256 snapshot = remaining;
            for (uint256 i; i < n; ++i) {
                if (full[i]) continue;
                uint256 room = caps[i] - parts[i];
                if (Math.mulDiv(snapshot, weights[i], sumW) >= room) {
                    parts[i] = caps[i];
                    remaining -= room;
                    full[i] = true;
                    capped = true;
                }
            }
            if (capped) continue;
            uint256 given;
            for (uint256 i; i < n; ++i) {
                if (full[i]) continue;
                uint256 share = Math.mulDiv(remaining, weights[i], sumW);
                parts[i] += share;
                given += share;
            }
            remaining -= given;
            for (uint256 i; remaining > 0 && i < n; ++i) {
                if (!full[i] && parts[i] < caps[i]) {
                    ++parts[i];
                    --remaining;
                }
            }
            break;
        }
    }

    /// @notice Attribute row totals to column totals pro rata (Σ rows == Σ cols):
    /// cell[i][j] ≈ rows[i] × cols[j] / Σ, with both margins exact.
    function matrix(uint256[] memory rows, uint256[] memory cols) internal pure returns (uint256[][] memory cell) {
        uint256 nr = rows.length;
        uint256 nc = cols.length;
        uint256 sum;
        uint256 sumC;
        for (uint256 i; i < nr; ++i) {
            sum += rows[i];
        }
        for (uint256 j; j < nc; ++j) {
            sumC += cols[j];
        }
        if (sum != sumC) revert SumMismatch(sum, sumC);
        cell = new uint256[][](nr);
        uint256[] memory rowLeft = new uint256[](nr);
        uint256[] memory colLeft = new uint256[](nc);
        for (uint256 j; j < nc; ++j) {
            colLeft[j] = cols[j];
        }
        for (uint256 i; i < nr; ++i) {
            cell[i] = new uint256[](nc);
            uint256 given;
            for (uint256 j; j < nc && sum > 0; ++j) {
                uint256 v = Math.mulDiv(rows[i], cols[j], sum);
                cell[i][j] = v;
                colLeft[j] -= v;
                given += v;
            }
            rowLeft[i] = rows[i] - given;
        }
        // Rounding leftovers: a transport fill, always feasible because the
        // remaining row and column totals are equal.
        uint256 j2;
        for (uint256 i; i < nr; ++i) {
            while (rowLeft[i] > 0) {
                while (colLeft[j2] == 0) {
                    ++j2;
                }
                uint256 add = Math.min(rowLeft[i], colLeft[j2]);
                cell[i][j2] += add;
                rowLeft[i] -= add;
                colLeft[j2] -= add;
            }
        }
    }
}
