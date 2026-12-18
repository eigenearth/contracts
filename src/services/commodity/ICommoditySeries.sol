// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

/// Settlement stage of a series (a commodity × vintage). Earlier phases
/// (Open → Grace → make-whole window) follow from the clock; see `phase()`.
enum Stage {
    Open,
    Settled, // shortfalls fixed, Holdbacks applied, Top-Ups assessed, conversion open
    TopUpsClosed, // unpaid Top-Ups deducted; recoveries continue
    Closed // G21: recoveries ended

}

/// @notice What the MutualPool reads from, and does to, a commodity series.
interface ICommoditySeries {
    struct SeriesView {
        address token;
        address escrow;
        uint256 one; // one whole unit (1 ozt, 1 lb) in token base units
        uint64 makeWholeDue;
        uint64 topUpDue;
        uint16 maxFmDays;
        Stage stage;
        bytes32 seriesId;
        bytes32 treasuryVintageId;
    }

    function commodity() external view returns (bytes32);
    function seriesView(uint16 year) external view returns (SeriesView memory);
    function minesOf(uint16 year) external view returns (uint256[] memory);
    /// @return issued tokens issued for the mine; shortfall still owed; defaults bitmask; wallet
    function positionBrief(uint16 year, uint256 tokenId)
        external
        view
        returns (uint256 issued, uint256 shortfall, uint8 defaults, address wallet);
    function fixingAt(bytes32 currency, uint256 timestamp) external view returns (uint256);

    // MutualPool hooks (POOL_ROLE)
    function poolSettle(uint16 year, uint256[] calldata tokenIds, uint256[] calldata shortfalls, bytes32 ref)
        external;
    function poolAdjust(uint16 year, int256 holderGoldDelta, int256 cashPendingDelta, bytes32 ref) external;
    function poolPay(uint16 year, address to, uint256 units, bytes32 ref) external;
    function poolStage(uint16 year, Stage stage) external;
    function poolBar(uint256 tokenId, bool barred) external;
    function poolRecovered(uint16 year, uint256 tokenId, uint256 units, bytes32 ref) external;
}

/// @notice What a commodity series reads from the MutualPool.
interface IMutualPoolView {
    /// @notice Top-Up still due from the mine in its own units (zero once closed).
    function topUpOutstanding(address service, uint16 year, uint256 tokenId) external view returns (uint256);
}
