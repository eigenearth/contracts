// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

/// What a service is (docs/SERVICES_CATALOGUE.md §2).
enum ServiceKind {
    Commodity, // metal delivery per metal (C1–C3)
    Lending, // stablecoin loans, revolving, stockpile, transit, trade finance … (F1–F11)
    Hedging, // hedging and FX through Eigen Markets (R1–R2)
    Cover, // mutual cover and bonds (R3–R4)
    Environment, // carbon, biodiversity, rehabilitation bonds, measurement (E1–E11)
    Data, // provenance and data services (P1–P3)
    Other
}

/// What the mine owes the service (catalogue §3.1).
enum ObligationKind {
    None, // fee-for-service or a record
    Metal, // asset = commodity ("gold"), unit = "ozt" / "lb" / "t"
    Cash, // asset = currency ("USDC", "AUDD"), unit = "minor"
    Credits, // asset = registry ("ACCU", "VCS"), unit = "tCO2e"
    Contingent // e.g. a Top-Up call, a bond, a guarantee-like cover

}

/// @title IEigenService
/// @notice Every service attached to an EigenEarth mine NFT (D19) implements
/// this. Ledgers are keyed by the NFT token ID. `exposure` is in one reference
/// unit (US$ × 1e18 at the service's reference price) so the Treasury, the
/// reconciliation and the cross-metal mutual pool can add services together.
interface IEigenService {
    /// Generic lifecycle events (catalogue §3.4). Each service adds its own detail.
    /// `seriesId` is the service's sub-ledger (e.g. keccak256("EEAU2028")), or 0.
    event ServiceAttached(uint256 indexed tokenId);
    event ServiceDetached(uint256 indexed tokenId);
    event ObligationSet(
        uint256 indexed tokenId, bytes32 indexed seriesId, uint256 amount, uint256 outstandingAfter, bytes32 ref
    );
    event Performed(
        uint256 indexed tokenId, bytes32 indexed seriesId, uint256 amount, uint256 outstandingAfter, bytes32 ref
    );
    event ShortfallRecorded(uint256 indexed tokenId, bytes32 indexed seriesId, uint256 amount, bytes32 ref);
    event DefaultRecorded(uint256 indexed tokenId, bytes32 indexed seriesId, uint8 reason, bytes32 ref);
    event Recovered(uint256 indexed tokenId, bytes32 indexed seriesId, uint256 amount, bytes32 ref);

    function serviceKind() external view returns (ServiceKind);
    function obligationKind() external view returns (ObligationKind);
    /// @return asset commodity, currency or registry code; unit the unit code; decimals of `obligationsOutstanding`
    function obligationAsset() external view returns (bytes32 asset, bytes32 unit, uint8 decimals);
    /// @notice What the mine still owes this service, in `obligationAsset` units.
    function obligationsOutstanding(uint256 tokenId) external view returns (uint256);
    /// @notice The same in the reference unit (US$ × 1e18).
    function exposure(uint256 tokenId) external view returns (uint256);
    function inDefault(uint256 tokenId) external view returns (bool);
    /// @dev Called only by the ServiceRegistry.
    function onAttach(uint256 tokenId) external;
    function onDetach(uint256 tokenId) external;
}

/// @notice Shared attested per-mine metrics (catalogue E6–E11): e.g. kg CO2e
/// per oz. A service publishes through the registry; any service reads.
interface IMetricReader {
    function metric(uint256 tokenId, bytes32 key)
        external
        view
        returns (uint256 value, bytes32 unit, address publisher, bytes32 docId, uint64 at);
}
