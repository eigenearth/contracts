// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
// Adapted from EigenEarth clean-v4 (src/types/EigenTypes.sol), Saxon Nicholls.
pragma solidity 0.8.26;

/// @notice Physical classification of the land (orthogonal to the legal interest).
/// Append only: members are stored and emitted as uint8, so never reorder or
/// remove one (contracts/ENUM_COVERAGE.md). EigenCarbon's copy ends at
/// `EquatorialOcean`; the members after it were added for mine twins.
enum LandType {
    TropicalForest,
    TemperateForest,
    BorealForest,
    Grassland,
    HighIntensityFarming,
    LowIntensityFarming,
    Agroforestry,
    Mangrove,
    FreshwaterWetland,
    Desert,
    UrbanLand,
    HighLatitudeOcean,
    MidLatitudeOcean,
    EquatorialOcean,
    // ---- added 2 Nov 2026 for the explorer's mines (ENUM_COVERAGE.md §2.1)
    Shrubland, // shrubland and savanna (Bushveld, Great Dyke, Zacatecas)
    Tundra, // Arctic and alpine tundra (Greenland)
    BareLand, // bare rock, scree, ice and salt flats
    MinedLand // already disturbed: pits, dumps, tailings, plant (brownfield mines)

}

/// @notice The legal interest an EigenEarth NFT represents. A mine project is
/// usually `MineralRight` or `ProjectEnvelope`; its tenements are linked to it.
/// This is the broad legal category only. The exact tenure (a Queensland
/// "ML", a US lode claim, a Zambian large-scale mining licence) goes in
/// `Tenement.tenure`, a governance-listed code, so this enum stays short.
/// Append only (see LandType).
enum InterestType {
    Crown,
    Freehold,
    Leasehold,
    NativeTitle,
    Easement,
    CarbonRight,
    MineralRight,
    WaterRight,
    Licence,
    ProjectEnvelope,
    // ---- added 2 Nov 2026 (ENUM_COVERAGE.md §2.2)
    Concession, // civil-law mining concession, a registrable real right (Mexico, Peru, Chile)
    MiningClaim, // located, possessory claim on public land (US unpatented lode / placer claims, mill sites)
    // ---- added 4 Dec 2026 (D36, docs/TREASURY_NFT.md §6): the Treasury twin
    Treasury // RCH's Treasury: its own obligation to deliver gold, located at its registered office (no tenements)

}

/// @notice Lifecycle of an interest. `Retired` is terminal.
enum LandState {
    Draft,
    Submitted,
    Verified,
    Active,
    Disputed,
    Retired
}

struct LandUpdate {
    uint256 timestamp;
    string metadataCid;
    bool verified;
}

/// @notice The on-chain record of each EigenEarth NFT (a registered interest).
struct LandAsset {
    string title;
    string metadataCid; // off-chain metadata (JSON) CID/URI, used by tokenURI
    string geojsonCid; // raw GeoJSON geometry
    bytes32 geomKey; // canonical geometry id, shared by all interests over one footprint
    uint64 h3Index;
    uint256 plotArea; // m²
    LandType landType;
    InterestType interest;
    uint16 priority; // ranking vs competing interests (lower = more senior)
    LandState state; // set on-chain; ignored as input at mint
    bool soulbound; // ERC-5192
    uint16 version;
    uint16 jurisdiction; // ISO 3166-1 numeric (36 Australia, 288 Ghana); added for mine twins
    /// ISO 3166-2 subdivision as a left-aligned ASCII code, e.g. "AU-NSW",
    /// "AU-QLD", "US-AZ", "MX-ZAC"; 0 if national. Mining law is state law in
    /// Australia and partly in the US, so the country alone does not say which
    /// tenure rules apply. Appended last, so stored records keep their layout.
    bytes32 subdivision;
}

/// @notice A tenement or other interest linked to a mine NFT (licence number,
/// geometry and register reference), e.g. "M 77/1234" in WA.
/// @dev Stored in a dynamic array, so adding a field changes the element size.
/// `tenure` was added before EigenEarth was first deployed (2 Nov 2026); after
/// deployment, new per-tenement data must go in a separate mapping.
struct Tenement {
    bytes32 ref; // register id hash, e.g. keccak256("WA:M 77/1234")
    bytes32 geomKey; // its own geometry
    string uri; // register extract / GeoJSON CID
    bool active;
    /// Tenure type as "<ISO 3166-1 alpha-2 or 3166-2>:<register code>", left-aligned
    /// ASCII, e.g. "AU-QLD:EPM", "US:LODE", "ZM:LML", "PE:CM" (MineCodes.sol).
    /// 0 = not stated. A code, not an enum, because every jurisdiction has its own list.
    bytes32 tenure;
}
