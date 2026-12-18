// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {EigenEarth} from "../src/earth/EigenEarth.sol";
import {LandAsset, LandType, InterestType, Tenement} from "../src/earth/EigenTypes.sol";
import {MineCodes as C} from "../src/earth/MineCodes.sol";
import {DeliveryAgreementRegistry} from "../src/DeliveryAgreementRegistry.sol";

/// @notice contracts/ENUM_COVERAGE.md: every mine on the EigenEarth explorer
/// can be registered without hitting an enum, type or unit limit. The nine
/// fictional demo mines and their 15 tenements are copied from
/// demo/data/globe_bundle.json (2026-10-31); the reference twins stand for the
/// real public-reference mines by country, metal and tenure, without naming
/// them (no relationship exists with any of them).
contract ExplorerCoverageTest is Test {
    EigenEarth internal earth;
    DeliveryAgreementRegistry internal agreements;
    uint16 internal constant Y = 2028;
    bytes32 internal constant DOC = keccak256("signed letter");

    // ISO 3166-1 numeric codes of every country on the explorer.
    uint16 internal constant AU = 36;
    uint16 internal constant GH = 288;
    uint16 internal constant ZM = 894;
    uint16 internal constant US = 840;
    uint16 internal constant PE = 604;
    uint16 internal constant ZA = 710;
    uint16 internal constant GL = 304;
    uint16 internal constant MX = 484;
    uint16 internal constant ZW = 716;
    uint16 internal constant CD = 180; // Copperbelt view spans the DRC border

    function setUp() public {
        earth = EigenEarth(
            address(
                new ERC1967Proxy(
                    address(new EigenEarth()),
                    abi.encodeCall(EigenEarth.initialize, ("EigenEarth", "EARTH", address(this)))
                )
            )
        );
        agreements = DeliveryAgreementRegistry(
            address(
                new ERC1967Proxy(
                    address(new DeliveryAgreementRegistry()),
                    abi.encodeCall(DeliveryAgreementRegistry.initialize, (address(this)))
                )
            )
        );
        agreements.grantRole(agreements.AGREEMENT_ADMIN_ROLE(), address(this));
        agreements.grantRole(agreements.FORECAST_ROLE(), address(this));
        agreements.grantRole(agreements.DELIVERY_RECORDER_ROLE(), address(this));
    }

    // ------------------------------------------------------------- helpers

    function _mint(string memory title, uint16 country, bytes32 subdivision, LandType land, InterestType interest)
        internal
        returns (uint256 id)
    {
        LandAsset memory a;
        a.title = title;
        a.geomKey = keccak256(bytes(title));
        a.landType = land;
        a.interest = interest;
        a.jurisdiction = country;
        a.subdivision = subdivision;
        id = earth.mint(makeAddr(title), a);
        earth.setLandVerified(id, true);
    }

    function _link(uint256 id, string memory ref, bytes32 tenure) internal {
        earth.linkTenement(id, keccak256(bytes(ref)), keccak256(bytes(ref)), tenure, "ipfs://extract");
    }

    /// Fixed quantity per vintage, in whole units (oz or lb), forecast in whole units.
    function _fixed(uint256 id, bytes32 commodity, uint256 qty, uint256 forecast) internal returns (bytes32 aid) {
        aid = keccak256(abi.encode(id, commodity));
        DeliveryAgreementRegistry.Agreement memory a;
        a.kind = DeliveryAgreementRegistry.Kind.FixedOunces;
        a.mineId = bytes32(id);
        a.commodity = commodity;
        a.firstVintage = Y;
        a.lastVintage = Y;
        a.fixedPerVintage = qty * 1e18;
        a.documentHash = DOC;
        agreements.registerAgreement(aid, a);
        agreements.setVintageObligation(aid, Y, forecast * 1e18, "FY2028 forecast");
    }

    function _royalty(uint256 id, bytes32 commodity, uint32 bps, uint16 last, uint256 forecast18)
        internal
        returns (bytes32 aid)
    {
        aid = keccak256(abi.encode(id, commodity));
        DeliveryAgreementRegistry.Agreement memory a;
        a.kind = DeliveryAgreementRegistry.Kind.RoyaltyInKind;
        a.mineId = bytes32(id);
        a.commodity = commodity;
        a.firstVintage = Y;
        a.lastVintage = last;
        a.royaltyBps = bps;
        a.documentHash = DOC;
        agreements.registerAgreement(aid, a);
        agreements.setVintageObligation(aid, Y, forecast18, "P90");
    }

    // ----------------------------------------------- fictional demo mines

    /// All nine fictional mines and all 15 fictional tenements register, with
    /// their country, ISO 3166-2 subdivision and tenure type.
    function test_EveryFictionalMineAndTenementRegisters() public {
        uint256 iw = _mint("ironwattle-hill", AU, "AU-NSW", LandType.Grassland, InterestType.ProjectEnvelope);
        _link(iw, "FX-ML 0001", C.AU_NSW_ML);
        _link(iw, "FX-EL 0002", C.AU_NSW_EL);
        _link(iw, "FX-MPL 0003", C.AU_NSW_MPL);
        uint256 bg = _mint("box-gum-flat", AU, "AU-NSW", LandType.Grassland, InterestType.ProjectEnvelope);
        _link(bg, "FX-ML 0011", C.AU_NSW_ML);
        uint256 qb = _mint("quartzbell-creek", AU, "AU-NSW", LandType.Grassland, InterestType.ProjectEnvelope);
        _link(qb, "FX-ML 0021", C.AU_NSW_ML);
        _link(qb, "FX-EL 0022", C.AU_NSW_EL);
        uint256 sr = _mint("sunbird-ridge", GH, "GH-WP", LandType.TropicalForest, InterestType.ProjectEnvelope);
        _link(sr, "FX-GML 0031", C.GH_ML);
        _link(sr, "FX-GPL 0032", C.GH_PL);
        uint256 hc = _mint("hornbill-creek", GH, "GH-AH", LandType.TropicalForest, InterestType.ProjectEnvelope);
        _link(hc, "FX-GML 0041", C.GH_ML);
        uint256 mc = _mint("mesa-colibri", MX, "MX-ZAC", LandType.Shrubland, InterestType.ProjectEnvelope);
        _link(mc, "FX-CM 0061", C.MX_CM);
        _link(mc, "FX-CM 0062", C.MX_CM);
        uint256 sb = _mint("secretarybird", ZA, "ZA-NW", LandType.Shrubland, InterestType.ProjectEnvelope);
        _link(sb, "FX-MR 0071", C.ZA_MR);
        uint256 pd = _mint("pangolin-dyke", ZW, "ZW-MI", LandType.Shrubland, InterestType.ProjectEnvelope);
        _link(pd, "FX-SG 0081", C.ZW_SG);
        uint256 sa = _mint("sable-antelope", ZM, "ZM-06", LandType.TropicalForest, InterestType.ProjectEnvelope);
        _link(sa, "FX-LML 0091", C.ZM_LML);
        _link(sa, "FX-LEL 0092", C.ZM_LEL);

        assertEq(earth.nextTokenId() - 1, 9);
        uint256 tenements;
        for (uint256 id = 1; id <= 9; ++id) {
            tenements += earth.tenementsOf(id).length;
            assertTrue(earth.isVerified(id));
        }
        assertEq(tenements, 15);
        LandAsset memory m = earth.getLandAsset(mc);
        assertEq(m.jurisdiction, MX);
        assertEq(m.subdivision, bytes32("MX-ZAC"));
        assertEq(uint8(m.landType), uint8(LandType.Shrubland));
        Tenement[] memory t = earth.tenementsOf(iw);
        assertEq(t[2].tenure, bytes32("AU-NSW:MPL"));
        assertEq(earth.tenementsOf(sa)[0].tenure, bytes32("ZM:LML"));
    }

    /// Every fictional mine's agreement registers in its own metal and unit,
    /// and its tokens (to miner + Holdback, from the bundle) fit under the cap.
    function test_EveryFictionalAgreementFitsTheIssuanceCap() public {
        // contracted (whole units) and FY2028 forecast production, from the bundle
        bytes32[8] memory metal = [C.GOLD, C.GOLD, C.GOLD, C.GOLD, C.GOLD, C.SILVER, C.PLATINUM, C.PALLADIUM];
        uint256[8] memory qty = [uint256(10_000), 6_000, 8_000, 12_000, 7_000, 500_000, 30_000, 20_000];
        uint256[8] memory forecast = [uint256(62_000), 18_000, 30_000, 85_000, 40_000, 7_400_000, 140_000, 100_000];
        for (uint256 i; i < 8; ++i) {
            uint256 id = _mint(vm.toString(i), AU, 0, LandType.Grassland, InterestType.ProjectEnvelope);
            bytes32 aid = _fixed(id, metal[i], qty[i], forecast[i]);
            assertEq(agreements.issuanceCap(aid, Y), qty[i] * 1e18);
            assertEq(agreements.agreementOf(bytes32(id), metal[i]), aid);
        }

        // Sable Antelope (copper, lb): 3% royalty in kind on Grade 1 cathode,
        // vintages 2028–2037, sized from P90 = 23,500 t × 2,204.62262 lb/t.
        uint256 id9 = _mint("sable-antelope", ZM, "ZM-06", LandType.TropicalForest, InterestType.ProjectEnvelope);
        uint256 p90Lb18 = 23_500 * 220_462_262e13; // 51,808,631.57 lb
        bytes32 cu = _royalty(id9, C.COPPER, 300, 2037, p90Lb18);
        uint256 cap = agreements.issuanceCap(cu, Y);
        assertEq(cap, 1_554_258_9471e14); // 1,554,258.9471 lb, exact
        // The bundle issues floor(.. to 10 lb) = 1,554,250 lb (1,398,825 to the miner + 155,425 Holdback).
        assertLe((1_398_825 + 155_425) * 1e18, cap);
        // ENUM_COVERAGE.md §3: the registry's obligation keeps the unrounded
        // figure, so its shortfall view differs from the service's by 8.9471 lb.
        agreements.recordDelivery(cu, Y, 1_554_250e18, "warrants");
        assertEq(agreements.shortfall(cu, Y), 8_9471e14);
    }

    // ------------------------------------------- by-products (D19, one NFT)

    /// A PGM mine owes platinum and palladium; a copper-gold mine owes gold and
    /// copper. One NFT, one agreement per commodity, units per commodity.
    function test_ByProductsAreSeparateCommoditiesOnOneNft() public {
        uint256 pgm = _mint("pgm-reference", ZA, "ZA-LP", LandType.Shrubland, InterestType.MineralRight);
        bytes32 pt = _fixed(pgm, C.PLATINUM, 30_000, 140_000);
        bytes32 pd = _royalty(pgm, C.PALLADIUM, 1_000, Y, 65_000e18); // royalty in kind on palladium
        assertTrue(pt != pd);
        assertEq(agreements.agreementOf(bytes32(pgm), C.PLATINUM), pt);
        assertEq(agreements.agreementOf(bytes32(pgm), C.PALLADIUM), pd);
        assertEq(agreements.issuanceCap(pd, Y), 6_500e18);

        uint256 cuAu = _mint("copper-gold-reference", AU, "AU-NSW", LandType.MinedLand, InterestType.Leasehold);
        _fixed(cuAu, C.GOLD, 50_000, 385_000);
        _royalty(cuAu, C.COPPER, 200, 2030, 82_000 * 220_462_262e13); // 82 kt cathode in lb
        assertTrue(agreements.agreementOf(bytes32(cuAu), C.GOLD) != agreements.agreementOf(bytes32(cuAu), C.COPPER));
        // Rhodium has no D18 service yet, but nothing stops one: the code is just bytes32.
        _fixed(pgm, C.RHODIUM, 1_000, 20_000);
    }

    // ------------------------------------------ public reference twins

    /// One twin per explorer country and tenure family, including the new
    /// LandType and InterestType members and the district libraries'
    /// tenure codes (Queensland EPM/MDL/ML/MC; US lode, placer, mill and
    /// tunnel sites and patented claims).
    function test_EveryExplorerCountryAndTenureFamily() public {
        uint256 gl = _mint("greenland-pd", GL, 0, LandType.Tundra, InterestType.Licence);
        _link(gl, "GL exploration", C.GL_EXPLORATION);
        _link(gl, "GL exploitation", C.GL_EXPLOITATION);
        uint256 pe = _mint("peru-cu", PE, "PE-APU", LandType.Grassland, InterestType.Concession);
        _link(pe, "PE concession", C.PE_CM);
        _link(pe, "PE beneficio", C.PE_CB);
        uint256 az = _mint("arizona-cu", US, "US-AZ", LandType.Desert, InterestType.MiningClaim);
        _link(az, "lode", C.US_LODE);
        _link(az, "placer", C.US_PLACER);
        _link(az, "mill", C.US_MILLSITE);
        _link(az, "tunnel", C.US_TUNNELSITE);
        _link(az, "patented", C.US_PATENTED);
        _link(az, "state lease", C.US_AZ_STATE_LEASE);
        uint256 qld = _mint("mount-isa-cu", AU, "AU-QLD", LandType.BareLand, InterestType.ProjectEnvelope);
        _link(qld, "EPM", C.AU_QLD_EPM);
        _link(qld, "MDL", C.AU_QLD_MDL);
        _link(qld, "ML", C.AU_QLD_ML);
        _link(qld, "MC", C.AU_QLD_MC);
        uint256 cd = _mint("copperbelt-drc", CD, "CD-LU", LandType.TropicalForest, InterestType.Licence);
        _link(cd, "PE", C.CD_PE);
        uint256 mx = _mint("mexico-ag", MX, "MX-ZAC", LandType.Shrubland, InterestType.Concession);
        _link(mx, "concession", C.MX_CM);
        uint256 zw = _mint("zimbabwe-pt", ZW, "ZW-MW", LandType.Shrubland, InterestType.Licence);
        _link(zw, "special grant", C.ZW_SG);
        uint256 gh = _mint("ghana-au", GH, "GH-BO", LandType.TropicalForest, InterestType.Leasehold);
        _link(gh, "lease", C.GH_ML);
        uint256 zm = _mint("zambia-cu", ZM, "ZM-08", LandType.TropicalForest, InterestType.Licence);
        _link(zm, "LML", C.ZM_LML);
        uint256 za = _mint("bushveld-pt", ZA, "ZA-NW", LandType.MinedLand, InterestType.MineralRight);
        _link(za, "mining right", C.ZA_MR);

        assertEq(earth.getLandAsset(gl).jurisdiction, GL);
        assertEq(uint8(earth.getLandAsset(gl).landType), uint8(LandType.Tundra));
        assertEq(uint8(earth.getLandAsset(az).interest), uint8(InterestType.MiningClaim));
        assertEq(uint8(earth.getLandAsset(pe).interest), uint8(InterestType.Concession));
        assertEq(earth.tenementsOf(az).length, 6);
        assertEq(earth.tenementsOf(qld)[1].tenure, bytes32("AU-QLD:MDL"));
        // The largest ISO 3166-1 numeric code (894, Zambia) fits uint16 with room to spare.
        assertEq(earth.getLandAsset(zm).jurisdiction, 894);
    }

    /// Append-only: the original members keep their numbers (ABI and stored
    /// values), and the new ones follow them.
    function test_EnumAppendsKeepExistingValues() public pure {
        assertEq(uint8(LandType.EquatorialOcean), 13);
        assertEq(uint8(LandType.Shrubland), 14);
        assertEq(uint8(LandType.MinedLand), 17);
        assertEq(uint8(InterestType.ProjectEnvelope), 9);
        assertEq(uint8(InterestType.Concession), 10);
        assertEq(uint8(InterestType.MiningClaim), 11);
    }
}
