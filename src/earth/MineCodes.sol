// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

/// @title MineCodes
/// @notice The shared bytes32 codes the contracts use instead of long enums:
/// commodities, units, resource reporting codes, document types and tenure
/// types. Each is left-aligned ASCII (Solidity `bytes32("...")`), so it reads
/// back as text in any block explorer. Contracts accept any non-zero code; this
/// library is the list we have agreed so far, so scripts, the portal and the
/// demo data spell them the same way. Adding a code needs no upgrade.
/// See contracts/ENUM_COVERAGE.md for where each comes from.
///
/// the commodity codes keep the spelling the deploy scripts already
/// use ("gold", "copper"). D18 token names use ISO-style codes (XAU, XCU);
/// switching the on-chain commodity code to "XAU" would change every
/// `seriesId = keccak256(commodity, year)`, so do it only at a redeployment.
library MineCodes {
    // ------------------------------------------------------------ commodities
    // The five D18 metals (ISO 4217 / market code in the comment).
    bytes32 internal constant GOLD = "gold"; // XAU
    bytes32 internal constant SILVER = "silver"; // XAG
    bytes32 internal constant PLATINUM = "platinum"; // XPT
    bytes32 internal constant PALLADIUM = "palladium"; // XPD
    bytes32 internal constant COPPER = "copper"; // XCU (market convention, not ISO 4217)
    // By-products shown on the explorer's reference mines (no service yet).
    bytes32 internal constant RHODIUM = "rhodium"; // XRH (market convention)
    bytes32 internal constant NICKEL = "nickel";
    bytes32 internal constant COBALT = "cobalt";
    bytes32 internal constant MOLYBDENUM = "molybdenum";
    bytes32 internal constant LEAD = "lead";
    bytes32 internal constant ZINC = "zinc";
    bytes32 internal constant CHROME = "chrome";

    // ------------------------------------------------------------------ units
    bytes32 internal constant TROY_OUNCE = "ozt"; // gold, silver, platinum, palladium (COMEX/NYMEX)
    bytes32 internal constant POUND = "lb"; // copper (COMEX HG, D18)
    bytes32 internal constant TONNE = "t"; // metric tonne (cathode tonnage, LME)
    bytes32 internal constant DRY_METRIC_TONNE = "dmt"; // concentrate (wet weight less moisture)
    bytes32 internal constant KILOGRAM = "kg";
    bytes32 internal constant GRAM = "g"; // e.g. gram-denominated vault tokens

    // ------------------------------------------ resource reporting codes
    // CRIRSCO family and the US rule. A report's code is the prefix of its
    // DocumentRegistry docType (below).
    bytes32 internal constant JORC = "JORC2012"; // Australasia
    bytes32 internal constant NI_43_101 = "NI43-101"; // Canada (with CIM Definition Standards)
    bytes32 internal constant SK_1300 = "SK1300"; // US SEC Regulation S-K subpart 1300
    bytes32 internal constant SAMREC = "SAMREC2016"; // South Africa (also used in Zimbabwe)
    bytes32 internal constant PERC = "PERC2021"; // Europe and UK (also used for Greenland projects)
    bytes32 internal constant CRIRSCO = "CRIRSCO-IRT"; // the International Reporting Template (edition in the report)

    // ------------------------------------------------- document types
    // DocumentRegistry.Document.docType. Matches demo/data/globe_bundle.json.
    bytes32 internal constant DOC_JORC_RESOURCE = "JORC_RESOURCE";
    bytes32 internal constant DOC_JORC_RESERVE = "JORC_RESERVE";
    bytes32 internal constant DOC_NI43101_RESOURCE = "NI43101_RESOURCE";
    bytes32 internal constant DOC_NI43101_RESERVE = "NI43101_RESERVE";
    bytes32 internal constant DOC_SK1300_RESOURCE = "SK1300_RESOURCE";
    bytes32 internal constant DOC_SK1300_RESERVE = "SK1300_RESERVE";
    bytes32 internal constant DOC_SAMREC_RESOURCE = "SAMREC_RESOURCE";
    bytes32 internal constant DOC_SAMREC_RESERVE = "SAMREC_RESERVE";
    bytes32 internal constant DOC_PERC_RESOURCE = "PERC_RESOURCE";
    bytes32 internal constant DOC_PERC_RESERVE = "PERC_RESERVE";
    bytes32 internal constant DOC_TENEMENT_STATUS = "TENEMENT_STATUS";
    bytes32 internal constant DOC_IE_REVIEW = "IE_REVIEW"; // independent engineer
    bytes32 internal constant DOC_DEAL = "DEAL_DOC"; // signed delivery letter or agreement
    bytes32 internal constant DOC_SCHEDULE = "EG_SCHEDULE"; // delivery schedule
    bytes32 internal constant DOC_REFINER_OUTTURN = "REFINER_OUTTURN"; // gold, silver, PGMs
    bytes32 internal constant DOC_WAREHOUSE_WARRANT = "WAREHOUSE_WARRANT"; // copper cathode on warrant
    bytes32 internal constant DOC_LEGAL_OPINION = "LEGAL_OPINION";

    // ----------------------------------------------------------- tenure types
    // Tenement.tenure: "<ISO 3166-1 alpha-2 or ISO 3166-2>:<register code>".
    // Those below are the ones the explorer shows or will show; others follow
    // the same pattern without an upgrade.
    // Australia (state law)
    bytes32 internal constant AU_NSW_ML = "AU-NSW:ML"; // mining lease
    bytes32 internal constant AU_NSW_EL = "AU-NSW:EL"; // exploration licence
    bytes32 internal constant AU_NSW_MPL = "AU-NSW:MPL"; // mining purposes lease (haul roads, plant)
    bytes32 internal constant AU_QLD_EPM = "AU-QLD:EPM"; // exploration permit (minerals)
    bytes32 internal constant AU_QLD_MDL = "AU-QLD:MDL"; // mineral development licence
    bytes32 internal constant AU_QLD_ML = "AU-QLD:ML"; // mining lease
    bytes32 internal constant AU_QLD_MC = "AU-QLD:MC"; // mining claim
    bytes32 internal constant AU_WA_M = "AU-WA:M"; // mining lease
    bytes32 internal constant AU_WA_E = "AU-WA:E"; // exploration licence
    // United States (federal claims under the Mining Law of 1872; state leases)
    bytes32 internal constant US_LODE = "US:LODE"; // unpatented lode claim
    bytes32 internal constant US_PLACER = "US:PLACER"; // unpatented placer claim
    bytes32 internal constant US_MILLSITE = "US:MILLSITE"; // mill site
    bytes32 internal constant US_TUNNELSITE = "US:TUNNELSITE"; // tunnel site
    bytes32 internal constant US_PATENTED = "US:PATENTED"; // patented claim (fee simple)
    bytes32 internal constant US_FED_LEASE = "US:FEDLEASE"; // federal hardrock lease (acquired lands)
    bytes32 internal constant US_AZ_STATE_LEASE = "US-AZ:MINLEASE"; // Arizona State Land Dept mineral lease
    // Ghana (Minerals and Mining Act 2006)
    bytes32 internal constant GH_ML = "GH:ML"; // mining lease
    bytes32 internal constant GH_PL = "GH:PL"; // prospecting licence
    bytes32 internal constant GH_RL = "GH:RL"; // reconnaissance licence
    // Zambia (Mines and Minerals Development Act 2015)
    bytes32 internal constant ZM_LML = "ZM:LML"; // large-scale mining licence
    bytes32 internal constant ZM_LEL = "ZM:LEL"; // large-scale exploration licence
    // Democratic Republic of the Congo (Copperbelt; Mining Code 2018)
    bytes32 internal constant CD_PE = "CD:PE"; // permis d'exploitation
    bytes32 internal constant CD_PR = "CD:PR"; // permis de recherches
    // South Africa (MPRDA)
    bytes32 internal constant ZA_MR = "ZA:MR"; // mining right
    bytes32 internal constant ZA_PR = "ZA:PR"; // prospecting right
    // Zimbabwe (Mines and Minerals Act)
    bytes32 internal constant ZW_SG = "ZW:SG"; // special grant
    bytes32 internal constant ZW_ML = "ZW:ML"; // mining lease
    bytes32 internal constant ZW_EPO = "ZW:EPO"; // exclusive prospecting order
    // Mexico (Ley Minera; one concession type since the 2023 reform)
    bytes32 internal constant MX_CM = "MX:CM"; // concesión minera
    // Peru (Ley General de Minería)
    bytes32 internal constant PE_CM = "PE:CM"; // concesión minera
    bytes32 internal constant PE_CB = "PE:CB"; // concesión de beneficio (processing)
    // Greenland (Mineral Resources Act)
    bytes32 internal constant GL_EXPLORATION = "GL:EXPL"; // exploration licence
    bytes32 internal constant GL_EXPLOITATION = "GL:EEPT"; // exploitation licence
}
