// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {DeliveryAgreementRegistry} from "../src/DeliveryAgreementRegistry.sol";

contract DeliveryAgreementRegistryTest is Test {
    DeliveryAgreementRegistry internal reg;
    uint256 internal constant OZ = 1e18;
    bytes32 internal constant MINE = keccak256("ironwattle-hill");
    bytes32 internal constant FIXED = keccak256("ironwattle-fixed-2028");
    bytes32 internal constant ROYALTY = keccak256("ironwattle-royalty-2028-2032");
    bytes32 internal constant STREAM = keccak256("ironwattle-stream");
    address internal stranger = makeAddr("stranger");

    function setUp() public {
        reg = DeliveryAgreementRegistry(
            address(
                new ERC1967Proxy(
                    address(new DeliveryAgreementRegistry()),
                    abi.encodeCall(DeliveryAgreementRegistry.initialize, (address(this)))
                )
            )
        );
        reg.grantRole(reg.AGREEMENT_ADMIN_ROLE(), address(this));
        reg.grantRole(reg.FORECAST_ROLE(), address(this));
        reg.grantRole(reg.PRODUCTION_REPORTER_ROLE(), address(this));
        reg.grantRole(reg.DELIVERY_RECORDER_ROLE(), address(this));
    }

    function _fixed() internal pure returns (DeliveryAgreementRegistry.Agreement memory a) {
        a.kind = DeliveryAgreementRegistry.Kind.FixedOunces;
        a.mineId = MINE;
        a.commodity = "gold";
        a.firstVintage = 2028;
        a.lastVintage = 2028;
        a.fixedPerVintage = 10_000 * OZ;
        a.documentHash = keccak256("signed gold delivery letter");
    }

    function _royalty() internal pure returns (DeliveryAgreementRegistry.Agreement memory a) {
        a.kind = DeliveryAgreementRegistry.Kind.RoyaltyInKind;
        a.mineId = MINE;
        a.commodity = "gold";
        a.firstVintage = 2028;
        a.lastVintage = 2032;
        a.royaltyBps = 500; // 5% of production, in kind
        a.minPerVintage = 1_000 * OZ;
        a.documentHash = keccak256("royalty deed");
    }

    // ---------------------------------------------------------- fixed ounces

    function test_FixedOuncesVintage() public {
        reg.registerAgreement(FIXED, _fixed());
        reg.setVintageObligation(FIXED, 2028, 50_000 * OZ, "forecast-2028");
        assertEq(reg.issuanceCap(FIXED, 2028), 10_000 * OZ);

        reg.recordDelivery(FIXED, 2028, 7_000 * OZ, "refiner-credit-1");
        assertEq(reg.shortfall(FIXED, 2028), 3_000 * OZ);
        assertEq(reg.surplus(FIXED, 2028), 0);
    }

    function test_FixedOuncesRespectsSixtyPercentRule() public {
        reg.registerAgreement(FIXED, _fixed());
        // 10,000 oz against a 15,000 oz forecast is 66.7% > 60%.
        vm.expectRevert(
            abi.encodeWithSelector(DeliveryAgreementRegistry.ExceedsForecastShare.selector, 10_000 * OZ, 9_000 * OZ)
        );
        reg.setVintageObligation(FIXED, 2028, 15_000 * OZ, "forecast");
    }

    // --------------------------------------------------------- royalty roll

    /// One royalty agreement rolls into successive vintages.
    function test_RoyaltyRollsAcrossVintages() public {
        reg.registerAgreement(ROYALTY, _royalty());
        reg.setVintageObligation(ROYALTY, 2028, 40_000 * OZ, "p90-2028"); // 5% = 2,000 oz
        reg.setVintageObligation(ROYALTY, 2029, 60_000 * OZ, "p90-2029"); // 5% = 3,000 oz
        reg.setVintageObligation(ROYALTY, 2030, 10_000 * OZ, "p90-2030"); // 5% = 500 → floor 1,000 oz
        assertEq(reg.issuanceCap(ROYALTY, 2028), 2_000 * OZ);
        assertEq(reg.issuanceCap(ROYALTY, 2029), 3_000 * OZ);
        assertEq(reg.issuanceCap(ROYALTY, 2030), 1_000 * OZ);

        vm.expectRevert(abi.encodeWithSelector(DeliveryAgreementRegistry.OutsideTerm.selector, ROYALTY, uint16(2033)));
        reg.setVintageObligation(ROYALTY, 2033, 40_000 * OZ, "");
    }

    function test_RoyaltyDueFollowsProduction() public {
        reg.registerAgreement(ROYALTY, _royalty());
        reg.setVintageObligation(ROYALTY, 2028, 40_000 * OZ, "p90-2028");
        reg.reportProduction(ROYALTY, 2028, 20_000 * OZ, "jan-jun");
        reg.reportProduction(ROYALTY, 2028, 25_000 * OZ, "jul-dec"); // production beat the P90 forecast
        assertEq(reg.getVintageTerms(ROYALTY, 2028).royaltyDue, 2_250 * OZ);

        reg.recordDelivery(ROYALTY, 2028, 2_250 * OZ, "refiner-credit");
        assertEq(reg.shortfall(ROYALTY, 2028), 0);
        assertEq(reg.surplus(ROYALTY, 2028), 250 * OZ, "rolled to the next vintage or the Treasury");
    }

    function test_StreamPriceOwed() public {
        DeliveryAgreementRegistry.Agreement memory a = _royalty();
        a.kind = DeliveryAgreementRegistry.Kind.StreamWithPrice;
        a.pricePerUnitUsd18 = 400e18; // US$400/oz ongoing
        reg.registerAgreement(STREAM, a);
        reg.setVintageObligation(STREAM, 2028, 40_000 * OZ, "p90");
        reg.recordDelivery(STREAM, 2028, 2_000 * OZ, "credit");
        assertEq(reg.streamPriceOwed(STREAM, 2028), 800_000e18);
    }

    // --------------------------------------------------------------- guards

    function test_BadTermsRejected() public {
        DeliveryAgreementRegistry.Agreement memory a = _royalty();
        a.fixedPerVintage = 1; // royalty with a fixed amount
        vm.expectRevert(DeliveryAgreementRegistry.BadTerms.selector);
        reg.registerAgreement(ROYALTY, a);

        a = _fixed();
        a.royaltyBps = 100; // fixed with a royalty rate
        vm.expectRevert(DeliveryAgreementRegistry.BadTerms.selector);
        reg.registerAgreement(FIXED, a);
    }

    function test_InactiveAgreementHasNoCap() public {
        reg.registerAgreement(FIXED, _fixed());
        reg.setVintageObligation(FIXED, 2028, 50_000 * OZ, "f");
        reg.setActive(FIXED, false);
        assertEq(reg.issuanceCap(FIXED, 2028), 0);
    }

    function test_RolesEnforced() public {
        reg.registerAgreement(FIXED, _fixed());
        vm.prank(stranger);
        vm.expectRevert();
        reg.setVintageObligation(FIXED, 2028, 50_000 * OZ, "f");
        vm.prank(stranger);
        vm.expectRevert();
        reg.registerAgreement(ROYALTY, _royalty());
    }

    function test_DeliveryNeedsObligation() public {
        reg.registerAgreement(FIXED, _fixed());
        vm.expectRevert(
            abi.encodeWithSelector(DeliveryAgreementRegistry.ObligationNotSet.selector, FIXED, uint16(2028))
        );
        reg.recordDelivery(FIXED, 2028, OZ, "");
    }
}
