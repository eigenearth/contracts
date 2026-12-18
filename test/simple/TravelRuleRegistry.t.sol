// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {TravelRuleRegistry} from "../../src/simple/TravelRuleRegistry.sol";
import {SimpleBase} from "./SimpleBase.sol";

contract TravelRuleRegistryTest is SimpleBase {
    function _pre(uint256 amount, uint64 expiry, uint256 n) internal returns (bytes32) {
        return reg.preclear(address(tok), alice, bob, amount, "ivms", "VA", "VB", expiry, n);
    }

    function test_InitRejectsZeroAdmin() public {
        address impl = address(new TravelRuleRegistry());
        vm.expectRevert(TravelRuleRegistry.ZeroValue.selector);
        new ERC1967Proxy(impl, abi.encodeCall(TravelRuleRegistry.initialize, (address(0), 0, address(0))));
    }

    function test_PreclearValidation() public {
        uint64 exp = uint64(block.timestamp + 1 hours);
        vm.expectRevert(TravelRuleRegistry.ZeroValue.selector);
        reg.preclear(address(0), alice, bob, 1, "ivms", "VA", "VB", exp, 1);
        vm.expectRevert(TravelRuleRegistry.ZeroValue.selector);
        reg.preclear(address(tok), alice, bob, 1, bytes32(0), "VA", "VB", exp, 1);
        vm.expectRevert(abi.encodeWithSelector(TravelRuleRegistry.BadExpiry.selector, uint64(block.timestamp)));
        _pre(1, uint64(block.timestamp), 1);
        bytes32 id = _pre(1, exp, 1);
        vm.expectRevert(abi.encodeWithSelector(TravelRuleRegistry.RecordExists.selector, id));
        _pre(1, exp, 1);
        TravelRuleRegistry.Record memory r = reg.getRecord(id);
        assertEq(r.token, address(tok));
        assertEq(r.amount, 1);
        assertFalse(r.consumed);
        vm.prank(alice);
        vm.expectRevert();
        reg.preclear(address(tok), alice, bob, 2, "ivms", "VA", "VB", exp, 2);
    }

    function test_ExpiredRecordsAreSkipped() public {
        reg.setPolicy(address(tok), true, 100 * one);
        tok.mint(alice, 1_000 * one);
        _pre(100 * one, uint64(block.timestamp + 10), 1);
        _pre(100 * one, uint64(block.timestamp + 1 days), 2);
        vm.warp(block.timestamp + 11); // the first lapses
        assertTrue(reg.isRequired(address(tok), alice, bob, 100 * one));
        vm.prank(alice);
        tok.transfer(bob, 100 * one); // uses the second
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                TravelRuleRegistry.TravelRuleRecordMissing.selector, address(tok), alice, bob, 100 * one
            )
        );
        tok.transfer(bob, 100 * one);
        assertFalse(reg.canTransfer(address(tok), alice, bob, 100 * one));
    }

    /// Nobody but the token can consume its records.
    function test_OnlyTheTokenConsumesItsRecords() public {
        reg.setPolicy(address(tok), true, 100 * one);
        bytes32 id = _pre(100 * one, uint64(block.timestamp + 1 hours), 1);
        vm.prank(carol); // an outsider calls checkTransfer for the same shape
        reg.checkTransfer(alice, bob, 100 * one); // not a registered token: nothing required, nothing consumed
        assertFalse(reg.getRecord(id).consumed);
    }

    function test_NoPolicyBlocksNothing() public {
        reg.setPolicy(address(tok), false, 0);
        tok.mint(alice, 10_000 * one);
        vm.prank(alice);
        tok.transfer(bob, 10_000 * one);
        assertTrue(reg.canTransfer(address(tok), alice, bob, 1));
    }

    function test_AdminAndRoles() public {
        reg.setSanctionsOracle(address(0));
        assertEq(reg.sanctionsOracle(), address(0));
        vm.startPrank(alice);
        vm.expectRevert();
        reg.setSanctionsOracle(address(1));
        vm.expectRevert();
        reg.setPolicy(address(tok), true, 1);
        vm.expectRevert();
        reg.setExempt(address(tok), pool, true);
        vm.expectRevert();
        reg.setBlocked(bob, true);
        vm.stopPrank();
        vm.expectRevert(TravelRuleRegistry.ZeroValue.selector);
        reg.setPolicy(address(0), true, 1);
        vm.expectRevert(TravelRuleRegistry.ZeroValue.selector);
        reg.setExempt(address(tok), address(0), true);
        reg.setExempt(address(tok), pool, true);
        assertTrue(reg.isExempt(address(tok), pool));
        reg.setBlocked(bob, true);
        assertTrue(reg.isBlocked(bob));
        assertFalse(reg.canTransfer(address(tok), alice, bob, 1));
    }

    function test_UpgradeNeedsUpgrader() public {
        address v2 = address(new TravelRuleRegistry());
        vm.expectRevert();
        reg.upgradeToAndCall(v2, "");
        reg.grantRole(reg.UPGRADER_ROLE(), address(this));
        reg.setBlocked(carol, true);
        reg.upgradeToAndCall(v2, "");
        assertTrue(reg.isBlocked(carol));
    }

    function testFuzz_ThresholdBoundary(uint256 threshold, uint256 amount) public {
        threshold = bound(threshold, 1, 1e30);
        amount = bound(amount, 1, 1e30);
        reg.setPolicy(address(tok), true, threshold);
        assertEq(reg.isRequired(address(tok), alice, bob, amount), amount >= threshold);
        reg.setExempt(address(tok), bob, true);
        assertFalse(reg.isRequired(address(tok), alice, bob, amount));
    }
}
