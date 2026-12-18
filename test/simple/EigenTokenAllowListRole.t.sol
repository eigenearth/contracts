// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";

import {EigenToken} from "../../src/simple/EigenToken.sol";
import {SimpleBase} from "./SimpleBase.sol";

/// @notice ALLOWLIST_ROLE is separate from ENFORCER_ROLE. The server's KYC key holds ALLOWLIST only:
/// it may list, delist, block and unblock, and can never freeze, force-transfer or recover. ENFORCER
/// cannot touch the allow-list unless it is granted ALLOWLIST as well.
contract EigenTokenAllowListRoleTest is SimpleBase {
    address internal kyc = makeAddr("kyc-server-key");
    address internal enforcer = makeAddr("enforcer");

    function setUp() public override {
        super.setUp();
        tok.setGated(true);
        tok.grantRole(tok.ALLOWLIST_ROLE(), kyc);
        tok.grantRole(tok.ENFORCER_ROLE(), enforcer);
        tok.registerIdentity(alice, address(0), 36);
        tok.registerIdentity(bob, address(0), 36);
        tok.mint(alice, 10 * one);
    }

    function _denied(address who, bytes32 role) internal {
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, who, role));
    }

    function test_AllowListRoleListsDelistsBlocksUnblocks() public {
        vm.startPrank(kyc);
        tok.registerIdentity(carol, address(0), 36);
        assertTrue(tok.isVerified(carol));
        tok.deleteIdentity(carol);
        assertFalse(tok.isVerified(carol));
        assertTrue(tok.isBlocked(carol));
        tok.setBlocked(bob, true);
        assertTrue(tok.isBlocked(bob));
        tok.setBlocked(bob, false);
        assertFalse(tok.isBlocked(bob));
        vm.stopPrank();
    }

    function test_AllowListRoleCannotFreezeForceOrRecover() public {
        bytes32 enf = tok.ENFORCER_ROLE();
        vm.startPrank(kyc);
        _denied(kyc, enf);
        tok.setAddressFrozen(alice, true);
        _denied(kyc, enf);
        tok.freezePartialTokens(alice, one);
        _denied(kyc, enf);
        tok.unfreezePartialTokens(alice, one);
        _denied(kyc, enf);
        tok.forcedTransfer(alice, bob, one);
        _denied(kyc, enf);
        tok.recoveryAddress(alice, bob, address(0));
        vm.stopPrank();
        assertEq(tok.balanceOf(alice), 10 * one);
    }

    function test_EnforcerCannotListWithoutAllowListRole() public {
        bytes32 al = tok.ALLOWLIST_ROLE();
        vm.startPrank(enforcer);
        _denied(enforcer, al);
        tok.registerIdentity(carol, address(0), 36);
        _denied(enforcer, al);
        tok.deleteIdentity(bob);
        _denied(enforcer, al);
        tok.setBlocked(bob, true);
        // but it can still freeze and force-transfer (its own job)
        tok.freezePartialTokens(alice, one);
        tok.forcedTransfer(alice, bob, 2 * one);
        vm.stopPrank();
        assertEq(tok.balanceOf(bob), 2 * one);
    }

    function test_AddAgentGrantsAndRemoveAgentRevokesBoth() public {
        address agent = makeAddr("agent");
        tok.addAgent(agent);
        assertTrue(tok.hasRole(tok.ENFORCER_ROLE(), agent) && tok.hasRole(tok.ALLOWLIST_ROLE(), agent));
        tok.removeAgent(agent);
        assertFalse(tok.hasRole(tok.ENFORCER_ROLE(), agent) || tok.hasRole(tok.ALLOWLIST_ROLE(), agent));
    }

    /// No sequence of ALLOWLIST-only actions changes any balance or the supply.
    function testFuzz_AllowListActionsNeverMoveBalances(uint8[8] calldata ops, uint8[8] calldata who) public {
        address[4] memory accts = [alice, bob, carol, pool];
        uint256[4] memory before;
        for (uint256 i; i < 4; ++i) {
            before[i] = tok.balanceOf(accts[i]);
        }
        uint256 supply = tok.totalSupply();
        vm.startPrank(kyc);
        for (uint256 i; i < 8; ++i) {
            address a = accts[who[i] % 4];
            uint8 op = ops[i] % 4;
            if (op == 0) tok.registerIdentity(a, address(0), 36);
            else if (op == 1) tok.deleteIdentity(a);
            else if (op == 2) tok.setBlocked(a, true);
            else tok.setBlocked(a, false);
        }
        vm.stopPrank();
        for (uint256 i; i < 4; ++i) {
            assertEq(tok.balanceOf(accts[i]), before[i], "an allow-list action moved a balance");
            assertEq(tok.getFrozenTokens(accts[i]), 0, "an allow-list action froze tokens");
        }
        assertEq(tok.totalSupply(), supply, "an allow-list action changed the supply");
    }
}
