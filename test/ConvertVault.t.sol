// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";

import {EEAUConvertVault, EEAUConvertVaultFactory} from "../src/exchange/EEAUConvertVault.sol";
import {ConvertFixture, MockStable} from "./utils/ConvertFixture.sol";

contract EEAUConvertVaultV2Mock is EEAUConvertVault {
    function version() external pure returns (uint256) {
        return 2;
    }
}

/// @notice The receive vault and its CREATE2 factory.
contract ConvertVaultTest is ConvertFixture {
    function test_factory_predictsAddress_andBindsTarget() public view {
        assertEq(factory.computeVaultAddress(address(vaultImpl), "EEAU"), address(buyVault));
        assertEq(factory.computeVaultAddress(address(vaultImpl), "USDC"), address(sellVaultUsdc));
        assertEq(buyVault.target(), address(eeau));
        assertEq(sellVaultUsdc.target(), address(usdc));
        assertTrue(buyVault.hasRole(buyVault.DEFAULT_ADMIN_ROLE(), admin));
        assertTrue(buyVault.hasRole(buyVault.UPGRADER_ROLE(), admin));
    }

    /// The address depends only on (factory, symbol, implementation): a second factory at the
    /// same address on another chain gives the same vault address.
    function test_factory_sameAddressAcrossChains() public {
        address predicted = factory.computeVaultAddress(address(vaultImpl), "USDT");
        uint256 snap = vm.snapshotState();
        vm.chainId(42161);
        assertEq(factory.computeVaultAddress(address(vaultImpl), "USDT"), predicted);
        vm.revertToState(snap);
        vm.prank(admin);
        address v = factory.deployVault(address(vaultImpl), address(usdt), admin, 0, "USDT");
        assertEq(v, predicted);
    }

    function test_factory_refusals() public {
        vm.expectRevert(EEAUConvertVaultFactory.NotOwner.selector);
        factory.deployVault(address(vaultImpl), address(usdt), admin, 0, "USDT");

        vm.startPrank(admin);
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertVaultFactory.SymbolMismatch.selector, "USDC", "USDT"));
        factory.deployVault(address(vaultImpl), address(usdt), admin, 0, "USDC");
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertVaultFactory.VaultAlreadyDeployed.selector, address(buyVault)));
        factory.deployVault(address(vaultImpl), address(eeau), admin, 0, "EEAU");
        vm.expectRevert(EEAUConvertVaultFactory.EmptySymbol.selector);
        factory.deployVault(address(vaultImpl), address(usdt), admin, 0, "");
        vm.stopPrank();
    }

    function test_initialiseOnce() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        buyVault.initialize(alice, 0, address(usdc));
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        vaultImpl.initialize(alice, 0, address(usdc));
    }

    function test_rejectsEth() public {
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        (bool ok, bytes memory ret) = address(buyVault).call{value: 1 ether}("");
        assertFalse(ok);
        assertEq(bytes4(ret), EEAUConvertVault.EthNotAccepted.selector);
        vm.prank(alice);
        (ok, ret) = address(buyVault).call{value: 1 ether}(hex"deadbeef");
        assertFalse(ok);
        assertEq(bytes4(ret), EEAUConvertVault.UnknownFunction.selector);
        assertEq(alice.balance, 1 ether); // never left the wallet
    }

    function test_onlyTwoDoors() public {
        _send(alice, address(usdc), address(buyVault), 100e6);

        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, alice, buyVault.FULFILLER_ROLE()
            )
        );
        vm.prank(alice);
        buyVault.releaseForFulfilment(bytes32("k"), address(usdc), alice, 100e6);

        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, server, buyVault.DEFAULT_ADMIN_ROLE()
            )
        );
        vm.prank(server); // the server's key is not the vault's fulfiller: only the contract is
        buyVault.sweep(address(usdc), server, 100e6);

        // a token sent by mistake is recovered by the admin, with an event
        MockStable junk = new MockStable("JUNK", 9);
        junk.mint(address(buyVault), 5e9);
        vm.expectEmit(address(buyVault));
        emit EEAUConvertVault.Swept(address(junk), alice, 5e9, admin);
        vm.prank(admin);
        buyVault.sweep(address(junk), alice, 5e9);
        assertEq(junk.balanceOf(alice), 5e9);
    }

    function test_forcedEth_isSweepable() public {
        vm.deal(address(buyVault), 2 ether); // as by selfdestruct
        vm.prank(admin);
        buyVault.sweep(address(0), treasury, 2 ether);
        assertEq(treasury.balance, 2 ether);
    }

    function test_upgrade_onlyUpgrader_keepsTarget() public {
        EEAUConvertVaultV2Mock v2 = new EEAUConvertVaultV2Mock();
        vm.expectRevert();
        vm.prank(alice);
        buyVault.upgradeToAndCall(address(v2), "");
        vm.prank(admin);
        buyVault.upgradeToAndCall(address(v2), "");
        assertEq(EEAUConvertVaultV2Mock(payable(address(buyVault))).version(), 2);
        assertEq(buyVault.target(), address(eeau));
        assertTrue(buyVault.hasRole(buyVault.FULFILLER_ROLE(), address(fulfiller)));
    }
}
