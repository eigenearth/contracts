// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {Create3Factory} from "../src/utils/Create3Factory.sol";

contract Probe {
    uint256 public immutable v;

    constructor(uint256 v_) {
        v = v_;
    }
}

/// @notice CREATE3 (EEAUPriceFeed's deployment, D12): the address depends on the factory, the caller and the salt,
/// not on the init code; another caller can't take it; a second deploy at the same place fails.
contract Create3FactoryTest is Test {
    Create3Factory internal f = new Create3Factory();
    address internal deployer = address(0xB109);

    function test_sameAddressWhateverTheInitCode() public {
        address want = f.addressOf(deployer, "feed");
        uint256 snap = vm.snapshotState();
        vm.prank(deployer);
        address a = f.deploy("feed", abi.encodePacked(type(Probe).creationCode, abi.encode(uint256(8453))));
        assertEq(a, want);
        assertEq(Probe(a).v(), 8453);
        vm.revertToState(snap);
        vm.prank(deployer);
        address b = f.deploy("feed", abi.encodePacked(type(Probe).creationCode, abi.encode(uint256(42161))));
        assertEq(b, want, "the same address with different constructor arguments (another chain's feeds)");
        assertEq(Probe(b).v(), 42161);
    }

    function test_callerBoundAndOnce() public {
        address want = f.addressOf(deployer, "feed");
        vm.prank(address(0xBAD));
        address other = f.deploy("feed", abi.encodePacked(type(Probe).creationCode, abi.encode(uint256(1))));
        assertTrue(other != want, "another caller lands elsewhere");
        assertEq(want.code.length, 0);
        vm.startPrank(deployer);
        f.deploy("feed", abi.encodePacked(type(Probe).creationCode, abi.encode(uint256(2))));
        vm.expectRevert();
        f.deploy("feed", abi.encodePacked(type(Probe).creationCode, abi.encode(uint256(3))));
        vm.stopPrank();
    }
}
