// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

/// @title Create3Factory
/// @notice CREATE3: a contract's address depends only on this factory, the caller and a salt, never on its init code.
/// Used where the init code differs by chain but the address must not (D12): EEAUPriceFeed takes each chain's own
/// Chainlink XAU/USD and sequencer feeds as immutables, so CREATE2 would give Base and Arbitrum different addresses.
/// The factory itself is CREATE2 with no constructor arguments, so it has one address on every chain.
///
/// How: a minimal proxy (the widely used CREATE3 proxy bytecode `0x67363d3d37363d34f03d5260086018f3`) is CREATE2'd at
/// an address fixed by (factory, keccak256(caller, salt)); it CREATEs the given init code at its nonce 1. The caller
/// is part of the salt, so nobody else can take a caller's address first. Stateless, no admin.
contract Create3Factory {
    /// @dev Init code of the proxy: its runtime copies the calldata and CREATEs it.
    bytes internal constant PROXY = hex"67363d3d37363d34f03d5260086018f3";
    bytes32 internal constant PROXY_HASH = keccak256(PROXY);

    error DeployFailed();

    /// @notice Deploy `initCode` at {addressOf}(msg.sender, salt).
    function deploy(bytes32 salt, bytes calldata initCode) external payable returns (address deployed) {
        bytes32 s = keccak256(abi.encode(msg.sender, salt));
        bytes memory proxy = PROXY;
        address p;
        assembly ("memory-safe") {
            p := create2(0, add(proxy, 32), mload(proxy), s)
        }
        if (p == address(0)) revert DeployFailed();
        (bool ok,) = p.call{value: msg.value}(initCode);
        deployed = _child(p);
        if (!ok || deployed.code.length == 0) revert DeployFailed();
    }

    /// @notice Where `deployer`'s contract with `salt` is (or will be).
    function addressOf(address deployer, bytes32 salt) external view returns (address) {
        bytes32 s = keccak256(abi.encode(deployer, salt));
        address p = address(uint160(uint256(keccak256(abi.encodePacked(hex"ff", address(this), s, PROXY_HASH)))));
        return _child(p);
    }

    function _child(address p) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(hex"d694", p, hex"01")))));
    }
}
