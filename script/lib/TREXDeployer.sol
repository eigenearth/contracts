// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {CommonBase} from "forge-std/Base.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

import {
    IERC3643Token,
    IERC3643IdentityRegistry,
    IOnchainIdentity,
    IIdFactory,
    ITREXImplementationAuthority,
    ITREXFactory
} from "../../src/interfaces/IERC3643.sol";
import {ClaimTopics} from "../../src/ClaimTopics.sol";

/// @notice Deploys the audited T-REX 4.1.6 / ONCHAINID 2.1.0 stack from the
/// isolated build in trex/out (run `cd trex && forge build` first), through the
/// official TREXFactory path, and onboards identities. Shared by tests and scripts.
///
/// Every call here is made by the caller, who acts as the SPV operator: owner
/// of the T-REX infrastructure, management key of the claim issuer and of the
/// identities it onboards, and agent of the identity registry.
abstract contract TREXDeployer is CommonBase {
    string internal constant TREX_OUT = "trex/out/";

    struct TREXInfra {
        address implementationAuthority;
        address factory;
        address idFactory;
        address claimIssuer;
    }

    struct Vintage {
        IERC3643Token token;
        IERC3643IdentityRegistry identityRegistry;
    }

    function _artifact(string memory name) internal pure returns (string memory) {
        return string.concat(TREX_OUT, name, ".sol/", name, ".json");
    }

    /// @dev CREATE from bytecode in trex/out. Unlike vm.deployCode, a plain
    /// CREATE inside vm.startBroadcast is sent by the broadcaster, so Ownable
    /// contracts end up owned by the deployer, not the script contract.
    function _create(string memory name, bytes memory args) internal returns (address addr) {
        bytes memory code = abi.encodePacked(vm.getCode(_artifact(name)), args);
        assembly ("memory-safe") {
            addr := create(0, add(code, 0x20), mload(code))
        }
        require(addr != address(0), string.concat("deploy failed: ", name));
    }

    function _deployTREXInfra(address operator, address claimSigner) internal returns (TREXInfra memory infra) {
        ITREXImplementationAuthority.TREXContracts memory impls = ITREXImplementationAuthority.TREXContracts({
            tokenImplementation: _create("Token", ""),
            ctrImplementation: _create("ClaimTopicsRegistry", ""),
            irImplementation: _create("IdentityRegistry", ""),
            irsImplementation: _create("IdentityRegistryStorage", ""),
            tirImplementation: _create("TrustedIssuersRegistry", ""),
            mcImplementation: _create("ModularCompliance", "")
        });

        // ONCHAINID: library implementation, its authority, and the factory.
        address identityImpl = _create("Identity", abi.encode(operator, true));
        address identityIA = _create("ImplementationAuthority", abi.encode(identityImpl));
        infra.idFactory = _create("IdFactory", abi.encode(identityIA));

        // T-REX reference implementation authority and factory.
        infra.implementationAuthority = _create("TREXImplementationAuthority", abi.encode(true, address(0), address(0)));
        ITREXImplementationAuthority(infra.implementationAuthority).addAndUseTREXVersion(
            ITREXImplementationAuthority.Version({major: 4, minor: 1, patch: 6}), impls
        );
        infra.factory = _create("TREXFactory", abi.encode(infra.implementationAuthority, infra.idFactory));
        ITREXImplementationAuthority(infra.implementationAuthority).setTREXFactory(infra.factory);
        IIdFactory(infra.idFactory).addTokenFactory(infra.factory);

        // Claim issuer (stand-in for the KYC/AML provider), with a claim-signing key.
        infra.claimIssuer = _create("ClaimIssuer", abi.encode(operator));
        IOnchainIdentity(infra.claimIssuer).addKey(keccak256(abi.encode(claimSigner)), 3, 1);
    }

    /// @notice Required claim topics for a vintage token: KYC and AML.
    function _vintageTopics() internal pure returns (uint256[] memory topics) {
        topics = new uint256[](2);
        topics[0] = ClaimTopics.KYC;
        topics[1] = ClaimTopics.AML;
    }

    function _deployVintage(
        TREXInfra memory infra,
        string memory salt,
        string memory name,
        string memory symbol,
        uint8 decimals,
        address owner,
        address agent
    ) internal returns (Vintage memory v) {
        address[] memory agents = new address[](1);
        agents[0] = agent;
        address[] memory issuers = new address[](1);
        issuers[0] = infra.claimIssuer;
        uint256[][] memory issuerClaims = new uint256[][](1);
        issuerClaims[0] = _vintageTopics();

        ITREXFactory(infra.factory).deployTREXSuite(
            salt,
            ITREXFactory.TokenDetails({
                owner: owner,
                name: name,
                symbol: symbol,
                decimals: decimals,
                irs: address(0),
                ONCHAINID: address(0),
                irAgents: agents,
                tokenAgents: agents,
                complianceModules: new address[](0),
                complianceSettings: new bytes[](0)
            }),
            ITREXFactory.ClaimDetails({claimTopics: _vintageTopics(), issuers: issuers, issuerClaims: issuerClaims})
        );
        v.token = IERC3643Token(ITREXFactory(infra.factory).getToken(salt));
        v.identityRegistry = IERC3643IdentityRegistry(v.token.identityRegistry());
    }

    /// @notice Create an ONCHAINID for `wallet` (managed by `operator`), add
    /// signed KYC and AML claims, and register it in the vintage's identity registry.
    function _onboard(
        TREXInfra memory infra,
        Vintage memory v,
        address wallet,
        string memory salt,
        uint16 country,
        address operator,
        uint256 claimSignerKey
    ) internal returns (address identity) {
        bytes32[] memory keys = new bytes32[](1);
        keys[0] = keccak256(abi.encode(operator));
        identity = IIdFactory(infra.idFactory).createIdentityWithManagementKeys(wallet, salt, keys);
        uint256[] memory topics = _vintageTopics();
        for (uint256 i; i < topics.length; ++i) {
            _addClaim(infra.claimIssuer, identity, topics[i], claimSignerKey);
        }
        v.identityRegistry.registerIdentity(wallet, identity, country);
    }

    function _addClaim(address claimIssuer, address identity, uint256 topic, uint256 claimSignerKey) internal {
        bytes memory data = abi.encode("eigengold", topic);
        bytes memory sig = _signClaim(identity, topic, data, claimSignerKey);
        IOnchainIdentity(identity).addClaim(topic, 1, claimIssuer, sig, data, "");
    }

    function _signClaim(address identity, uint256 topic, bytes memory data, uint256 claimSignerKey)
        internal
        pure
        returns (bytes memory)
    {
        bytes32 digest = MessageHashUtils.toEthSignedMessageHash(keccak256(abi.encode(identity, topic, data)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(claimSignerKey, digest);
        return abi.encodePacked(r, s, v);
    }
}
