// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {IEigenService, ServiceKind, ObligationKind} from "../../src/services/IEigenService.sol";

interface IRegistryForMocks {
    function registerClaim(uint256 tokenId, bytes32 assetRef, uint16 priority, bytes32 docId)
        external
        returns (uint256);
    function releaseClaim(uint256 tokenId, uint256 index) external;
    function publishMetric(uint256 tokenId, bytes32 key, uint256 value, bytes32 unit, bytes32 docId) external;
    function metric(uint256 tokenId, bytes32 key)
        external
        view
        returns (uint256 value, bytes32 unit, address publisher, bytes32 docId, uint64 at);
}

/// @notice Test-only service skeleton: proves a second and third service
/// kind attach to the same NFT through the same interface. Not a product.
abstract contract MockServiceBase is IEigenService {
    address public immutable registry;
    mapping(uint256 => uint256) public owed;
    mapping(uint256 => bool) public defaulted;
    mapping(uint256 => bool) public attachedTo;

    constructor(address registry_) {
        registry = registry_;
    }

    function obligationsOutstanding(uint256 tokenId) public view returns (uint256) {
        return owed[tokenId];
    }

    function inDefault(uint256 tokenId) external view returns (bool) {
        return defaulted[tokenId];
    }

    function onAttach(uint256 tokenId) external {
        require(msg.sender == registry, "registry");
        attachedTo[tokenId] = true;
        emit ServiceAttached(tokenId);
    }

    function onDetach(uint256 tokenId) external {
        require(msg.sender == registry, "registry");
        attachedTo[tokenId] = false;
        emit ServiceDetached(tokenId);
    }

    function setOwed(uint256 tokenId, uint256 amount) external {
        owed[tokenId] = amount;
        emit ObligationSet(tokenId, 0, amount, amount, "test");
    }

    function setDefault(uint256 tokenId, bool d) external {
        defaulted[tokenId] = d;
        if (d) emit DefaultRecorded(tokenId, 0, 1, "test");
    }

    function claim(uint256 tokenId, bytes32 assetRef, uint16 priority) external returns (uint256) {
        return IRegistryForMocks(registry).registerClaim(tokenId, assetRef, priority, "deed");
    }

    function release(uint256 tokenId, uint256 index) external {
        IRegistryForMocks(registry).releaseClaim(tokenId, index);
    }
}

/// @notice A stablecoin loan to the mine (catalogue F1): Cash obligation in USDC (6 dp).
contract MockLendingService is MockServiceBase {
    uint256 public baseSpreadBps = 600;

    constructor(address registry_) MockServiceBase(registry_) {}

    function serviceKind() external pure returns (ServiceKind) {
        return ServiceKind.Lending;
    }

    function obligationKind() external pure returns (ObligationKind) {
        return ObligationKind.Cash;
    }

    function obligationAsset() external pure returns (bytes32, bytes32, uint8) {
        return ("USDC", "minor", 6);
    }

    function exposure(uint256 tokenId) external view returns (uint256) {
        return owed[tokenId] * 1e12; // US$1 per USDC
    }

    /// Sustainability-linked pricing (E10): 50 bps off when another service's
    /// attested intensity is at or below 500 kg CO2e per oz.
    function spreadBps(uint256 tokenId) external view returns (uint256) {
        (uint256 v,, address publisher,,) = IRegistryForMocks(registry).metric(tokenId, "KGCO2E_PER_OZ");
        return publisher != address(0) && v <= 500e18 ? baseSpreadBps - 50 : baseSpreadBps;
    }
}

/// @notice Carbon measurement and credits (catalogue E1/E6): Credits obligation in tCO2e.
contract MockCarbonService is MockServiceBase {
    constructor(address registry_) MockServiceBase(registry_) {}

    function serviceKind() external pure returns (ServiceKind) {
        return ServiceKind.Environment;
    }

    function obligationKind() external pure returns (ObligationKind) {
        return ObligationKind.Credits;
    }

    function obligationAsset() external pure returns (bytes32, bytes32, uint8) {
        return ("ACCU", "tCO2e", 18);
    }

    function exposure(uint256 tokenId) external view returns (uint256) {
        return owed[tokenId] * 35; // US$35 per tonne, 1e18 units
    }

    function publishIntensity(uint256 tokenId, uint256 kgPerOz18) external {
        IRegistryForMocks(registry).publishMetric(tokenId, "KGCO2E_PER_OZ", kgPerOz18, "kgCO2e/ozt", "scope12-audit");
    }
}
