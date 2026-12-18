// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity ^0.8.17;

/// @notice The parts of the ERC-3643 (T-REX 4.1.6) token that EigenGold calls.
/// Written from the standard, not copied from T-REX, so EigenGold code compiles
/// at 0.8.26 without importing the GPL-3.0 reference implementation.
interface IERC3643Token {
    event Transfer(address indexed from, address indexed to, uint256 value);
    event TokensFrozen(address indexed userAddress, uint256 amount);
    event TokensUnfrozen(address indexed userAddress, uint256 amount);

    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function totalSupply() external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function allowance(address owner, address spender) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function owner() external view returns (address);

    function identityRegistry() external view returns (address);
    function compliance() external view returns (address);
    function onchainID() external view returns (address);
    function paused() external view returns (bool);
    function isFrozen(address userAddress) external view returns (bool);
    function getFrozenTokens(address userAddress) external view returns (uint256);
    function isAgent(address agent) external view returns (bool);

    // agent-only
    function mint(address to, uint256 amount) external;
    function burn(address userAddress, uint256 amount) external;
    function forcedTransfer(address from, address to, uint256 amount) external returns (bool);
    function freezePartialTokens(address userAddress, uint256 amount) external;
    function unfreezePartialTokens(address userAddress, uint256 amount) external;
    function setAddressFrozen(address userAddress, bool freeze) external;
    function pause() external;
    function unpause() external;
    function recoveryAddress(address lostWallet, address newWallet, address investorOnchainID)
        external
        returns (bool);

    // owner-only
    function addAgent(address agent) external;
    function removeAgent(address agent) external;
}

interface IERC3643IdentityRegistry {
    function isVerified(address userAddress) external view returns (bool);
    function identity(address userAddress) external view returns (address);
    function investorCountry(address userAddress) external view returns (uint16);
    function contains(address userAddress) external view returns (bool);
    function topicsRegistry() external view returns (address);
    function issuersRegistry() external view returns (address);

    // agent-only
    function registerIdentity(address userAddress, address identity, uint16 country) external;
    function deleteIdentity(address userAddress) external;

    // owner-only
    function addAgent(address agent) external;
}

interface IClaimTopicsRegistry {
    function addClaimTopic(uint256 claimTopic) external;
    function getClaimTopics() external view returns (uint256[] memory);
}

interface ITrustedIssuersRegistry {
    function addTrustedIssuer(address trustedIssuer, uint256[] calldata claimTopics) external;
    function isTrustedIssuer(address issuer) external view returns (bool);
}

/// @notice ERC-734/735 identity (ONCHAINID 2.1.0). Also the shape of a ClaimIssuer.
interface IOnchainIdentity {
    function addKey(bytes32 key, uint256 purpose, uint256 keyType) external returns (bool);
    function keyHasPurpose(bytes32 key, uint256 purpose) external view returns (bool);
    function addClaim(
        uint256 topic,
        uint256 scheme,
        address issuer,
        bytes calldata signature,
        bytes calldata data,
        string calldata uri
    ) external returns (bytes32 claimRequestId);
    function removeClaim(bytes32 claimId) external returns (bool);
    function isClaimValid(address identity, uint256 claimTopic, bytes calldata sig, bytes calldata data)
        external
        view
        returns (bool);
}

interface IIdFactory {
    function createIdentity(address wallet, string calldata salt) external returns (address);
    function createIdentityWithManagementKeys(address wallet, string calldata salt, bytes32[] calldata managementKeys)
        external
        returns (address);
    function getIdentity(address wallet) external view returns (address);
    function addTokenFactory(address factory) external;
    function transferOwnership(address newOwner) external;
}

interface ITREXImplementationAuthority {
    struct TREXContracts {
        address tokenImplementation;
        address ctrImplementation;
        address irImplementation;
        address irsImplementation;
        address tirImplementation;
        address mcImplementation;
    }

    struct Version {
        uint8 major;
        uint8 minor;
        uint8 patch;
    }

    function addAndUseTREXVersion(Version calldata version, TREXContracts calldata trex) external;
    function setTREXFactory(address trexFactory) external;
}

interface ITREXFactory {
    struct TokenDetails {
        address owner;
        string name;
        string symbol;
        uint8 decimals;
        address irs;
        address ONCHAINID;
        address[] irAgents;
        address[] tokenAgents;
        address[] complianceModules;
        bytes[] complianceSettings;
    }

    struct ClaimDetails {
        uint256[] claimTopics;
        address[] issuers;
        uint256[][] issuerClaims;
    }

    event TREXSuiteDeployed(
        address indexed token, address ir, address irs, address tir, address ctr, address mc, string indexed salt
    );

    function deployTREXSuite(
        string calldata salt,
        TokenDetails calldata tokenDetails,
        ClaimDetails calldata claimDetails
    ) external;
    function getToken(string calldata salt) external view returns (address);
}
