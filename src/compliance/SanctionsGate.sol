// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/// @notice The Chainalysis on-chain sanctions oracle interface. Any provider
/// (or an adapter in front of one) exposing it can be plugged into the gate.
interface ISanctionsOracle {
    function isSanctioned(address addr) external view returns (bool);
}

/// @title SanctionsGate
/// @notice One place that answers "is this address sanctioned?" for every
/// EigenGold token, by asking every plugged-in provider (e.g. the Chainalysis
/// sanctions oracle; TRM, Elliptic or our screening service through adapters)
/// plus our own deny-list. Providers are added, removed or swapped here without
/// touching any token. An address is sanctioned if ANY source says so.
/// Fail-closed by default: a provider that reverts counts as "sanctioned".
///
/// Lists to cover (OFAC SDN, UN, EU, UK, UAE, DFAT Australia) and which
/// providers cover them; the Chainalysis oracle covers OFAC SDN crypto
/// addresses only. Verify each provider's address from its own documentation.
contract SanctionsGate is Initializable, AccessControlUpgradeable, UUPSUpgradeable {
    bytes32 public constant PROVIDER_ADMIN_ROLE = keccak256("PROVIDER_ADMIN_ROLE"); // timelock
    bytes32 public constant COMPLIANCE_OFFICER_ROLE = keccak256("COMPLIANCE_OFFICER_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    uint256 public constant MAX_PROVIDERS = 10;

    address[] private _providers;
    mapping(address provider => bool) public isProvider;
    mapping(address addr => bool) public denied;
    bool public failClosed;

    event ProviderAdded(address indexed provider, string label);
    event ProviderRemoved(address indexed provider);
    event Denied(address indexed addr, bool denied, bytes32 indexed caseId);
    event FailClosedSet(bool failClosed);

    error ZeroAddress();
    error TooManyProviders();
    error AlreadyProvider(address provider);
    error NotProvider(address provider);
    error MissingCase();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin) external initializer {
        if (admin == address(0)) revert ZeroAddress();
        __AccessControl_init();
        failClosed = true;
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
    }

    // ------------------------------------------------------------ providers

    function addProvider(address provider, string calldata label) external onlyRole(PROVIDER_ADMIN_ROLE) {
        if (provider == address(0)) revert ZeroAddress();
        if (isProvider[provider]) revert AlreadyProvider(provider);
        if (_providers.length >= MAX_PROVIDERS) revert TooManyProviders();
        isProvider[provider] = true;
        _providers.push(provider);
        emit ProviderAdded(provider, label);
    }

    function removeProvider(address provider) external onlyRole(PROVIDER_ADMIN_ROLE) {
        if (!isProvider[provider]) revert NotProvider(provider);
        isProvider[provider] = false;
        uint256 n = _providers.length;
        for (uint256 i; i < n; ++i) {
            if (_providers[i] == provider) {
                _providers[i] = _providers[n - 1];
                _providers.pop();
                break;
            }
        }
        emit ProviderRemoved(provider);
    }

    function setFailClosed(bool failClosed_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        failClosed = failClosed_;
        emit FailClosedSet(failClosed_);
    }

    // ------------------------------------------------------------ deny-list

    /// @notice Our own list: sanctions hits from screening (e.g. Sumsub, a
    /// court order) before any provider lists the address. Every change carries a case.
    function setDenied(address addr, bool denied_, bytes32 caseId) external onlyRole(COMPLIANCE_OFFICER_ROLE) {
        if (addr == address(0)) revert ZeroAddress();
        if (caseId == 0) revert MissingCase();
        denied[addr] = denied_;
        emit Denied(addr, denied_, caseId);
    }

    // ----------------------------------------------------------------- view

    function isSanctioned(address addr) public view returns (bool) {
        if (denied[addr]) return true;
        uint256 n = _providers.length;
        for (uint256 i; i < n; ++i) {
            try ISanctionsOracle(_providers[i]).isSanctioned(addr) returns (bool hit) {
                if (hit) return true;
            } catch {
                if (failClosed) return true;
            }
        }
        return false;
    }

    function providers() external view returns (address[] memory) {
        return _providers;
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    uint256[46] private __gap;
}
