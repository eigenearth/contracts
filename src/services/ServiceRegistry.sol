// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {EnumerableSet} from "@openzeppelin/contracts/utils/structs/EnumerableSet.sol";

import {IEigenService, IMetricReader, ServiceKind} from "./IEigenService.sol";

interface IEarthNFT {
    function ownerOf(uint256 tokenId) external view returns (address);
    function isVerified(uint256 tokenId) external view returns (bool);
}

/// @title ServiceRegistry
/// @notice Which services are attached to which mine NFT (D19).
///   - governance approves service contracts and their kind;
///   - the NFT owner consents to an attachment, an operator approves it;
///   - a service cannot detach while it reports obligations outstanding or
///     holds an active claim on the mine;
///   - a small **claims register** for the few secured services (stockpile,
///     plant, purpose accounts), with a stated priority. A claim can never be
///     over a Holdback or the hard first loss (reserved asset refs);
///   - **cross-default** is a per-pair setting, off by default: "if service A
///     is in default on this mine, service B treats the mine as in default";
///   - shared **attested metrics** per mine that any service may read.
contract ServiceRegistry is Initializable, AccessControlUpgradeable, UUPSUpgradeable, IMetricReader {
    using EnumerableSet for EnumerableSet.AddressSet;
    using EnumerableSet for EnumerableSet.UintSet;

    bytes32 public constant OPERATOR_ROLE = keccak256("OPERATOR_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice The guardian (the owner's Safe; owner, 4 December 2026): revokes an operational role at once, without
    /// the timelock. It can't grant, upgrade or touch the admin; granting stays the timelock's (its delay).
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @notice The guardian may not revoke this role (the admin's and the upgrader's stay with the timelock).
    error GuardianCannotRevoke(bytes32 role);

    /// Assets no claim may ever cover (D19, catalogue §3.2).
    bytes32 public constant ASSET_HOLDBACK = "HOLDBACK";
    bytes32 public constant ASSET_HARD_FIRST_LOSS = "HARD_FIRST_LOSS";
    uint256 public constant MAX_SERVICES_PER_NFT = 16;

    struct Approval {
        bool approved;
        ServiceKind kind;
    }

    struct Claim {
        address service;
        bytes32 assetRef; // e.g. "STOCKPILE:ROM-1", "PLANT", "PURPOSE_ACCOUNT"
        uint16 priority; // lower = more senior
        bool active;
        bytes32 docId; // security document (PPSR registration, deed)
    }

    struct Metric {
        uint256 value;
        bytes32 unit;
        address publisher;
        bytes32 docId;
        uint64 at;
    }

    IEarthNFT public earth;
    mapping(address service => Approval) public approval;
    mapping(uint256 tokenId => EnumerableSet.AddressSet) private _servicesOf;
    mapping(address service => EnumerableSet.UintSet) private _tokensOf;
    mapping(uint256 tokenId => mapping(address service => bool)) public consent;
    /// crossDefault[a][b]: a default under `a` counts as a default for `b`.
    mapping(address a => mapping(address b => bool)) public crossDefault;
    mapping(uint256 tokenId => Claim[]) private _claims;
    mapping(uint256 tokenId => mapping(address service => uint256)) public activeClaims;
    mapping(uint256 tokenId => mapping(bytes32 key => Metric)) private _metrics;

    event ServiceApproved(address indexed service, ServiceKind kind, bool approved);
    event AttachConsent(uint256 indexed tokenId, address indexed service, bool consented);
    event Attached(uint256 indexed tokenId, address indexed service, ServiceKind kind);
    event Detached(uint256 indexed tokenId, address indexed service);
    event CrossDefaultSet(address indexed a, address indexed b, bool enabled);
    event ClaimRegistered(
        uint256 indexed tokenId,
        uint256 index,
        address indexed service,
        bytes32 indexed assetRef,
        uint16 priority,
        bytes32 docId
    );
    event ClaimReleased(uint256 indexed tokenId, uint256 index, address indexed service);
    event MetricPublished(
        uint256 indexed tokenId,
        bytes32 indexed key,
        uint256 value,
        bytes32 unit,
        address indexed publisher,
        bytes32 docId
    );

    error ZeroAddress();
    error NotApproved(address service);
    error KindMismatch();
    error NoConsent();
    error NotNftOwner();
    error NotVerified(uint256 tokenId);
    error AlreadyAttached();
    error NotAttached();
    error ObligationsOutstanding(uint256 amount);
    error ClaimsOutstanding(uint256 count);
    error ReservedAsset(bytes32 assetRef);
    error NotClaimant();
    error TooManyServices();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address earth_, address admin) external initializer {
        if (earth_ == address(0) || admin == address(0)) revert ZeroAddress();
        __AccessControl_init();
        earth = IEarthNFT(earth_);
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(OPERATOR_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
    }

    // ------------------------------------------------------------ governance

    /// @notice Approve (or revoke) a service contract. Revoking stops new
    /// attachments; existing ones stay until their obligations end.
    function approveService(address service, ServiceKind kind, bool approved) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (service == address(0)) revert ZeroAddress();
        if (approved && IEigenService(service).serviceKind() != kind) revert KindMismatch();
        approval[service] = Approval({approved: approved, kind: kind});
        emit ServiceApproved(service, kind, approved);
    }

    function setCrossDefault(address a, address b, bool enabled) external onlyRole(DEFAULT_ADMIN_ROLE) {
        crossDefault[a][b] = enabled;
        emit CrossDefaultSet(a, b, enabled);
    }

    // ------------------------------------------------------------ attachment

    /// @notice The mine (NFT owner) consents to attaching `service`.
    function consentToAttach(uint256 tokenId, address service, bool consented) external {
        if (msg.sender != earth.ownerOf(tokenId)) revert NotNftOwner();
        consent[tokenId][service] = consented;
        emit AttachConsent(tokenId, service, consented);
    }

    /// @notice Operator approval: attach a consented, approved service to a verified mine.
    function attach(uint256 tokenId, address service) external onlyRole(OPERATOR_ROLE) {
        Approval memory a = approval[service];
        if (!a.approved) revert NotApproved(service);
        if (!consent[tokenId][service]) revert NoConsent();
        if (!earth.isVerified(tokenId)) revert NotVerified(tokenId);
        if (_servicesOf[tokenId].length() >= MAX_SERVICES_PER_NFT) revert TooManyServices();
        if (!_servicesOf[tokenId].add(service)) revert AlreadyAttached();
        _tokensOf[service].add(tokenId);
        consent[tokenId][service] = false; // consumed
        IEigenService(service).onAttach(tokenId);
        emit Attached(tokenId, service, a.kind);
    }

    /// @notice Detach (operator or NFT owner) once the service reports nothing
    /// outstanding and holds no active claim on the mine.
    function detach(uint256 tokenId, address service) external {
        if (!hasRole(OPERATOR_ROLE, msg.sender) && msg.sender != earth.ownerOf(tokenId)) revert NotNftOwner();
        if (!_servicesOf[tokenId].contains(service)) revert NotAttached();
        uint256 owed = IEigenService(service).obligationsOutstanding(tokenId);
        if (owed != 0) revert ObligationsOutstanding(owed);
        uint256 c = activeClaims[tokenId][service];
        if (c != 0) revert ClaimsOutstanding(c);
        _servicesOf[tokenId].remove(service);
        _tokensOf[service].remove(tokenId);
        IEigenService(service).onDetach(tokenId);
        emit Detached(tokenId, service);
    }

    // ---------------------------------------------------------------- claims

    /// @notice An attached service registers a claim over a defined asset of the mine.
    function registerClaim(uint256 tokenId, bytes32 assetRef, uint16 priority, bytes32 docId)
        external
        returns (uint256 index)
    {
        if (!_servicesOf[tokenId].contains(msg.sender)) revert NotAttached();
        if (assetRef == ASSET_HOLDBACK || assetRef == ASSET_HARD_FIRST_LOSS) revert ReservedAsset(assetRef);
        _claims[tokenId].push(
            Claim({service: msg.sender, assetRef: assetRef, priority: priority, active: true, docId: docId})
        );
        index = _claims[tokenId].length - 1;
        ++activeClaims[tokenId][msg.sender];
        emit ClaimRegistered(tokenId, index, msg.sender, assetRef, priority, docId);
    }

    function releaseClaim(uint256 tokenId, uint256 index) external {
        Claim storage c = _claims[tokenId][index];
        if (c.service != msg.sender || !c.active) revert NotClaimant();
        c.active = false;
        --activeClaims[tokenId][msg.sender];
        emit ClaimReleased(tokenId, index, msg.sender);
    }

    // --------------------------------------------------------------- metrics

    /// @notice An attached service publishes an attested metric for the mine
    /// (e.g. key "KGCO2E_PER_OZ", unit "kgCO2e/ozt"), with its evidence document.
    function publishMetric(uint256 tokenId, bytes32 key, uint256 value, bytes32 unit, bytes32 docId) external {
        if (!_servicesOf[tokenId].contains(msg.sender)) revert NotAttached();
        _metrics[tokenId][key] =
            Metric({value: value, unit: unit, publisher: msg.sender, docId: docId, at: uint64(block.timestamp)});
        emit MetricPublished(tokenId, key, value, unit, msg.sender, docId);
    }

    function metric(uint256 tokenId, bytes32 key)
        external
        view
        returns (uint256 value, bytes32 unit, address publisher, bytes32 docId, uint64 at)
    {
        Metric memory m = _metrics[tokenId][key];
        return (m.value, m.unit, m.publisher, m.docId, m.at);
    }

    // ----------------------------------------------------------------- views

    function isAttached(uint256 tokenId, address service) external view returns (bool) {
        return _servicesOf[tokenId].contains(service);
    }

    function servicesOf(uint256 tokenId) external view returns (address[] memory) {
        return _servicesOf[tokenId].values();
    }

    function tokensOf(address service) external view returns (uint256[] memory) {
        return _tokensOf[service].values();
    }

    function claimsOf(uint256 tokenId) external view returns (Claim[] memory) {
        return _claims[tokenId];
    }

    /// @notice True if another service attached to this mine is in default and
    /// cross-default from it to `service` is switched on (default: off).
    function crossDefaulted(uint256 tokenId, address service) external view returns (bool) {
        address[] memory s = _servicesOf[tokenId].values();
        for (uint256 i; i < s.length; ++i) {
            if (s[i] != service && crossDefault[s[i]][service] && IEigenService(s[i]).inDefault(tokenId)) return true;
        }
        return false;
    }

    /// @notice Total exposure on the mine across services, US$ × 1e18.
    function totalExposure(uint256 tokenId) external view returns (uint256 total) {
        address[] memory s = _servicesOf[tokenId].values();
        for (uint256 i; i < s.length; ++i) {
            total += IEigenService(s[i]).exposure(tokenId);
        }
    }

    /// @notice The guardian's instant revoke of `role` from `account` (never DEFAULT_ADMIN_ROLE or UPGRADER_ROLE).
    /// Granting is not the guardian's: it goes through the timelock.
    function guardianRevoke(bytes32 role, address account) external onlyRole(GUARDIAN_ROLE) {
        if (role == DEFAULT_ADMIN_ROLE || role == UPGRADER_ROLE) revert GuardianCannotRevoke(role);
        _revokeRole(role, account);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    uint256[40] private __gap;
}
