// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/// @title DocumentRegistryV1 (frozen copy of the implementation deployed before the WM-31 upgrade; upgrade-test baseline only)
/// @notice Anchors the hash of each mine document (JORC resource and reserve
/// statements, legal opinions, delivery letters, refiner credits) and its
/// status. Documents stay off-chain and encrypted; only hashes are recorded.
///
/// Status flow:
///   register   → Valid
///   dispute    Valid → Disputed                (REVIEWER: fast, on a credible concern)
///   clear      Disputed → Valid                (ENFORCER)
///   invalidate Valid | Disputed | Superseded → Invalid   (ENFORCER: e.g. a fraudulent JORC resource)
///   supersede  Valid → Superseded by a newer Valid version (REGISTRAR)
///   reinstate  Invalid → Valid                 (DEFAULT_ADMIN only, to correct a mistake)
/// Every change carries a `caseId`: the hash of the case file (evidence,
/// decision, approvals), so the decision is traceable without being public.
///
/// @dev Attestations (AttestorRegistry / EAS, planned) reference `docId`; an
/// attestation over a document that is not Valid must be treated as void.
/// EnforcementAgent reads this registry before burning a miner's tokens.
contract DocumentRegistryV1 is Initializable, AccessControlUpgradeable, UUPSUpgradeable {
    bytes32 public constant REGISTRAR_ROLE = keccak256("REGISTRAR_ROLE");
    bytes32 public constant REVIEWER_ROLE = keccak256("REVIEWER_ROLE");
    bytes32 public constant ENFORCER_ROLE = keccak256("ENFORCER_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    enum Status {
        None,
        Valid,
        Disputed,
        Invalid,
        Superseded
    }

    struct Document {
        bytes32 mineId;
        bytes32 docType; // e.g. "JORC_RESOURCE", "JORC_RESERVE", "LEGAL_OPINION"
        Status status;
        uint64 registeredAt;
        uint64 statusAt;
        address registeredBy;
        bytes32 supersededBy;
        bytes32 caseId; // case behind the latest status change
        string uri; // pointer to the encrypted copy (never the content)
    }

    mapping(bytes32 docId => Document) private _docs;
    mapping(bytes32 mineId => uint256) public invalidCount;

    event DocumentRegistered(
        bytes32 indexed docId, bytes32 indexed mineId, bytes32 indexed docType, address registeredBy, string uri
    );
    event DocumentStatusChanged(
        bytes32 indexed docId, bytes32 indexed mineId, Status from, Status to, bytes32 indexed caseId, string reason
    );
    event DocumentSuperseded(bytes32 indexed oldDocId, bytes32 indexed newDocId);

    error ZeroId();
    error AlreadyRegistered(bytes32 docId);
    error UnknownDocument(bytes32 docId);
    error BadStatus(bytes32 docId, Status status);
    error MismatchedVersion(bytes32 oldDocId, bytes32 newDocId);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin) external initializer {
        if (admin == address(0)) revert ZeroId();
        __AccessControl_init();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
    }

    /// @param docId hash of the exact file (SHA-256 or keccak256, fixed per docType)
    function register(bytes32 docId, bytes32 mineId, bytes32 docType, string calldata uri)
        external
        onlyRole(REGISTRAR_ROLE)
    {
        if (docId == 0 || mineId == 0 || docType == 0) revert ZeroId();
        if (_docs[docId].status != Status.None) revert AlreadyRegistered(docId);
        _docs[docId] = Document({
            mineId: mineId,
            docType: docType,
            status: Status.Valid,
            registeredAt: uint64(block.timestamp),
            statusAt: uint64(block.timestamp),
            registeredBy: msg.sender,
            supersededBy: 0,
            caseId: 0,
            uri: uri
        });
        emit DocumentRegistered(docId, mineId, docType, msg.sender, uri);
    }

    function dispute(bytes32 docId, bytes32 caseId, string calldata reason) external onlyRole(REVIEWER_ROLE) {
        _move(docId, Status.Valid, Status.Disputed, caseId, reason);
    }

    function clearDispute(bytes32 docId, bytes32 caseId, string calldata reason) external onlyRole(ENFORCER_ROLE) {
        _move(docId, Status.Disputed, Status.Valid, caseId, reason);
    }

    /// @notice Mark a document invalid, e.g. a fraudulent JORC resource.
    function invalidate(bytes32 docId, bytes32 caseId, string calldata reason) external onlyRole(ENFORCER_ROLE) {
        Document storage d = _require(docId);
        Status from = d.status;
        if (from == Status.Invalid) revert BadStatus(docId, from);
        invalidCount[d.mineId] += 1;
        _set(docId, d, from, Status.Invalid, caseId, reason);
    }

    function reinstate(bytes32 docId, bytes32 caseId, string calldata reason) external onlyRole(DEFAULT_ADMIN_ROLE) {
        Document storage d = _require(docId);
        if (d.status != Status.Invalid) revert BadStatus(docId, d.status);
        invalidCount[d.mineId] -= 1;
        _set(docId, d, Status.Invalid, d.supersededBy == 0 ? Status.Valid : Status.Superseded, caseId, reason);
    }

    /// @notice Replace a Valid document with a newer registered version of the
    /// same mine and type (e.g. an updated JORC statement).
    function supersede(bytes32 oldDocId, bytes32 newDocId) external onlyRole(REGISTRAR_ROLE) {
        Document storage o = _require(oldDocId);
        Document storage n = _require(newDocId);
        if (o.status != Status.Valid) revert BadStatus(oldDocId, o.status);
        if (n.status != Status.Valid) revert BadStatus(newDocId, n.status);
        if (oldDocId == newDocId || o.mineId != n.mineId || o.docType != n.docType) {
            revert MismatchedVersion(oldDocId, newDocId);
        }
        o.supersededBy = newDocId;
        _set(oldDocId, o, Status.Valid, Status.Superseded, 0, "superseded");
        emit DocumentSuperseded(oldDocId, newDocId);
    }

    // ----------------------------------------------------------------- views

    function getDocument(bytes32 docId) external view returns (Document memory) {
        return _docs[docId];
    }

    function statusOf(bytes32 docId) external view returns (Status) {
        return _docs[docId].status;
    }

    function isValid(bytes32 docId) external view returns (bool) {
        return _docs[docId].status == Status.Valid;
    }

    function mineOf(bytes32 docId) external view returns (bytes32) {
        return _docs[docId].mineId;
    }

    // -------------------------------------------------------------- internal

    function _move(bytes32 docId, Status from, Status to, bytes32 caseId, string calldata reason) private {
        Document storage d = _require(docId);
        if (d.status != from) revert BadStatus(docId, d.status);
        _set(docId, d, from, to, caseId, reason);
    }

    function _set(bytes32 docId, Document storage d, Status from, Status to, bytes32 caseId, string memory reason)
        private
    {
        d.status = to;
        d.statusAt = uint64(block.timestamp);
        d.caseId = caseId;
        emit DocumentStatusChanged(docId, d.mineId, from, to, caseId, reason);
    }

    function _require(bytes32 docId) private view returns (Document storage d) {
        d = _docs[docId];
        if (d.status == Status.None) revert UnknownDocument(docId);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    uint256[48] private __gap;
}
