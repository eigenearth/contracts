// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/// @title DocumentRegistry
/// @notice Anchors 32-byte digests and their status: mine documents (JORC
/// resource and reserve statements, legal opinions, delivery letters, refiner
/// credits), OWM attestation digests, and WM-31 batch roots. Documents stay
/// off-chain and encrypted; only hashes are recorded. Every free-text field is
/// a code or an opaque pointer, never personal data, a title or content
/// (WM-31 §4.3, §9).
///
/// Individual digests (`register`), with a public status:
///   register   → Valid
///   dispute    Valid → Disputed                (REVIEWER: fast, on a credible concern)
///   clear      Disputed → Valid                (ENFORCER)
///   invalidate Valid | Disputed | Superseded → Invalid   (ENFORCER: e.g. a fraudulent JORC resource)
///   supersede  Valid → Superseded by a newer Valid version (REGISTRAR)
///   reinstate  Invalid → Valid                 (DEFAULT_ADMIN only, to correct a mistake)
/// Every change carries a `caseId`: the hash of the case file (evidence,
/// decision, approvals), so the decision is traceable without being public.
/// The `…Coded` variants take the reason as a short `bytes32` code (Q2, agreed
/// 17 Nov 2026); the string variants are kept for existing callers. Both emit
/// the same `DocumentStatusChanged` event.
///
/// Batch roots (`registerBatchRoot`, WM-31 §4.3, EG-4): an RFC 6962 Merkle root
/// over a batch of digests. A root lives in its OWN mapping and never passes
/// through `statusOf`, `isValid`, dispute or invalidate, which are per-digest.
/// A namespace must be assigned to a registrar by the admin before that
/// registrar may anchor batches in it (WM-31 is silent on namespace ownership;
/// admin-assigned chosen, noted for the spec). Individual registration in an
/// ASSIGNED namespace is restricted to its owner too; unassigned namespaces
/// (EigenGold's mine slots) behave as before.
///
/// @dev v2 (WM-31 upgrade). Storage: v1's `_docs` (slot 0) and `invalidCount`
/// (slot 1) are unchanged; `_batches` and `namespaceOwner` take two slots from
/// the gap (48 → 46). The struct field `mineId` is renamed `namespace` (same
/// slot, same type): only the ABI component name changes. `mineOf` is kept as
/// an alias because EnforcementAgent reads it before burning a miner's tokens.
/// Attestations reference `docId`; an attestation over a document that is not
/// Valid must be treated as void.
contract DocumentRegistry is Initializable, AccessControlUpgradeable, UUPSUpgradeable {
    bytes32 public constant REGISTRAR_ROLE = keccak256("REGISTRAR_ROLE");
    bytes32 public constant REVIEWER_ROLE = keccak256("REVIEWER_ROLE");
    bytes32 public constant ENFORCER_ROLE = keccak256("ENFORCER_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice The guardian (the owner's Safe; owner, 4 December 2026): revokes an operational role at once, without
    /// the timelock. It can't grant, upgrade or touch the admin; granting stays the timelock's (its delay).
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @notice The guardian may not revoke this role (the admin's and the upgrader's stay with the timelock).
    error GuardianCannotRevoke(bytes32 role);
    /// @notice May anchor batch roots, but only in namespaces assigned to it.
    bytes32 public constant BATCH_REGISTRAR_ROLE = keccak256("BATCH_REGISTRAR_ROLE");

    /// @notice docType for OWM attestation digests registered individually (testnet fallback); batches live in their own mapping.
    bytes32 public constant OWM_ATTESTATION = "OWM_ATTESTATION";

    enum Status {
        None,
        Valid,
        Disputed,
        Invalid,
        Superseded
    }

    struct Document {
        bytes32 namespace; // v1 name: mineId (same slot and type)
        bytes32 docType; // e.g. "JORC_RESOURCE", "JORC_RESERVE", "LEGAL_OPINION", "OWM_ATTESTATION"
        Status status;
        uint64 registeredAt;
        uint64 statusAt;
        address registeredBy;
        bytes32 supersededBy;
        bytes32 caseId; // case behind the latest status change
        string uri; // pointer to the encrypted copy (never the content)
    }

    struct Batch {
        bytes32 namespace;
        uint64 count;
        uint64 registeredAt;
        address registrar;
    }

    mapping(bytes32 docId => Document) private _docs;
    mapping(bytes32 namespace => uint256) public invalidCount;
    // ---- v2 (two slots taken from the gap) ----
    mapping(bytes32 root => Batch) private _batches;
    /// @notice The registrar a namespace is assigned to (zero: unassigned).
    mapping(bytes32 namespace => address) public namespaceOwner;

    event DocumentRegistered(
        bytes32 indexed docId, bytes32 indexed namespace, bytes32 indexed docType, address registeredBy, string uri
    );
    event DocumentStatusChanged(
        bytes32 indexed docId, bytes32 indexed namespace, Status from, Status to, bytes32 indexed caseId, string reason
    );
    event DocumentSuperseded(bytes32 indexed oldDocId, bytes32 indexed newDocId);
    /// @notice WM-31 §4.3: exactly five fields; implementations must not change the signature.
    event BatchRootRegistered(bytes32 indexed namespace, bytes32 indexed root, uint64 count, address registrar, string uri);
    event NamespaceAssigned(bytes32 indexed namespace, address indexed previousOwner, address indexed newOwner);

    error ZeroId();
    error AlreadyRegistered(bytes32 docId);
    error UnknownDocument(bytes32 docId);
    error BadStatus(bytes32 docId, Status status);
    error MismatchedVersion(bytes32 oldDocId, bytes32 newDocId);
    error BatchAlreadyRegistered(bytes32 root);
    error EmptyBatch();
    error NotNamespaceOwner(bytes32 namespace, address caller);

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

    // ------------------------------------------------------- individual digests

    /// @param docId the digest: the hash of the exact file, an OWM attestation
    /// digest, or a WM-31 commitment
    /// @param namespace the registrant's namespace (EigenGold: the mine's slot)
    function register(bytes32 docId, bytes32 namespace, bytes32 docType, string calldata uri)
        external
        onlyRole(REGISTRAR_ROLE)
    {
        if (docId == 0 || namespace == 0 || docType == 0) revert ZeroId();
        address owner = namespaceOwner[namespace];
        if (owner != address(0) && owner != msg.sender) revert NotNamespaceOwner(namespace, msg.sender);
        if (_docs[docId].status != Status.None) revert AlreadyRegistered(docId);
        _docs[docId] = Document({
            namespace: namespace,
            docType: docType,
            status: Status.Valid,
            registeredAt: uint64(block.timestamp),
            statusAt: uint64(block.timestamp),
            registeredBy: msg.sender,
            supersededBy: 0,
            caseId: 0,
            uri: uri
        });
        emit DocumentRegistered(docId, namespace, docType, msg.sender, uri);
    }

    function dispute(bytes32 docId, bytes32 caseId, string calldata reason) external onlyRole(REVIEWER_ROLE) {
        _move(docId, Status.Valid, Status.Disputed, caseId, reason);
    }

    function disputeCoded(bytes32 docId, bytes32 caseId, bytes32 reason) external onlyRole(REVIEWER_ROLE) {
        _move(docId, Status.Valid, Status.Disputed, caseId, _code(reason));
    }

    function clearDispute(bytes32 docId, bytes32 caseId, string calldata reason) external onlyRole(ENFORCER_ROLE) {
        _move(docId, Status.Disputed, Status.Valid, caseId, reason);
    }

    function clearDisputeCoded(bytes32 docId, bytes32 caseId, bytes32 reason) external onlyRole(ENFORCER_ROLE) {
        _move(docId, Status.Disputed, Status.Valid, caseId, _code(reason));
    }

    /// @notice Mark a document invalid, e.g. a fraudulent JORC resource.
    function invalidate(bytes32 docId, bytes32 caseId, string calldata reason) external onlyRole(ENFORCER_ROLE) {
        _invalidate(docId, caseId, reason);
    }

    function invalidateCoded(bytes32 docId, bytes32 caseId, bytes32 reason) external onlyRole(ENFORCER_ROLE) {
        _invalidate(docId, caseId, _code(reason));
    }

    function reinstate(bytes32 docId, bytes32 caseId, string calldata reason) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _reinstate(docId, caseId, reason);
    }

    function reinstateCoded(bytes32 docId, bytes32 caseId, bytes32 reason) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _reinstate(docId, caseId, _code(reason));
    }

    /// @notice Replace a Valid document with a newer registered version of the
    /// same namespace and type (e.g. an updated JORC statement).
    function supersede(bytes32 oldDocId, bytes32 newDocId) external onlyRole(REGISTRAR_ROLE) {
        _supersede(oldDocId, newDocId, 0, "superseded");
    }

    function supersedeCoded(bytes32 oldDocId, bytes32 newDocId, bytes32 caseId, bytes32 reason)
        external
        onlyRole(REGISTRAR_ROLE)
    {
        _supersede(oldDocId, newDocId, caseId, _code(reason));
    }

    // ------------------------------------------------------------ batch roots

    /// @notice Assign (or reassign, or clear with address(0)) a namespace's
    /// registrar. The owner alone may anchor batches in it, and register
    /// individual digests in it.
    function assignNamespace(bytes32 namespace, address registrar) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (namespace == 0) revert ZeroId();
        emit NamespaceAssigned(namespace, namespaceOwner[namespace], registrar);
        namespaceOwner[namespace] = registrar;
    }

    /// @notice WM-31 §4.3: anchor an RFC 6962 batch root. Idempotence is the
    /// caller's (pre-flight with `batchOf`); a second registration of the same
    /// root reverts, so a retried send is detected in simulation, never doubled.
    /// @param uri opaque pointer (`owm://<namespace>/batch/<n>`), never content
    function registerBatchRoot(bytes32 namespace, bytes32 root, uint64 count, string calldata uri)
        external
        onlyRole(BATCH_REGISTRAR_ROLE)
    {
        if (namespace == 0 || root == 0) revert ZeroId();
        if (count == 0) revert EmptyBatch();
        if (namespaceOwner[namespace] != msg.sender) revert NotNamespaceOwner(namespace, msg.sender);
        if (_batches[root].registeredAt != 0) revert BatchAlreadyRegistered(root);
        _batches[root] =
            Batch({namespace: namespace, count: count, registeredAt: uint64(block.timestamp), registrar: msg.sender});
        emit BatchRootRegistered(namespace, root, count, msg.sender, uri);
    }

    /// @notice WM-31 §6.3. All zero when the root is not registered.
    function batchOf(bytes32 root)
        external
        view
        returns (bytes32 namespace, uint64 count, uint64 registeredAt, address registrar)
    {
        Batch storage b = _batches[root];
        return (b.namespace, b.count, b.registeredAt, b.registrar);
    }

    function isBatchRoot(bytes32 root) external view returns (bool) {
        return _batches[root].registeredAt != 0;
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

    function namespaceOf(bytes32 docId) external view returns (bytes32) {
        return _docs[docId].namespace;
    }

    /// @notice v1 name of `namespaceOf`, kept for EnforcementAgent.
    function mineOf(bytes32 docId) external view returns (bytes32) {
        return _docs[docId].namespace;
    }

    /// @notice Implementation version (1 had no such function).
    function version() external pure returns (uint256) {
        return 2;
    }

    // -------------------------------------------------------------- internal

    function _invalidate(bytes32 docId, bytes32 caseId, string memory reason) private {
        Document storage d = _require(docId);
        Status from = d.status;
        if (from == Status.Invalid) revert BadStatus(docId, from);
        invalidCount[d.namespace] += 1;
        _set(docId, d, from, Status.Invalid, caseId, reason);
    }

    function _reinstate(bytes32 docId, bytes32 caseId, string memory reason) private {
        Document storage d = _require(docId);
        if (d.status != Status.Invalid) revert BadStatus(docId, d.status);
        invalidCount[d.namespace] -= 1;
        _set(docId, d, Status.Invalid, d.supersededBy == 0 ? Status.Valid : Status.Superseded, caseId, reason);
    }

    function _supersede(bytes32 oldDocId, bytes32 newDocId, bytes32 caseId, string memory reason) private {
        Document storage o = _require(oldDocId);
        Document storage n = _require(newDocId);
        if (o.status != Status.Valid) revert BadStatus(oldDocId, o.status);
        if (n.status != Status.Valid) revert BadStatus(newDocId, n.status);
        if (oldDocId == newDocId || o.namespace != n.namespace || o.docType != n.docType) {
            revert MismatchedVersion(oldDocId, newDocId);
        }
        o.supersededBy = newDocId;
        _set(oldDocId, o, Status.Valid, Status.Superseded, caseId, reason);
        emit DocumentSuperseded(oldDocId, newDocId);
    }

    function _move(bytes32 docId, Status from, Status to, bytes32 caseId, string memory reason) private {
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
        emit DocumentStatusChanged(docId, d.namespace, from, to, caseId, reason);
    }

    function _require(bytes32 docId) private view returns (Document storage d) {
        d = _docs[docId];
        if (d.status == Status.None) revert UnknownDocument(docId);
    }

    /// @dev A bytes32 reason code as the event's string: the bytes up to the
    /// first zero byte (e.g. "FRAUD_SUSPECTED").
    function _code(bytes32 reason) private pure returns (string memory s) {
        uint256 n;
        while (n < 32 && reason[n] != 0) ++n;
        bytes memory b = new bytes(n);
        for (uint256 i; i < n; ++i) {
            b[i] = reason[i];
        }
        s = string(b);
    }

    /// @notice The guardian's instant revoke of `role` from `account` (never DEFAULT_ADMIN_ROLE or UPGRADER_ROLE).
    /// Granting is not the guardian's: it goes through the timelock.
    function guardianRevoke(bytes32 role, address account) external onlyRole(GUARDIAN_ROLE) {
        if (role == DEFAULT_ADMIN_ROLE || role == UPGRADER_ROLE) revert GuardianCannotRevoke(role);
        _revokeRole(role, account);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    uint256[46] private __gap;
}
