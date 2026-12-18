// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {AccessControlDefaultAdminRulesUpgradeable} from
    "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlDefaultAdminRulesUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

import {Registry} from "./Registry.sol";

/// @title RegisterRecords
/// @notice The programme's public record beside the Registry (Note Trust Deed cl. 3.6–3.9, 5,
/// 15.2A; docs/GOLD_NOTES_PLAN.md §5):
///   - **Documents**: the executed Note Trust Deed ("DEED"), each supplemental deed
///     ("SUPPLEMENTAL"), notices to holders ("NOTICE"), and the quarterly reconciliation to the
///     trustee ("QUARTERLY", s 283BF). Each is recorded by its hash, with its IPFS CID emitted.
///     Only documents, never personal information.
///   - **Snapshots**: the Registrar's daily Merkle root of each series' pseudonymous register
///     (account, balance) at a block, the snapshot itself on IPFS, for the trustee, the auditors
///     and continuity if the register ever has to move chains.
/// A document takes effect under the deed only once recorded here.
/// @custom:security-contact security@eigenearth.xyz
contract RegisterRecords is AccessControlDefaultAdminRulesUpgradeable, UUPSUpgradeable {
    bytes32 public constant ISSUER_ROLE = keccak256("ISSUER_ROLE");
    bytes32 public constant REGISTRAR_ROLE = keccak256("REGISTRAR_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    struct Snapshot {
        uint64 blockNumber;
        bytes32 root;
    }

    /// @custom:storage-location erc7201:eigengold.storage.RegisterRecords
    struct RecordsStorage {
        Registry registry;
        bytes32 deedHash;
        uint256 documentCount;
        mapping(bytes32 hash => uint256 recordedAt) recorded;
        mapping(uint64 security => Snapshot) latest;
    }

    // keccak256(abi.encode(uint256(keccak256("eigengold.storage.RegisterRecords")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_SLOT = 0x467ab027151e5142ad3d80c844787be1760e8fc429a4758acbff93c48d461800;

    event DocumentRecorded(
        uint256 indexed index, bytes32 indexed kind, uint64 indexed security, bytes32 hash, string cid
    );
    event SnapshotPublished(uint64 indexed security, uint64 blockNumber, bytes32 root, string cid);

    error ZeroValue();
    error AlreadyRecorded(bytes32 hash);
    error BadKind(bytes32 kind);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin, uint48 adminDelay, Registry registry_) external initializer {
        if (admin == address(0) || address(registry_) == address(0)) revert ZeroValue();
        __AccessControlDefaultAdminRules_init(adminDelay, admin);
        _s().registry = registry_;
    }

    /// @notice Record a programme document. The Issuer records deeds and notices; the Registrar
    /// records the quarterly reconciliation.
    function recordDocument(bytes32 kind, uint64 security, bytes32 hash, string calldata cid) external {
        if (hash == bytes32(0)) revert ZeroValue();
        if (kind == "QUARTERLY") _checkRole(REGISTRAR_ROLE);
        else if (kind == "DEED" || kind == "SUPPLEMENTAL" || kind == "NOTICE") _checkRole(ISSUER_ROLE);
        else revert BadKind(kind);
        RecordsStorage storage $ = _s();
        if ($.recorded[hash] != 0) revert AlreadyRecorded(hash);
        if (security != 0) $.registry.getSecurity(security); // must exist: reverts otherwise
        $.recorded[hash] = block.timestamp;
        if (kind == "DEED") $.deedHash = hash;
        emit DocumentRecorded(++$.documentCount, kind, security, hash, cid);
    }

    function publishSnapshot(uint64 security, uint64 blockNumber, bytes32 root, string calldata cid)
        external
        onlyRole(REGISTRAR_ROLE)
    {
        if (root == bytes32(0) || blockNumber >= block.number) revert ZeroValue();
        RecordsStorage storage $ = _s();
        if (blockNumber <= $.latest[security].blockNumber) revert ZeroValue();
        $.latest[security] = Snapshot(blockNumber, root);
        emit SnapshotPublished(security, blockNumber, root, cid);
    }

    function deedHash() external view returns (bytes32) {
        return _s().deedHash;
    }

    function recordedAt(bytes32 hash) external view returns (uint256) {
        return _s().recorded[hash];
    }

    function latestSnapshot(uint64 security) external view returns (Snapshot memory) {
        return _s().latest[security];
    }

    function _s() private pure returns (RecordsStorage storage $) {
        assembly {
            $.slot := STORAGE_SLOT
        }
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}
}
