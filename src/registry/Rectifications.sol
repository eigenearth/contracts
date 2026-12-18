// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {AccessControlDefaultAdminRulesUpgradeable} from
    "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlDefaultAdminRulesUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

import {Registry} from "./Registry.sol";

/// @title Rectifications
/// @notice Corrections to the register (Note Trust Deed cl. 5: rectification by court order, or
/// a dual-approved correction with a reason). One RECTIFIER proposes, a different one approves
/// within seven days, and only then does the Registry make the correction, with
/// Reason.Rectification and the reference of the court order or correction record. The trustee
/// is expected to hold one of the two rectifier keys (Note Trust Deed cl. 15.2).
/// @custom:security-contact security@eigenearth.xyz
contract Rectifications is AccessControlDefaultAdminRulesUpgradeable, UUPSUpgradeable {
    bytes32 public constant RECTIFIER_ROLE = keccak256("RECTIFIER_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice How long a proposal stays open for its second approver.
    uint64 public constant WINDOW = 7 days;

    struct Proposal {
        uint64 security;
        bool done;
        uint64 proposedAt;
        address proposer;
        bytes32 from; // 0: create an omitted entry
        bytes32 to; // 0: remove an entry made in error
        uint256 amount;
        bytes32 ref; // the court order or correction record (its hash)
    }

    /// @custom:storage-location erc7201:eigengold.storage.Rectifications
    struct RectStorage {
        Registry registry;
        uint256 count;
        mapping(bytes32 => Proposal) proposals;
    }

    // keccak256(abi.encode(uint256(keccak256("eigengold.storage.Rectifications")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_SLOT = 0x149ba02b0a071e4781d46c74aed72aee929ace82da745e3f6cfb6530986acd00;

    event Proposed(bytes32 indexed id, uint64 indexed security, bytes32 from, bytes32 to, uint256 amount, bytes32 ref);
    event Approved(bytes32 indexed id, address indexed approver);

    error ZeroValue();
    error Closed(bytes32 id);
    error SameRectifier();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin, uint48 adminDelay, Registry registry_) external initializer {
        if (admin == address(0) || address(registry_) == address(0)) revert ZeroValue();
        __AccessControlDefaultAdminRules_init(adminDelay, admin);
        _s().registry = registry_;
    }

    function propose(uint64 security, bytes32 from, bytes32 to, uint256 amount, bytes32 ref)
        external
        onlyRole(RECTIFIER_ROLE)
        returns (bytes32 id)
    {
        if (amount == 0 || ref == bytes32(0) || (from == bytes32(0) && to == bytes32(0)) || from == to) {
            revert ZeroValue();
        }
        RectStorage storage $ = _s();
        id = keccak256(abi.encode(address(this), ++$.count));
        $.proposals[id] = Proposal(security, false, uint64(block.timestamp), msg.sender, from, to, amount, ref);
        emit Proposed(id, security, from, to, amount, ref);
    }

    function approve(bytes32 id) external onlyRole(RECTIFIER_ROLE) {
        Proposal storage p = _s().proposals[id];
        if (p.proposer == address(0) || p.done || block.timestamp > p.proposedAt + WINDOW) revert Closed(id);
        if (msg.sender == p.proposer) revert SameRectifier();
        p.done = true;
        _s().registry.rectify(p.security, p.from, p.to, p.amount, p.ref);
        emit Approved(id, msg.sender);
    }

    function proposal(bytes32 id) external view returns (Proposal memory) {
        return _s().proposals[id];
    }

    function _s() private pure returns (RectStorage storage $) {
        assembly {
            $.slot := STORAGE_SLOT
        }
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}
}
