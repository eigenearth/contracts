// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {ModuleBase, IModularComplianceView} from "./ModuleBase.sol";

/// @title TravelRuleModule
/// @notice T-REX compliance module for the FATF Travel Rule (in Australia, the
/// AML/CTF Act as amended). A transfer at or above the token's threshold that
/// involves a wallet held at a VASP (an exchange or custodian holding for its
/// customers) needs a pre-cleared record: the IVMS101 originator/beneficiary
/// data hash and both VASP ids, posted by our Travel Rule provider relay
/// (e.g. Notabene, Sumsub Travel Rule, TRP — plug and play off-chain). Each
/// record is used once, has a nonce and an expiry, and is consumed when the
/// transfer settles.
///
/// Transfers between our own verified customers are exempt here: every holder
/// of an ERC-3643 EigenGold token is KYC'd by us, so we already hold both
/// sides' identity data (recorded off-chain by the platform). Mints are exempt
/// (the issuer is the originator; data is in the issuance records).
///
/// Rules: a token with no
/// threshold set does not block every transfer; records carry a nonce, so two
/// identical transfers need two records; expiry is enforced without relying on
/// a reverted write.
contract TravelRuleModule is ModuleBase {
    bytes32 public constant OPERATOR_ROLE = keccak256("OPERATOR_ROLE"); // Travel Rule provider relay
    bytes32 public constant VASP_REGISTRAR_ROLE = keccak256("VASP_REGISTRAR_ROLE");

    struct Record {
        address token;
        address from;
        address to;
        uint256 amount;
        bytes32 ivms101Hash;
        bytes32 originatorVasp;
        bytes32 beneficiaryVasp;
        uint64 expiry;
        bool consumed;
    }

    mapping(address token => uint256) public thresholdOf; // in token units; 0 = rule off for that token
    mapping(address wallet => bytes32) public vaspOf; // non-zero = wallet held at that VASP
    mapping(bytes32 recordId => Record) private _records;
    mapping(bytes32 transferKey => bytes32[]) private _queue; // record ids per (token, from, to, amount)
    mapping(bytes32 transferKey => uint256) private _head;

    event ThresholdSet(address indexed token, uint256 threshold);
    event VaspWalletSet(address indexed wallet, bytes32 indexed vaspId);
    event Precleared(
        bytes32 indexed recordId,
        address indexed token,
        address indexed from,
        address to,
        uint256 amount,
        bytes32 ivms101Hash,
        bytes32 originatorVasp,
        bytes32 beneficiaryVasp,
        uint64 expiry
    );
    event Consumed(bytes32 indexed recordId, address indexed token, address indexed from, address to, uint256 amount);

    error ZeroValue();
    error RecordExists(bytes32 recordId);
    error BadExpiry(uint64 expiry);

    constructor(address admin) ModuleBase(admin) {}

    function setThreshold(address token, uint256 threshold) external onlyRole(DEFAULT_ADMIN_ROLE) {
        thresholdOf[token] = threshold;
        emit ThresholdSet(token, threshold);
    }

    function setVaspWallet(address wallet, bytes32 vaspId) external onlyRole(VASP_REGISTRAR_ROLE) {
        if (wallet == address(0)) revert ZeroValue();
        vaspOf[wallet] = vaspId;
        emit VaspWalletSet(wallet, vaspId);
    }

    /// @notice Pre-clear one transfer with its Travel Rule data (hash only).
    function preclear(
        address token,
        address from,
        address to,
        uint256 amount,
        bytes32 ivms101Hash,
        bytes32 originatorVasp,
        bytes32 beneficiaryVasp,
        uint64 expiry,
        uint256 nonce
    ) external onlyRole(OPERATOR_ROLE) returns (bytes32 recordId) {
        if (token == address(0) || from == address(0) || to == address(0) || amount == 0 || ivms101Hash == 0) {
            revert ZeroValue();
        }
        if (expiry <= block.timestamp) revert BadExpiry(expiry);
        recordId = keccak256(abi.encode(token, from, to, amount, nonce));
        if (_records[recordId].token != address(0)) revert RecordExists(recordId);
        _records[recordId] =
            Record(token, from, to, amount, ivms101Hash, originatorVasp, beneficiaryVasp, expiry, false);
        _queue[_key(token, from, to, amount)].push(recordId);
        emit Precleared(recordId, token, from, to, amount, ivms101Hash, originatorVasp, beneficiaryVasp, expiry);
    }

    // ------------------------------------------------------------- module

    function moduleCheck(address from, address to, uint256 value, address compliance) external view returns (bool) {
        address token = IModularComplianceView(compliance).getTokenBound();
        if (!_required(token, from, to, value)) return true;
        return _firstValid(_key(token, from, to, value)) != 0;
    }

    function moduleTransferAction(address from, address to, uint256 value) external onlyBoundCompliance {
        address token = IModularComplianceView(msg.sender).getTokenBound();
        if (!_required(token, from, to, value)) return;
        bytes32 k = _key(token, from, to, value);
        bytes32 id = _firstValid(k);
        // Forced transfers (restitution, wallet recovery) skip moduleCheck and may have no record.
        if (id == 0) return;
        _records[id].consumed = true;
        bytes32[] storage q = _queue[k];
        uint256 h = _head[k];
        while (h < q.length && (_records[q[h]].consumed || _records[q[h]].expiry < block.timestamp)) ++h;
        _head[k] = h;
        emit Consumed(id, token, from, to, value);
    }

    function name() external pure returns (string memory) {
        return "EigenGoldTravelRuleModule";
    }

    // ----------------------------------------------------------------- view

    function getRecord(bytes32 recordId) external view returns (Record memory) {
        return _records[recordId];
    }

    function isRequired(address token, address from, address to, uint256 value) external view returns (bool) {
        return _required(token, from, to, value);
    }

    // ------------------------------------------------------------- internal

    function _required(address token, address from, address to, uint256 value) private view returns (bool) {
        if (from == address(0)) return false; // mint
        uint256 t = thresholdOf[token];
        if (t == 0 || value < t) return false;
        return vaspOf[from] != 0 || vaspOf[to] != 0;
    }

    function _firstValid(bytes32 k) private view returns (bytes32) {
        bytes32[] storage q = _queue[k];
        for (uint256 i = _head[k]; i < q.length; ++i) {
            Record storage r = _records[q[i]];
            if (!r.consumed && r.expiry >= block.timestamp) return q[i];
        }
        return 0;
    }

    function _key(address token, address from, address to, uint256 amount) private pure returns (bytes32) {
        return keccak256(abi.encode(token, from, to, amount));
    }
}
