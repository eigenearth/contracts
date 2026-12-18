// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {AccessControlDefaultAdminRulesUpgradeable} from
    "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlDefaultAdminRulesUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {EIP712Upgradeable} from "@openzeppelin/contracts-upgradeable/utils/cryptography/EIP712Upgradeable.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

import {ICustodyBacking} from "./RegistryTypes.sol";

/// @title CustodyAttestor
/// @notice The backing of a Custodied series (docs/GOLD_NOTES_PLAN.md §7.3): Notes or receipts
/// over an asset held outside the chain, for example listed shares in a custodian's CHESS HIN or
/// bonds in an ICSD. The custodian's k-of-m signers sign each custody statement (EIP-712, EOA or
/// ERC-1271), as for the D24 vault receipts. The Registry issues new holdings of the series only
/// while supply stays within the latest statement, and a statement older than `maxAge` counts as
/// zero, so issuance fails closed when the custodian stops reporting.
/// @custom:security-contact security@eigenearth.xyz
contract CustodyAttestor is
    ICustodyBacking,
    AccessControlDefaultAdminRulesUpgradeable,
    EIP712Upgradeable,
    UUPSUpgradeable
{
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    bytes32 public constant STATEMENT_TYPEHASH = keccak256(
        "CustodyStatement(uint64 security,bytes32 custodian,uint256 amount,uint64 asOf,bytes32 statementHash,uint64 deadline)"
    );

    struct CustodyStatement {
        uint64 security;
        bytes32 custodian;
        uint256 amount;
        uint64 asOf;
        bytes32 statementHash; // hash of the custodian's statement (holdings report, MT535 …)
        uint64 deadline;
    }

    struct Config {
        bytes32 custodian;
        uint8 threshold;
        uint32 signerCount;
        uint64 maxAge;
        uint64 asOf;
        uint256 amount;
    }

    /// @custom:storage-location erc7201:eigengold.storage.CustodyAttestor
    struct AttestorStorage {
        mapping(uint64 => Config) config;
        mapping(uint64 => mapping(address => bool)) signer;
    }

    // keccak256(abi.encode(uint256(keccak256("eigengold.storage.CustodyAttestor")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_SLOT = 0xf7c53a57b6f26b7f22158f209e1f29e08de64a71b2525bad0d25134ef2775e00;

    event Configured(uint64 indexed security, bytes32 custodian, uint8 threshold, uint64 maxAge);
    event SignerSet(uint64 indexed security, address indexed signer, bool active);
    event Attested(uint64 indexed security, uint256 amount, uint64 asOf, bytes32 statementHash);

    error ZeroValue();
    error Expired();
    error Stale();
    error WrongCustodian();
    error BadSigners();
    error BelowThreshold(uint256 got, uint256 need);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin, uint48 adminDelay) external initializer {
        if (admin == address(0)) revert ZeroValue();
        __AccessControlDefaultAdminRules_init(adminDelay, admin);
        __EIP712_init("EigenGold CustodyAttestor", "1");
    }

    function configure(uint64 security, bytes32 custodian, uint8 threshold, uint64 maxAge)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (custodian == bytes32(0) || threshold == 0 || maxAge == 0) revert ZeroValue();
        Config storage c = _s().config[security];
        if (c.signerCount != 0 && threshold > c.signerCount) revert BelowThreshold(c.signerCount, threshold);
        (c.custodian, c.threshold, c.maxAge) = (custodian, threshold, maxAge);
        emit Configured(security, custodian, threshold, maxAge);
    }

    function setSigner(uint64 security, address signer_, bool active) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (signer_ == address(0)) revert ZeroValue();
        AttestorStorage storage $ = _s();
        Config storage c = $.config[security];
        if ($.signer[security][signer_] == active) return;
        $.signer[security][signer_] = active;
        c.signerCount = active ? c.signerCount + 1 : c.signerCount - 1;
        if (c.signerCount < c.threshold) revert BelowThreshold(c.signerCount, c.threshold);
        emit SignerSet(security, signer_, active);
    }

    /// @notice Submit a custody statement signed by k distinct registered signers (sorted
    /// ascending). Anyone may submit; only the signatures count. Statements only move forward.
    function submit(CustodyStatement calldata st, address[] calldata signers, bytes[] calldata sigs) external {
        if (block.timestamp > st.deadline) revert Expired();
        AttestorStorage storage $ = _s();
        Config storage c = $.config[st.security];
        if (c.custodian == bytes32(0) || st.custodian != c.custodian) revert WrongCustodian();
        if (st.asOf <= c.asOf || st.asOf > block.timestamp) revert Stale();
        if (signers.length != sigs.length) revert BadSigners();
        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    STATEMENT_TYPEHASH, st.security, st.custodian, st.amount, st.asOf, st.statementHash, st.deadline
                )
            )
        );
        address last;
        for (uint256 i; i < signers.length; ++i) {
            address s = signers[i];
            if (s <= last || !$.signer[st.security][s]) revert BadSigners();
            if (!SignatureChecker.isValidSignatureNow(s, digest, sigs[i])) revert BadSigners();
            last = s;
        }
        if (signers.length < c.threshold) revert BelowThreshold(signers.length, c.threshold);
        (c.amount, c.asOf) = (st.amount, st.asOf);
        emit Attested(st.security, st.amount, st.asOf, st.statementHash);
    }

    /// @inheritdoc ICustodyBacking
    function attested(uint64 security) external view returns (uint256) {
        Config storage c = _s().config[security];
        if (c.asOf == 0 || block.timestamp > c.asOf + c.maxAge) return 0;
        return c.amount;
    }

    function config(uint64 security) external view returns (Config memory) {
        return _s().config[security];
    }

    function domainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    function _s() private pure returns (AttestorStorage storage $) {
        assembly {
            $.slot := STORAGE_SLOT
        }
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}
}
