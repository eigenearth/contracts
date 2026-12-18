// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

/// @notice ERC-3643 claim topics an EigenGold holder's ONCHAINID must carry,
/// each signed by a trusted claim issuer. Hashed names avoid clashes with
/// other issuers' small-integer topics.
library ClaimTopics {
    /// Identity verified (KYC for individuals, KYB for entities).
    uint256 internal constant KYC = uint256(keccak256("eigengold.claim.kyc"));
    /// AML/CTF and sanctions screening passed and current.
    uint256 internal constant AML = uint256(keccak256("eigengold.claim.aml"));
    /// Wholesale / professional / accredited investor status.
    uint256 internal constant QUALIFIED_INVESTOR = uint256(keccak256("eigengold.claim.qualified-investor"));
    /// A miner party to a delivery letter or agreement for this vintage (any metal, D18).
    uint256 internal constant MINER = uint256(keccak256("eigengold.claim.miner"));
    /// An EigenGold-controlled contract (Issuer escrows, settlement, service).
    uint256 internal constant SPV_CONTRACT = uint256(keccak256("eigengold.claim.spv-contract"));
}
