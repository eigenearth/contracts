// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

/// @title RegistryTypes
/// @notice Shared types for the EigenGold Registry suite (docs/GOLD_NOTES_PLAN.md §7, D28):
/// one register for every security RCH (or any issuer) puts on it: EigenGold Notes in their
/// two forms, conventional notes, shares, units, and receipts over assets held off-chain.
/// No personal information is ever stored: accounts carry a salted commitment to the
/// registration record kept by the Registrar off-chain, and a name only if the holder chooses.

/// @notice What kind of security a series is (for display and for the Series Supplement).
enum SecurityKind {
    Note, // EigenGold Vault Notes, Gold Notes, conventional notes
    Share,
    Unit,
    Bond,
    Warrant,
    Right,
    Other
}

/// @notice How a series is backed (plan §7.3).
enum Mode {
    Native, // the Registry entry is the security (shares, conventional notes, units)
    TwoForm, // the same series also exists as a token; NoteForms holds the token form's backing 1:1
    Custodied // a receipt over an asset held off-chain; supply capped by k-of-m custody statements

}

/// @notice Whether the chain is the register itself or a copy of one kept elsewhere.
enum RecordMode {
    Definitive,
    Mirror
}

enum SecurityStatus {
    None,
    Active,
    Suspended,
    Matured,
    Cancelled
}

enum AccountKind {
    Individual,
    Joint,
    Company,
    Trustee,
    Partnership,
    Nominee, // a custodian or nominee holding for its clients
    ExternalSubregister, // a CSD's total holding (CHESS, CDN, Austraclear, an ICSD, DTC)
    IssuerTreasury,
    Unallocated // rounding remainders held for holders

}

/// @notice Who may instruct movements out of an account (CHESS-style sponsorship).
enum ControllerKind {
    Registrar, // issuer-sponsored: only the Registrar, on the holder's instruction
    Participant, // sponsored by a broker or custodian admitted by the Registrar
    Self // the holder signs EIP-712 instructions with its own key (EOA or ERC-1271)

}

enum AccountStatus {
    None,
    Active,
    Locked, // compliance hold or reconciliation break: nothing moves out by transfer
    Transmission, // death, bankruptcy, merger in progress
    Closed
}

/// @notice Why a holding moved. Every movement carries one, plus the hash of its off-chain instruction.
enum Reason {
    Issue,
    Transfer,
    OffMarket,
    Settlement,
    SubregisterMove,
    ConvertIn, // token form -> Note form
    ConvertOut, // Note form -> token form
    CorporateAction,
    Transmission,
    Rectification,
    Cancel,
    Redemption
}

enum LockKind {
    Settlement,
    Pledge,
    CourtOrder,
    Enforcement,
    Escrow
}

/// @notice Parameters for a new series (one Series Supplement under the Note Deed Poll).
struct SecurityParams {
    SecurityKind kind;
    Mode mode;
    RecordMode record;
    uint8 decimals;
    address module; // TwoForm: NoteForms; Custodied: the custody backing oracle; Native: zero
    bytes32 code; // series code (D25): "EEAU", "EEAU2028", "RCHUSD29" …
    bytes32 form; // "N" for a Note form; "" for native securities
    bytes32 isin; // ASCII, left-aligned; zero until allocated
    bytes32 currency; // "XAU", "USD", "AUD" …
    bytes32 termsHash; // keccak256 of the signed Series Supplement (its CID is emitted)
    uint256 minHolding; // base units; D28: the ounce equivalent of US$10 for gold Notes
    uint256 eligibilityMask; // bits an account must carry to receive (selling restrictions)
    uint64 maturity; // 0 = none
}

struct Security {
    SecurityStatus status;
    SecurityKind kind;
    Mode mode;
    RecordMode record;
    uint8 decimals;
    bool frozen; // a corporate action is running: no transfers, no conversions
    bool windDown; // the Holder Trustee's wind-down mode (plan §4.3)
    address module;
    bytes32 code;
    bytes32 form;
    bytes32 isin;
    bytes32 currency;
    bytes32 termsHash;
    uint256 minHolding;
    uint256 eligibilityMask;
    uint256 supply;
    uint64 maturity;
    uint256 tradingUnit; // D30: moves to or from an exchange subregister (CHESS, CDS) are whole multiples; 0 = none
}

struct Account {
    AccountStatus status;
    AccountKind kind;
    ControllerKind controller;
    bool named;
    uint32 version; // bumped on every change of the registration record
    bytes32 participant; // sponsoring participant (ControllerKind.Participant)
    address selfKey; // ControllerKind.Self
    bytes32 commitment; // keccak256(canonical registration record ‖ salt), kept by the Registrar
    bytes32 fallbackWalletHash; // keccak256(abi.encode(accountId, wallet, salt)); 0 = none
    uint256 eligibility; // bits set by compliance (wholesale, selling-restriction category …)
}

struct Lock {
    uint64 security;
    bool active;
    LockKind kind;
    uint64 expiry; // 0 = none; after it anyone may release
    address owner; // the module or officer that placed it; only it may settle it
    bytes32 account;
    uint256 amount;
    bytes32 ref;
}

/// @notice The custody backing a Custodied series (CustodyAttestor).
interface ICustodyBacking {
    /// @return amount The latest attested custody holding for the series, or 0 if stale.
    function attested(uint64 security) external view returns (uint256 amount);
}
