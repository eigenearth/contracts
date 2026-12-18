// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {IERC3643Token} from "../../interfaces/IERC3643.sol";
import {HoldbackEscrow} from "../../HoldbackEscrow.sol";
import {Stage} from "./ICommoditySeries.sol";

enum Election {
    None,
    Cash,
    Roll
}

/// Only these four are defaults (D5). Bit i of `defaults` = reason i.
enum DefaultReason {
    None,
    UnpaidMakeWhole,
    Insolvency,
    Misreporting,
    Sanctions
}

/// Force majeure causes. Price, cost and finance cannot be expressed (DL 3.3).
enum FmCause {
    Cyclone,
    Flood,
    Fire,
    Earthquake,
    War,
    GovernmentOrder,
    Other
}

/// Fixed when the series is listed; never changed afterwards (R-3).
struct Terms {
    uint16 holdbackBps; // 1000 (D2)
    uint16 commissionBps; // 200 (D15), taken from the miner's share
    uint16 burnCommissionBps; // 200 (D15), on conversion; never on EEAU swaps
    uint16 makeWholeBps; // 10500 (D5)
    uint16 rollBps; // 11000 (D5)
    uint16 fmCapDays; // 90 (D5)
    uint64 deliveryDate; // 30 June, UTC (G2)
    uint64 graceEnd; // 30 Sept
    uint64 makeWholeDue; // graceEnd + 10 business days (G3)
    uint64 topUpDue; // 31 Dec
}

struct Series {
    bool listed;
    Stage stage;
    uint16 maxFmDays;
    IERC3643Token token;
    HoldbackEscrow escrow;
    IERC20 asset; // settlement asset (EEAU for gold)
    uint256 one;
    uint256 assetOne;
    bytes32 seriesId;
    bytes32 treasuryVintageId;
    Terms terms;
    uint256 issued; // Σ minted on this chain (incl. Holdback and commission)
    uint256 remoteSupply; // attested supply bridged to other chains
    uint256 converted; // tokens burned by holders' own conversion
    uint256 holderGold; // units credited to tokenholders
    uint256 rollPending; // rolled ounces not yet paid to this series' holders (G4)
    uint256 cashPending; // make-whole / Top-Up cash not yet turned into metal (G8)
    uint256 funded; // settlement asset received (asset units)
    uint256 paidOut; // settlement asset paid (asset units)
    uint256 commissionAccrued; // burn commission held for the Treasury (asset units)
    uint256 excessForTreasury; // D21(f): excess and royalty surplus credited, owed on to the Treasury
    uint256 excessTransferred; // moved to the Treasury's account (attested)
    // ── D24 automatic roll (appended; upgrade-safe at the end of a struct held in a mapping) ──
    uint256 vaulted; // counted metal the vault has confirmed by signed receipt (token units)
    uint256 rolled; // tokens rolled 1:1 into the settlement asset before settlement
    address minter; // mints the settlement asset against the vault (EEAUFacility for gold); 0 = funded by hand
    RollRound round;
}

/// One roll round: every eligible holder rolls the same fraction num/den of its
/// balance, while the vintage's transfers are paused (VaultRoll.sol).
struct RollRound {
    bool active;
    bool pausedByRoll; // we paused the token; we unpause it
    uint64 id;
    uint64 startedAt;
    uint32 visited; // holders processed (each may round down by < 1 base unit)
    uint256 num; // metal rolled this round (token units)
    uint256 den; // eligible supply when the round started
    uint256 burned;
}

/// The vault's signed receipt for allocated metal from one refiner lot (EIP-712).
struct VaultReceipt {
    bytes32 vaultId; // the registered vault holding the bars (VaultLedger; amended 19 Nov 2026)
    bytes32 commodity;
    uint16 vintage;
    uint256 mineTokenId;
    bytes32 lotId;
    uint256 amount; // token units of the series
    bytes32 barListHash; // hash of the bar list (serials, fine weights) held in the vault
    uint64 receivedAt;
    uint64 deadline;
}

/// @notice Where vault receipts are verified (D24 as amended 18 Nov 2026, audit #5): the VaultLedger,
/// which requires k distinct signers of the named vault (default 2) and the issuer's approval
/// (k' issuer approvers, default 1; amended 19 Nov 2026).
struct VaultQuorum {
    address ledger; // the VaultLedger: the ONE vault-signer registry, EIP-712 domain, lot book and threshold
}

/// @notice A maker/checker proposal to force-finish an incomplete roll round.
struct ForceProposal {
    bytes32 id;
    address proposer;
    uint64 proposedAt;
    uint64 round;
    bytes32 ref;
}

struct Position {
    bool admitted;
    Election election;
    uint8 defaults;
    uint16 fmDays;
    address wallet;
    bytes32 agreementId;
    uint256 issued;
    uint256 remoteIssued; // issued by this service's twin on another chain (D12 cap)
    uint256 holdback;
    uint256 commission;
    uint256 delivered; // counted against the obligation
    uint256 excess; // credited above the obligation; goes to the Treasury (D21(f))
    uint256 makeWholeOz;
    uint256 rolledOz;
    uint256 shortfall; // fixed at settlement
}

struct Claim {
    uint256 shares; // tokens converted
    uint256 debt; // units already paid against them
}
