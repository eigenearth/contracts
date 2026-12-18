// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {AccessControlDefaultAdminRulesUpgradeable} from
    "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlDefaultAdminRulesUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {EIP712Upgradeable} from "@openzeppelin/contracts-upgradeable/utils/cryptography/EIP712Upgradeable.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {IReserveOracle} from "./ISimpleToken.sol";

/// @notice The part of EigenToken the ledger uses to mint EEAU for a vintage roll.
interface IEigenTokenMint {
    function mintWithRef(address to, uint256 amount, bytes32 ref) external;
}

/// @notice The parts of EEAUFacility the ledger uses (contracts/src/EEAUFacility.sol).
interface IEEAUFacilityBacking {
    function attestVault(uint256 vaultOz, bytes32 ref) external;
    function backing() external view returns (uint256);
}

/// @notice The parts of EEAUFacilityV3 the ledger uses for physical redemptions (SR-03).
interface IEEAUFacilityRedemptions {
    function releaseRedemption(bytes32 ref, uint256 amount) external returns (uint256);
    function pendingPhysical() external view returns (uint256);
}

/// @notice The parts of TokenBridge the ledger reads (as BridgedReserveOracle reads them).
interface IBridgeFlowsV {
    struct Asset {
        address token;
        bool enabled;
        uint256 dailyMintLimit;
        uint256 largeTransferThreshold;
        uint256 mintedDay;
        uint256 mintedToday;
        uint256 sentOut;
        uint256 receivedIn;
    }

    function assetOf(address token) external view returns (bytes32);
    function getAsset(bytes32 assetId) external view returns (Asset memory);
}

/// @title VaultLedgerV2
/// @notice The second implementation of the VaultLedger proxy: VaultLedger plus the security review's fixes
/// (docs/SECURITY_REVIEW.md v0.2), by UUPS upgrade through the 24-hour timelock after launch; the launch deploys
/// src/simple/VaultLedger.sol unchanged. New in V2 (8 December 2026):
///   - **SR-01.** {confirmRelease} checks that the reserve left covers local EEAU supply PLUS EEAU bridged out
///     LESS EEAU bridged in (TokenBridge `sentOut`/`receivedIn`, set with {setBridge}), so metal backing EEAU that
///     now sits on another chain cannot be released.
///   - **SR-03.** With the redemption hook on (EEAUFacilityV3), a release tells the facility which redemption it
///     delivers (`ref`), so the facility's reservation of those ounces falls exactly when the bars leave; the
///     check also counts ounces still reserved for other redemptions.
///   - **SR-09.** {reattest}: the lot operator re-pushes the unchanged holdings to the facility, so a quiet week
///     does not block minting and withdrawals (StaleAttestation).
/// Storage: two fields appended at the end of the ERC-7201 struct (nothing before them moves).
/// Below, V1's description, unchanged:
///
/// (V1) The vault's own signed record of every movement of metal INTO and OUT OF the vault
/// (D24), and the reserve oracle for the vault token (EEAU).
///   - In: an EIP-712 `VaultReceipt` (the same fields as D24's receipt in VaultRoll.sol)
///     for allocated bars received from one refiner lot.
///   - Out: an EIP-712 `VaultRelease` for bars leaving the vault (a physical redemption or a
///     vault sale), with a reason and a redemption or order reference.
/// Anyone may submit a signed message. It counts only with BOTH (amended 19 Nov 2026, owner):
///   - k distinct signers of the NAMED VAULT (`vaultId` in the message): each custodian (an
///     intended vault provider, or RCH's own internal vault) is registered by the admin with its
///     own signer set and its own k; a signer belongs to exactly one vault, so one custodian's
///     keys can never attest bars held by another; and
///   - the ISSUER'S APPROVAL: k' distinct issuer approvers (Reserve Capital Holdings' own keys,
///     a Ledger or a Safe; default k' = 1) signing the SAME digest. An approver is never a vault
///     signer. The custodian attests possession; the issuer approves issuance; neither alone
///     can mint EEAU or release bars.
/// Signers are EOAs, or contract wallets or multisigs through ERC-1271. A message can't be replayed
/// (its digest is marked used), and a lot can't be over-confirmed (receipts per lot are
/// capped at the refiner-credited amount the operator opened for that lot; releases per lot
/// can't exceed what THAT VAULT holds of the lot). Holdings are kept per vault and per commodity;
/// the reserve check uses the commodity total. Nothing is recorded while metal is in transit (D24(g)).
///
/// Supply tie for EEAU (when `eeau` and the commodity are configured):
///   - EEAU mints check `reserveOf(eeau)`, which this ledger answers: attested vault holdings
///     plus the EEAUFacility's approved-token backing (XAUT, PAXG …);
///   - a release must leave EEAU totalSupply ≤ that reserve, so the matching EEAU must be
///     burned before (or in the same transaction as) the release; otherwise it reverts.
/// When a facility is set, every change of holdings is pushed to it with `attestVault`, so the
/// facility and the ledger always agree (the ledger holds the facility's ATTESTOR role).
/// @custom:security-contact security@eigenearth.xyz
contract VaultLedgerV2 is
    IReserveOracle,
    AccessControlDefaultAdminRulesUpgradeable,
    EIP712Upgradeable,
    UUPSUpgradeable
{
    /// @notice Opens a refiner lot for receipts, up to the refiner-credited amount (the back end).
    bytes32 public constant LOT_OPERATOR_ROLE = keccak256("LOT_OPERATOR_ROLE");
    /// @notice Authorises upgrades. Held by the timelock.
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice The guardian (the owner's Safe; owner, 4 December 2026): revokes an operational role at once, without
    /// the timelock. It can't grant, upgrade or touch the admin; granting stays the timelock's (its delay).
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @notice The guardian may not revoke this role (the admin's and the upgrader's stay with the timelock).
    error GuardianCannotRevoke(bytes32 role);
    /// @notice A vintage series contract (CommodityDeliveryService, D24). It passes the vault's
    /// k-of-m receipt through `confirmSeriesReceipt`; this ledger is the ONE vault-signer registry,
    /// EIP-712 domain, used-set and lot book (audit #5), and mints the matching EEAU for the roll.
    bytes32 public constant SERIES_ROLE = keccak256("SERIES_ROLE");

    /// @notice D24's receipt type, with the vault that holds the bars (amended 19 Nov 2026).
    bytes32 public constant RECEIPT_TYPEHASH = keccak256(
        "VaultReceipt(bytes32 vaultId,bytes32 commodity,uint16 vintage,uint256 mineTokenId,bytes32 lotId,uint256 amount,bytes32 barListHash,uint64 receivedAt,uint64 deadline)"
    );
    /// @notice The matching release type.
    bytes32 public constant RELEASE_TYPEHASH = keccak256(
        "VaultRelease(bytes32 vaultId,bytes32 commodity,uint16 vintage,uint256 mineTokenId,bytes32 lotId,uint256 amount,bytes32 barListHash,bytes32 reason,bytes32 ref,uint64 releasedAt,uint64 deadline)"
    );

    /// @notice Bars received from a refiner lot (D24 VaultReceipt).
    struct VaultReceipt {
        bytes32 vaultId; // the registered vault that holds the bars; its signers sign
        bytes32 commodity;
        uint16 vintage;
        uint256 mineTokenId;
        bytes32 lotId;
        uint256 amount; // in the commodity's ledger units (= the vault token's units)
        bytes32 barListHash;
        uint64 receivedAt;
        uint64 deadline;
    }

    /// @notice Bars leaving the vault.
    struct VaultRelease {
        bytes32 vaultId; // the registered vault the bars leave
        bytes32 commodity;
        uint16 vintage;
        uint256 mineTokenId;
        bytes32 lotId;
        uint256 amount;
        bytes32 barListHash; // the bars released
        bytes32 reason; // e.g. "REDEMPTION", "VAULT_SALE"
        bytes32 ref; // redemption or order reference
        uint64 releasedAt;
        uint64 deadline;
    }

    /// @notice A registered vault (custodian): its own signer set and threshold.
    struct Vault {
        bool registered;
        bool active; // false: no new receipts (releases still allowed, to wind down)
        uint8 threshold; // k of this vault's signers; 0 = the default, 2
        uint32 signerCount;
        bytes32 metadataHash; // hash of the custodian's off-chain record (name, address, terms)
    }

    /// @custom:storage-location erc7201:eigengold.storage.VaultLedger
    struct LedgerStorage {
        mapping(address signer => bool) legacyVaultSigner; // retired 19 Nov 2026: signers are per vault
        mapping(bytes32 digest => bool) used;
        mapping(bytes32 commodity => uint256) holdings;
        mapping(bytes32 commodity => uint64) updatedAt;
        mapping(bytes32 lotKey => uint256) lotCap;
        mapping(bytes32 lotKey => uint256) lotIn;
        mapping(bytes32 lotKey => uint256) lotOut;
        address eeau;
        bytes32 eeauCommodity;
        address facility;
        uint32 legacySignerCount; // retired 19 Nov 2026
        uint8 legacyThreshold; // retired 19 Nov 2026
        // ---- appended 19 Nov 2026 (per-vault signers, issuer approval)
        mapping(address signer => bytes32) signerVault; // the ONE vault a signer belongs to (0 = none)
        mapping(bytes32 vaultId => Vault) vaults;
        mapping(bytes32 vaultId => mapping(bytes32 commodity => uint256)) vaultHoldings;
        mapping(bytes32 lotKey => mapping(bytes32 vaultId => uint256)) lotHeld; // in the vault now
        mapping(address approver => bool) issuerApprover;
        uint32 approverCount;
        uint8 approverThreshold; // k' of the issuer approvers; 0 = the default, 1
        // ---- appended 8 Dec 2026 (V2, security review SR-01, SR-03)
        address bridge; // the TokenBridge whose EEAU flows count in the release check; 0 = none
        bool redemptionHook; // true: releases report their ref to the facility (EEAUFacilityV3)
    }

    /// @notice Default k: two distinct signers of the named vault per receipt or release.
    uint256 public constant DEFAULT_THRESHOLD = 2;
    /// @notice Default k': one issuer approver per receipt or release.
    uint256 public constant DEFAULT_ISSUER_THRESHOLD = 1;

    /// @dev keccak256(abi.encode(uint256(keccak256("eigengold.storage.VaultLedger")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_SLOT = 0x1a018950bfaac94f6121467f9fc166af068a36d8e50adf4fa8094dfe9b386700;

    function _s() private pure returns (LedgerStorage storage $) {
        assembly ("memory-safe") {
            $.slot := STORAGE_SLOT
        }
    }

    /// @notice A vault registered or updated.
    event VaultSet(bytes32 indexed vaultId, bool active, bytes32 metadataHash);
    /// @notice A vault signer registered or revoked.
    event VaultSignerSet(bytes32 indexed vaultId, address indexed signer, bool indexed active);
    /// @notice An issuer approver registered or revoked.
    event IssuerApproverSet(address indexed approver, bool indexed active);
    /// @notice k' changed.
    event IssuerThresholdSet(uint8 threshold, uint32 approvers);
    /// @notice A lot opened (or its cap changed) from the refiner credit.
    event LotOpened(bytes32 indexed commodity, bytes32 indexed lotKey, bytes32 indexed lotId, uint256 cap);
    /// @notice Metal received into the vault.
    event VaultReceiptConfirmed(
        bytes32 indexed commodity,
        bytes32 indexed lotId,
        bytes32 indexed digest,
        bytes32 vaultId,
        uint256 amount,
        bytes32 barListHash,
        address[] signers,
        uint256 holdingsAfter
    );
    /// @notice Metal released from the vault.
    event VaultReleaseConfirmed(
        bytes32 indexed commodity,
        bytes32 indexed lotId,
        bytes32 indexed digest,
        bytes32 vaultId,
        uint256 amount,
        bytes32 reason,
        bytes32 ref,
        address[] signers,
        uint256 holdingsAfter
    );
    /// @notice k changed.
    event VaultThresholdSet(bytes32 indexed vaultId, uint8 threshold, uint32 signers);
    /// @notice Metal recorded by a series' own verified vault receipt (D24 roll), and EEAU minted for it.
    event SeriesMetalRecorded(
        address indexed series, bytes32 indexed digest, address indexed to, uint256 amount, uint256 holdingsAfter
    );
    /// @notice The vault token, its commodity and the facility set.
    event VaultTokenSet(address indexed eeau, bytes32 indexed commodity, address indexed facility);

    /// @notice The signer is neither a registered vault signer nor an issuer approver.
    error NotVaultSigner(address signer);
    /// @notice The signer belongs to a different vault from the one named in the message.
    error WrongVault(address signer, bytes32 signerVault);
    /// @notice Fewer valid signatures of the named vault than its threshold.
    error TooFewSignatures(uint256 got, uint256 need);
    /// @notice Fewer issuer approvals than k' (the issuer has not approved).
    error NoIssuerApproval(uint256 got, uint256 need);
    /// @notice The vault is not registered.
    error UnknownVault(bytes32 vaultId);
    /// @notice The vault is not active: no new receipts.
    error VaultInactive(bytes32 vaultId);
    /// @notice An issuer approver can't be a vault signer, nor a vault signer an approver.
    error RoleConflict(address who);
    /// @notice The signer already belongs to another vault.
    error SignerInOtherVault(address signer, bytes32 vaultId);
    /// @notice Signers must be strictly ascending by address (no duplicates).
    error SignersNotSorted();
    /// @notice signers and sigs differ in length.
    error LengthMismatch();
    /// @notice Revoking this signer (or approver) would leave fewer than the threshold.
    error BelowThreshold(uint256 signers, uint256 threshold);
    /// @notice k must be at least 1 and at most the number of registered signers (or approvers).
    error BadThreshold(uint256 threshold, uint256 signers);
    /// @notice The signature does not verify for the signer.
    error BadSignature();
    /// @notice The message was used already.
    error AlreadyUsed(bytes32 digest);
    /// @notice The message is past its deadline, or dated in the future.
    error Expired();
    /// @notice A zero field where one is required.
    error ZeroValue();
    /// @notice The receipt would take the lot above its refiner-credited cap.
    error ExceedsLot(bytes32 lotKey, uint256 amount, uint256 room);
    /// @notice The release exceeds what the named vault holds of the lot.
    error ExceedsHoldings(uint256 amount, uint256 available);
    /// @notice After the release, EEAU supply would exceed its reserve: burn the EEAU first.
    error WouldUnderBack(uint256 supply, uint256 reserve);
    /// @notice `reserveOf` asked for a token that is not the configured vault token.
    error UnknownToken(address token);

    /// @notice V2: the bridge set (SR-01).
    event BridgeSet(address indexed bridge);
    /// @notice V2: the redemption hook switched (SR-03).
    event RedemptionHookSet(bool on);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice Initialise behind a proxy.
    /// @param admin The single default admin (Safe + Timelock).
    /// @param adminDelay The two-step admin hand-over delay.
    function initialize(address admin, uint48 adminDelay) external initializer {
        if (admin == address(0)) revert ZeroValue();
        __AccessControlDefaultAdminRules_init(adminDelay, admin);
        __EIP712_init("EigenGold VaultLedger", "1");
    }

    /// @notice The V2 step, in the upgrade's own transaction (`upgradeToAndCall(v2, initializeV2(bridge, hook))`),
    /// by the timelock. `bridge_` may be address(0) until a route is opened; `hook` must be true only once the
    /// facility runs EEAUFacilityV3 (it calls `releaseRedemption`).
    function initializeV2(address bridge_, bool hook) external reinitializer(2) onlyRole(DEFAULT_ADMIN_ROLE) {
        _s().bridge = bridge_;
        _s().redemptionHook = hook;
        emit BridgeSet(bridge_);
        emit RedemptionHookSet(hook);
    }

    /// @notice The implementation's version (V1 has no such function).
    function version() external pure returns (uint256) {
        return 2;
    }

    /// @notice The TokenBridge whose EEAU flows count in the release check (SR-01). Set it in the same timelock
    /// batch that opens a bridge route.
    function setBridge(address bridge_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _s().bridge = bridge_;
        emit BridgeSet(bridge_);
    }

    /// @notice Switch the redemption hook (SR-03): on only with EEAUFacilityV3 as the facility.
    function setRedemptionHook(bool on) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _s().redemptionHook = on;
        emit RedemptionHookSet(on);
    }

    /// @notice SR-09: re-push the unchanged vault-token holdings to the facility (refreshes its attestation).
    /// The lot operator's (the figure is the ledger's own; nothing changes but the timestamp).
    function reattest() external onlyRole(LOT_OPERATOR_ROLE) {
        LedgerStorage storage $ = _s();
        if ($.eeauCommodity == 0) revert ZeroValue();
        $.updatedAt[$.eeauCommodity] = uint64(block.timestamp);
        _push($.eeauCommodity, keccak256("REATTEST"));
    }

    /// @notice The bridge (SR-01) and whether the redemption hook is on (SR-03).
    function v2Config() external view returns (address bridge_, bool redemptionHook_) {
        return (_s().bridge, _s().redemptionHook);
    }

    /// @notice What the vault token's reserve must cover (SR-01, SR-03): local supply, plus EEAU bridged out less
    /// EEAU bridged in (never below zero), plus ounces reserved for physical redemptions (hook on).
    function eeauObligations() public view returns (uint256) {
        LedgerStorage storage $ = _s();
        if ($.eeau == address(0)) return 0;
        uint256 plus = IERC20($.eeau).totalSupply();
        uint256 inFlow;
        if ($.bridge != address(0)) {
            bytes32 id = IBridgeFlowsV($.bridge).assetOf($.eeau);
            if (id != 0) {
                IBridgeFlowsV.Asset memory a = IBridgeFlowsV($.bridge).getAsset(id);
                plus += a.sentOut;
                inFlow = a.receivedIn;
            }
        }
        if ($.redemptionHook && $.facility != address(0)) {
            plus += IEEAUFacilityRedemptions($.facility).pendingPhysical();
        }
        return plus > inFlow ? plus - inFlow : 0;
    }

    // ------------------------------------------------------------------ admin

    /// @notice Register or update a vault (a custodian). Deactivating it stops new receipts;
    /// releases from it still need its own signers and the issuer's approval.
    /// @param vaultId The vault's id (a short label, e.g. a custodian and site code).
    /// @param active True to accept receipts.
    /// @param metadataHash Hash of its off-chain record (custodian, site, vault terms).
    function setVault(bytes32 vaultId, bool active, bytes32 metadataHash) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (vaultId == 0) revert ZeroValue();
        Vault storage v = _s().vaults[vaultId];
        (v.registered, v.active, v.metadataHash) = (true, active, metadataHash);
        emit VaultSet(vaultId, active, metadataHash);
    }

    /// @notice Register or revoke one of a vault's signers (rotation = register the new key, then
    /// revoke the old). A signer belongs to exactly one vault and is never an issuer approver.
    /// @param vaultId The registered vault.
    /// @param signer The signer (EOA, or an ERC-1271 contract wallet or multisig).
    /// @param active True to register, false to revoke.
    function setVaultSigner(bytes32 vaultId, address signer, bool active) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (signer == address(0)) revert ZeroValue();
        LedgerStorage storage $ = _s();
        Vault storage v = $.vaults[vaultId];
        if (!v.registered) revert UnknownVault(vaultId);
        bytes32 cur = $.signerVault[signer];
        if (active) {
            if ($.issuerApprover[signer]) revert RoleConflict(signer);
            if (cur != vaultId) {
                if (cur != 0) revert SignerInOtherVault(signer, cur);
                $.signerVault[signer] = vaultId;
                v.signerCount += 1;
            }
        } else if (cur == vaultId) {
            // An inactive vault may lose its last keys (e.g. a compromised custodian).
            uint256 k = threshold(vaultId);
            if (v.active && v.signerCount - 1 < k) revert BelowThreshold(v.signerCount - 1, k);
            $.signerVault[signer] = 0;
            v.signerCount -= 1;
        }
        emit VaultSignerSet(vaultId, signer, active);
    }

    /// @notice The guardian's instant deregistration of a vault signer (a lost or compromised key), without the
    /// timelock. Unlike {setVaultSigner} it may leave the vault below its k: receipts and releases then fail closed
    /// until the timelock registers a new signer. Registering stays the timelock's.
    function guardianRemoveVaultSigner(bytes32 vaultId, address signer) external onlyRole(GUARDIAN_ROLE) {
        LedgerStorage storage $ = _s();
        if ($.signerVault[signer] != vaultId || vaultId == 0) revert UnknownVault(vaultId);
        $.signerVault[signer] = 0;
        $.vaults[vaultId].signerCount -= 1;
        emit VaultSignerSet(vaultId, signer, false);
    }

    /// @notice The guardian's instant deregistration of an issuer approver, without the timelock; may leave fewer
    /// approvers than k' (receipts and releases then fail closed). Registering stays the timelock's.
    function guardianRemoveIssuerApprover(address approver) external onlyRole(GUARDIAN_ROLE) {
        LedgerStorage storage $ = _s();
        if (!$.issuerApprover[approver]) revert ZeroValue();
        $.issuerApprover[approver] = false;
        $.approverCount -= 1;
        emit IssuerApproverSet(approver, false);
    }

    /// @notice Set a vault's k, the distinct signatures of its own signers each message needs.
    /// @param vaultId The registered vault.
    /// @param k 1 ≤ k ≤ that vault's registered signers.
    function setVaultThreshold(bytes32 vaultId, uint8 k) external onlyRole(DEFAULT_ADMIN_ROLE) {
        Vault storage v = _s().vaults[vaultId];
        if (!v.registered) revert UnknownVault(vaultId);
        if (k == 0 || k > v.signerCount) revert BadThreshold(k, v.signerCount);
        v.threshold = k;
        emit VaultThresholdSet(vaultId, k, v.signerCount);
    }

    /// @notice Register or revoke an issuer approver (RCH's own key, Ledger or Safe). Its
    /// signature over the same digest is required, with the vault's, on every receipt and release.
    /// @param approver The approver (EOA, or an ERC-1271 contract wallet or multisig).
    /// @param active True to register, false to revoke.
    function setIssuerApprover(address approver, bool active) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (approver == address(0)) revert ZeroValue();
        LedgerStorage storage $ = _s();
        if (active && !$.issuerApprover[approver]) {
            if ($.signerVault[approver] != 0) revert RoleConflict(approver);
            $.approverCount += 1;
        } else if (!active && $.issuerApprover[approver]) {
            uint256 k = issuerThreshold();
            if ($.approverCount - 1 < k) revert BelowThreshold($.approverCount - 1, k);
            $.approverCount -= 1;
        }
        $.issuerApprover[approver] = active;
        emit IssuerApproverSet(approver, active);
    }

    /// @notice Set k', the distinct issuer approvals each receipt and release needs.
    /// @param k 1 ≤ k ≤ registered approvers.
    function setIssuerThreshold(uint8 k) external onlyRole(DEFAULT_ADMIN_ROLE) {
        LedgerStorage storage $ = _s();
        if (k == 0 || k > $.approverCount) revert BadThreshold(k, $.approverCount);
        $.approverThreshold = k;
        emit IssuerThresholdSet(k, $.approverCount);
    }

    /// @notice A vault's effective k (default 2).
    function threshold(bytes32 vaultId) public view returns (uint256) {
        uint8 k = _s().vaults[vaultId].threshold;
        return k == 0 ? DEFAULT_THRESHOLD : k;
    }

    /// @notice The effective k' (default 1).
    function issuerThreshold() public view returns (uint256) {
        uint8 k = _s().approverThreshold;
        return k == 0 ? DEFAULT_ISSUER_THRESHOLD : k;
    }

    /// @notice Registered issuer approvers.
    function issuerApproverCount() external view returns (uint32) {
        return _s().approverCount;
    }

    /// @notice Set the vault token (EEAU), its commodity and the facility (address(0) = none).
    /// @param eeau_ The vault token.
    /// @param commodity The commodity it represents (e.g. "gold").
    /// @param facility_ The EEAUFacility, or address(0).
    function setVaultToken(address eeau_, bytes32 commodity, address facility_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        LedgerStorage storage $ = _s();
        $.eeau = eeau_;
        $.eeauCommodity = commodity;
        $.facility = facility_;
        emit VaultTokenSet(eeau_, commodity, facility_);
    }

    /// @notice Open a refiner lot for receipts, up to its refiner-credited amount.
    /// @param commodity The commodity.
    /// @param vintage The vintage year (0 for metal not from a vintage).
    /// @param mineTokenId The mine twin's token id (0 if none).
    /// @param lotId The refiner lot id.
    /// @param cap The refiner-credited amount, in ledger units.
    function openLot(bytes32 commodity, uint16 vintage, uint256 mineTokenId, bytes32 lotId, uint256 cap)
        external
        onlyRole(LOT_OPERATOR_ROLE)
    {
        if (commodity == 0 || lotId == 0) revert ZeroValue();
        bytes32 k = lotKey(commodity, vintage, mineTokenId, lotId);
        if (cap < _s().lotIn[k]) revert ExceedsLot(k, cap, 0);
        _s().lotCap[k] = cap;
        emit LotOpened(commodity, k, lotId, cap);
    }

    // ------------------------------------------------------------- movements

    /// @notice Record bars received into the vault. Anyone may submit; it counts only with
    /// `threshold(r.vaultId)` distinct signers of that vault AND `issuerThreshold()` issuer approvers.
    /// @param r The receipt.
    /// @param signers The vault signers and issuer approvers together, strictly ascending by address.
    /// @param sigs Their signatures, same order (ECDSA, or ERC-1271 bytes for a contract signer).
    /// @return digest The EIP-712 digest, now marked used.
    function confirmReceipt(VaultReceipt calldata r, address[] calldata signers, bytes[] calldata sigs)
        external
        returns (bytes32 digest)
    {
        if (r.commodity == 0 || r.lotId == 0 || r.amount == 0 || r.barListHash == 0) revert ZeroValue();
        if (block.timestamp > r.deadline || r.receivedAt > block.timestamp) revert Expired();
        digest = receiptDigest(r);
        _verify(r.vaultId, signers, digest, sigs, true);
        LedgerStorage storage $ = _s();
        bytes32 k = lotKey(r.commodity, r.vintage, r.mineTokenId, r.lotId);
        uint256 room = $.lotCap[k] > $.lotIn[k] ? $.lotCap[k] - $.lotIn[k] : 0;
        if (r.amount > room) revert ExceedsLot(k, r.amount, room);
        uint256 after_ = _bookIn($, digest, k, r.vaultId, r.commodity, r.amount);
        emit VaultReceiptConfirmed(r.commodity, r.lotId, digest, r.vaultId, r.amount, r.barListHash, signers, after_);
        _push(r.commodity, digest);
    }

    /// @notice Record bars released from the vault. The matching EEAU must already be burned:
    /// the release reverts if it would leave EEAU supply above its reserve.
    /// Needs `threshold(r.vaultId)` signers of that vault and the issuer's approval, and can't
    /// exceed what that vault holds of the lot.
    /// @param r The release.
    /// @param signers The vault signers and issuer approvers together, strictly ascending by address.
    /// @param sigs Their signatures, same order.
    /// @return digest The EIP-712 digest, now marked used.
    function confirmRelease(VaultRelease calldata r, address[] calldata signers, bytes[] calldata sigs)
        external
        returns (bytes32 digest)
    {
        if (r.commodity == 0 || r.lotId == 0 || r.amount == 0 || r.barListHash == 0 || r.reason == 0) {
            revert ZeroValue();
        }
        if (block.timestamp > r.deadline || r.releasedAt > block.timestamp) revert Expired();
        digest = releaseDigest(r);
        _verify(r.vaultId, signers, digest, sigs, false);
        LedgerStorage storage $ = _s();
        bytes32 k = lotKey(r.commodity, r.vintage, r.mineTokenId, r.lotId);
        uint256 held = $.lotHeld[k][r.vaultId];
        if (r.amount > held) revert ExceedsHoldings(r.amount, held);
        $.used[digest] = true;
        $.lotOut[k] += r.amount;
        $.lotHeld[k][r.vaultId] = held - r.amount;
        $.vaultHoldings[r.vaultId][r.commodity] -= r.amount;
        uint256 after_ = $.holdings[r.commodity] - r.amount;
        $.holdings[r.commodity] = after_;
        $.updatedAt[r.commodity] = uint64(block.timestamp);
        emit VaultReleaseConfirmed(
            r.commodity, r.lotId, digest, r.vaultId, r.amount, r.reason, r.ref, signers, after_
        );
        _push(r.commodity, digest);
        if ($.eeau != address(0) && r.commodity == $.eeauCommodity) {
            if ($.redemptionHook && $.facility != address(0)) {
                IEEAUFacilityRedemptions($.facility).releaseRedemption(r.ref, r.amount); // SR-03
            }
            uint256 owed = eeauObligations(); // SR-01: counts EEAU bridged out
            uint256 reserve = _reserve($);
            if (owed > reserve) revert WouldUnderBack(owed, reserve);
        }
    }

    /// @notice A D24 roll's vault receipt, passed in by the series contract (SERIES_ROLE) after it
    /// checked the refiner credit for the mine. Verified HERE, in this ledger's domain, against
    /// the named vault's signers and k and the issuer's approval: the same digest can never count
    /// through both paths,
    /// and a signer revoked here is revoked for rolls too. The bars are booked under the same lot
    /// key as a direct receipt (enforcing the lot cap if the operator opened one), and the EEAU is
    /// minted to the series at once, so supply never exceeds attested holdings.
    /// @param r The receipt, as the vault signed it.
    /// @param signers The vault signers, strictly ascending.
    /// @param sigs Their signatures.
    /// @param assetAmount The EEAU to mint for it (the series converts its units).
    /// @return digest The EIP-712 digest, now marked used.
    function confirmSeriesReceipt(
        VaultReceipt calldata r,
        address[] calldata signers,
        bytes[] calldata sigs,
        uint256 assetAmount
    ) external onlyRole(SERIES_ROLE) returns (bytes32 digest) {
        LedgerStorage storage $ = _s();
        if ($.eeau == address(0) || assetAmount == 0) revert ZeroValue();
        if (r.commodity != $.eeauCommodity || r.lotId == 0 || r.amount == 0 || r.barListHash == 0) revert ZeroValue();
        if (block.timestamp > r.deadline || r.receivedAt > block.timestamp) revert Expired();
        digest = receiptDigest(r);
        _verify(r.vaultId, signers, digest, sigs, true);
        bytes32 k = lotKey(r.commodity, r.vintage, r.mineTokenId, r.lotId);
        uint256 cap = $.lotCap[k];
        if (cap != 0) {
            uint256 room = cap > $.lotIn[k] ? cap - $.lotIn[k] : 0;
            if (assetAmount > room) revert ExceedsLot(k, assetAmount, room);
        }
        uint256 after_ = _bookIn($, digest, k, r.vaultId, r.commodity, assetAmount);
        emit VaultReceiptConfirmed(
            r.commodity, r.lotId, digest, r.vaultId, assetAmount, r.barListHash, signers, after_
        );
        _push(r.commodity, digest);
        IEigenTokenMint($.eeau).mintWithRef(msg.sender, assetAmount, digest);
        emit SeriesMetalRecorded(msg.sender, digest, msg.sender, assetAmount, after_);
    }

    // ------------------------------------------------------------------ views

    /// @inheritdoc IReserveOracle
    /// @dev Vault holdings of the vault token's commodity, plus the facility's approved-token
    /// backing when a facility is set (the facility's `backing()` already includes the vault
    /// figure this ledger pushed to it, so it is used as the whole reserve).
    function reserveOf(address token) external view returns (uint256 amount, uint64 updatedAt) {
        LedgerStorage storage $ = _s();
        if (token != $.eeau || token == address(0)) revert UnknownToken(token);
        return (_reserve($), $.updatedAt[$.eeauCommodity]);
    }

    /// @notice Attested vault holdings of a commodity.
    function holdingsOf(bytes32 commodity) external view returns (uint256) {
        return _s().holdings[commodity];
    }

    /// @notice Attested holdings of a commodity in one vault.
    function vaultHoldingsOf(bytes32 vaultId, bytes32 commodity) external view returns (uint256) {
        return _s().vaultHoldings[vaultId][commodity];
    }

    /// @notice What one vault holds now of a lot (received there less released from there).
    function lotHeldIn(bytes32 lotKey_, bytes32 vaultId) external view returns (uint256) {
        return _s().lotHeld[lotKey_][vaultId];
    }

    /// @notice A registered vault.
    function vault(bytes32 vaultId) external view returns (Vault memory) {
        return _s().vaults[vaultId];
    }

    /// @notice The vault a signer belongs to (0 = none).
    function vaultOf(address signer) external view returns (bytes32) {
        return _s().signerVault[signer];
    }

    /// @notice True if `approver` is a registered issuer approver.
    function isIssuerApprover(address approver) external view returns (bool) {
        return _s().issuerApprover[approver];
    }

    /// @notice A lot's cap, amount received and amount released.
    function lot(bytes32 k) external view returns (uint256 cap, uint256 received, uint256 released) {
        LedgerStorage storage $ = _s();
        return ($.lotCap[k], $.lotIn[k], $.lotOut[k]);
    }

    /// @notice True if `signer` is a registered signer of any vault.
    function isVaultSigner(address signer) external view returns (bool) {
        return _s().signerVault[signer] != 0;
    }

    /// @notice True if a receipt or release digest has been used.
    function isUsed(bytes32 digest) external view returns (bool) {
        return _s().used[digest];
    }

    /// @notice The lot key: keccak256(commodity, vintage, mineTokenId, lotId).
    function lotKey(bytes32 commodity, uint16 vintage, uint256 mineTokenId, bytes32 lotId)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(commodity, vintage, mineTokenId, lotId));
    }

    /// @notice The EIP-712 digest of a receipt.
    function receiptDigest(VaultReceipt calldata r) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    RECEIPT_TYPEHASH,
                    r.vaultId,
                    r.commodity,
                    r.vintage,
                    r.mineTokenId,
                    r.lotId,
                    r.amount,
                    r.barListHash,
                    r.receivedAt,
                    r.deadline
                )
            )
        );
    }

    /// @notice The EIP-712 digest of a release.
    function releaseDigest(VaultRelease calldata r) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    RELEASE_TYPEHASH,
                    r.vaultId,
                    r.commodity,
                    r.vintage,
                    r.mineTokenId,
                    r.lotId,
                    r.amount,
                    r.barListHash,
                    r.reason,
                    r.ref,
                    r.releasedAt,
                    r.deadline
                )
            )
        );
    }

    // --------------------------------------------------------------- internal

    /// @dev Every signer strictly ascending (no duplicates) with a valid signature, and each one
    /// either a signer of `vaultId` or an issuer approver; at least `threshold(vaultId)` of the
    /// first and `issuerThreshold()` of the second. A receipt also needs the vault to be active.
    function _verify(bytes32 vaultId, address[] calldata signers, bytes32 digest, bytes[] calldata sigs, bool receipt)
        private
        view
    {
        LedgerStorage storage $ = _s();
        if ($.used[digest]) revert AlreadyUsed(digest);
        Vault storage v = $.vaults[vaultId];
        if (!v.registered) revert UnknownVault(vaultId);
        if (receipt && !v.active) revert VaultInactive(vaultId);
        if (signers.length != sigs.length) revert LengthMismatch();
        uint256 nv;
        uint256 na;
        address prev;
        for (uint256 i; i < signers.length; ++i) {
            address signer = signers[i];
            if (signer <= prev) revert SignersNotSorted();
            prev = signer;
            if ($.issuerApprover[signer]) {
                ++na;
            } else {
                bytes32 sv = $.signerVault[signer];
                if (sv == 0) revert NotVaultSigner(signer);
                if (sv != vaultId) revert WrongVault(signer, sv);
                ++nv;
            }
            if (!SignatureChecker.isValidSignatureNow(signer, digest, sigs[i])) revert BadSignature();
        }
        uint256 need = threshold(vaultId);
        if (nv < need) revert TooFewSignatures(nv, need);
        need = issuerThreshold();
        if (na < need) revert NoIssuerApproval(na, need);
    }

    /// @dev Book bars into a vault: the digest used, the lot, the vault's and the commodity's holdings.
    function _bookIn(
        LedgerStorage storage $,
        bytes32 digest,
        bytes32 k,
        bytes32 vaultId,
        bytes32 commodity,
        uint256 amount
    ) private returns (uint256 after_) {
        $.used[digest] = true;
        $.lotIn[k] += amount;
        $.lotHeld[k][vaultId] += amount;
        $.vaultHoldings[vaultId][commodity] += amount;
        after_ = $.holdings[commodity] + amount;
        $.holdings[commodity] = after_;
        $.updatedAt[commodity] = uint64(block.timestamp);
    }

    function _push(bytes32 commodity, bytes32 ref) private {
        LedgerStorage storage $ = _s();
        if ($.facility != address(0) && commodity == $.eeauCommodity) {
            IEEAUFacilityBacking($.facility).attestVault($.holdings[commodity], ref);
        }
    }

    function _reserve(LedgerStorage storage $) private view returns (uint256) {
        if ($.facility != address(0)) return IEEAUFacilityBacking($.facility).backing();
        return $.holdings[$.eeauCommodity];
    }

    /// @notice The guardian's instant revoke of `role` from `account` (never DEFAULT_ADMIN_ROLE or UPGRADER_ROLE).
    /// Granting is not the guardian's: it goes through the timelock.
    function guardianRevoke(bytes32 role, address account) external onlyRole(GUARDIAN_ROLE) {
        if (role == DEFAULT_ADMIN_ROLE || role == UPGRADER_ROLE) revert GuardianCannotRevoke(role);
        _revokeRole(role, account);
    }

    /// @inheritdoc UUPSUpgradeable
    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}
}
