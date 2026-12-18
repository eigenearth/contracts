// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {Series, RollRound, VaultReceipt, VaultQuorum, ForceProposal} from "./CommodityTypes.sol";
import {Stage} from "./ICommoditySeries.sol";

interface IVaultMinter {
    function mintAgainstVault(address to, uint256 amount, bytes32 ref) external;
}

/// @notice The VaultLedger as the single source of truth for vault signatures (audit #5): it
/// verifies the k-of-m receipt in its own EIP-712 domain, books the bars under its lot key,
/// marks the digest used and mints the vault token to the series. Same tuple as
/// VaultLedger.VaultReceipt, so the selector matches.
interface IVaultLedgerSeries {
    function confirmSeriesReceipt(
        VaultReceipt calldata r,
        address[] calldata signers,
        bytes[] calldata sigs,
        uint256 assetAmount
    ) external returns (bytes32 digest);
}

/// @title VaultRoll
/// @notice D24 (owner, 3 Nov 2026): when a mine's metal is delivered AND the vault
/// confirms receipt with a cryptographic signature, the vintage tokens roll
/// automatically into the vault token (EEAU for gold). Linked into
/// CommodityDeliveryService (DELEGATECALL on its storage).
///
/// 1. A refiner credit is recorded as before (recordDelivery, D1).
/// 2. The vault signs an EIP-712 `VaultReceipt` for allocated metal from that lot.
///    Anyone may submit it; the VaultLedger (the one vault-signer registry) accepts it only
///    with k distinct signatures of the NAMED vault's own signers (default 2; EOA or ERC-1271)
///    plus the issuer's approval (k' issuer approvers, default 1), all sorted by signer address
///    (amended 18 Nov 2026: one compromised vault key is not enough; 19 Nov 2026: per-vault
///    signer sets, and no receipt without the issuer's approval). The ledger books the bars and mints the settlement asset, and a roll round
///    starts.
/// 3. Every eligible holder rolls the same fraction num/den of its balance, 1:1
///    less the burn commission (D15). The vintage's transfers pause for the round,
///    so balances cannot move; anyone may process holders (the keeper does).
///    Holdback tokens are first loss and do not roll (they wait for settlement,
///    where the loss order runs on them unchanged); admin-excluded addresses
///    (e.g. liquidity pools) do not roll.
/// 4. The round finishes once the tokens burned cover the round to within one
///    base unit per holder processed, and transfers resume. An incomplete round can
///    be forced only after a day, and only by two people: one roll operator proposes,
///    a different one approves within 24 hours (maker/checker, amended 18 Nov 2026).
///
/// Investors are senior: delivered, vault-confirmed metal goes to them first and
/// pro rata (no holder ahead of another), while Holdback tokens wait for
/// settlement, which cancels them first for their mine's shortfall as before.
/// The result per token equals what settlement alone would give (e.g. half the
/// metal delivered: 0.5556 oz per investor token either way), only sooner.
/// holderGold and tokens outstanding fall by the same amount, so the series'
/// identity with the MutualPool holds.
/// Tokens are burned only in exchange for the same metal (D24 amends D3).
/// Frozen tokens roll too, but their proceeds are held for enforcement; a
/// payment a wallet cannot receive is kept as a claim.
library VaultRoll {
    using SafeERC20 for IERC20;

    uint16 internal constant BPS = 10_000;
    uint256 internal constant FORCE_AFTER = 1 days;
    uint256 internal constant PROPOSAL_TTL = 1 days;

    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant NAME_HASH = keccak256("EigenEarth Vault Receipt");
    bytes32 internal constant VERSION_HASH = keccak256("1");
    bytes32 internal constant RECEIPT_TYPEHASH = keccak256(
        "VaultReceipt(bytes32 vaultId,bytes32 commodity,uint16 vintage,uint256 mineTokenId,bytes32 lotId,uint256 amount,bytes32 barListHash,uint64 receivedAt,uint64 deadline)"
    );

    event VaultReceiptConfirmed(
        uint16 indexed year,
        uint256 indexed tokenId,
        bytes32 indexed lotId,
        uint256 amount,
        bytes32 barListHash,
        address[] signers,
        uint64 receivedAt,
        bytes32 digest,
        uint256 assetMinted
    );
    event ForceFinishProposed(
        uint16 indexed year, uint64 indexed round, bytes32 indexed id, address proposer, bytes32 ref
    );
    event ForceFinishApproved(uint16 indexed year, uint64 indexed round, bytes32 indexed id, address approver);
    event RollStarted(uint16 indexed year, uint64 indexed round, uint256 metal, uint256 eligibleSupply);
    event HolderRolled(
        uint16 indexed year,
        uint64 indexed round,
        address indexed holder,
        uint256 tokens,
        uint256 assetPaid,
        uint256 commission,
        uint256 assetHeld,
        uint256 assetClaimable
    );
    event RollFinished(
        uint16 indexed year, uint64 indexed round, uint256 metal, uint256 burned, bool forced, bytes32 ref
    );
    event RollClaimed(uint16 indexed year, address indexed holder, uint256 amount);
    event RollConfigSet(address indexed who, uint8 what, bool on, uint16 year);
    event RollHeldReleased(uint16 indexed year, address indexed holder, address to, uint256 amount, bytes32 docId);

    error WrongStage(uint16 year, Stage stage);
    error BadReceipt();
    error ReceiptExpired();
    error ReceiptUsed(bytes32 digest);
    error NotVaultSigner(address signer);
    error BadSignature();
    error ExceedsLot(uint256 amount, uint256 room);
    error RoundActive(uint16 year);
    error NoRound(uint16 year);
    error RoundIncomplete(uint256 burned, uint256 metal);
    error CrossChainRoll();
    error NothingToRoll();
    error Underfunded(uint256 need, uint256 available);
    error ZeroAmount();
    error NoProposal(uint16 year);
    error ProposalExpired(bytes32 id);
    error SameOperator(address who);
    error SignersLiveInLedger(address ledger);
    error NoVaultLedger();

    // ------------------------------------------------------------ receipts

    function domainSeparator() internal view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
    }

    function digestOf(VaultReceipt calldata r) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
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
        );
        return MessageHashUtils.toTypedDataHash(domainSeparator(), structHash);
    }

    /// @notice Verify the vault's signed receipt, mint the settlement asset against
    /// the vault, and start a roll round if none is running.
    function confirm(
        Series storage s,
        VaultQuorum storage quorum,
        mapping(bytes32 => uint256) storage lotCounted,
        mapping(bytes32 => uint256) storage lotVaulted,
        mapping(bytes32 => bool) storage receiptUsed,
        mapping(address => bool) storage excluded,
        address[] storage excludedList,
        bytes32 commodity,
        VaultReceipt calldata r,
        address[] calldata signers,
        bytes[] calldata sigs
    ) external {
        if (s.stage != Stage.Open) revert WrongStage(r.vintage, s.stage);
        if (quorum.ledger == address(0)) revert NoVaultLedger();
        if (r.commodity != commodity || r.amount == 0 || r.lotId == 0 || r.barListHash == 0) revert BadReceipt();
        if (block.timestamp > r.deadline || r.receivedAt > block.timestamp) revert ReceiptExpired();
        // Only metal the refiner credit counted against this mine's obligation in this vintage.
        bytes32 lk = lotKey(r.vintage, r.mineTokenId, r.lotId);
        uint256 room = lotCounted[lk] - lotVaulted[lk];
        if (r.amount > room) revert ExceedsLot(r.amount, room);
        lotVaulted[lk] += r.amount;
        s.vaulted += r.amount;
        // One registry, one domain, one used-set, one lot book: the VaultLedger verifies the
        // k-of-m signatures, books the bars and mints the vault token to this series.
        uint256 minted = Math.mulDiv(r.amount, s.assetOne, s.one);
        bytes32 digest = IVaultLedgerSeries(quorum.ledger).confirmSeriesReceipt(r, signers, sigs, minted);
        receiptUsed[digest] = true;
        s.funded += minted;
        emit VaultReceiptConfirmed(
            r.vintage, r.mineTokenId, r.lotId, r.amount, r.barListHash, signers, r.receivedAt, digest, minted
        );
        if (!s.round.active) _start(s, excluded, excludedList, r.vintage, false);
    }

    /// @dev PC-1: holder metal the eligible supply `den` may roll now, leaving the non-rolling tokens their share.
    function _rollable(Series storage s, uint256 den) private view returns (uint256) {
        uint256 outstanding = s.token.totalSupply() + s.remoteSupply + s.converted;
        uint256 nonRolling = outstanding > den ? outstanding - den : 0;
        uint256 g = s.holderGold + s.rolled;
        uint256 t = outstanding + s.rolled;
        uint256 keep = t == 0 ? 0 : Math.mulDiv(nonRolling, g, t, Math.Rounding.Ceil);
        return s.holderGold > keep ? s.holderGold - keep : 0;
    }

    /// @dev PC-2: the smallest round, 1/10,000 of a unit (0.0001 oz for gold), and never under one base unit.
    function _minRound(Series storage s) private view returns (uint256) {
        uint256 m = s.one / 10_000;
        return m == 0 ? 1 : m;
    }

    function lotKey(uint16 year, uint256 tokenId, bytes32 lotId) internal pure returns (bytes32) {
        return keccak256(abi.encode(year, tokenId, lotId));
    }

    // -------------------------------------------------------------- rounds

    function _start(
        Series storage s,
        mapping(address => bool) storage excluded,
        address[] storage excludedList,
        uint16 year,
        bool strict
    ) private {
        if (s.remoteSupply != 0) revert CrossChainRoll(); // both chains must roll together (D12): not yet
        uint256 den = eligibleSupply(s, excluded, excludedList);
        uint256 num = Math.min(s.vaulted - s.rolled, den);
        // PC-1 (security review, 8 Dec 2026): never roll the metal that backs tokens which do not roll (the Holdback
        // escrow, commission held, excluded pools). They keep their pro-rata share of all holder metal credited so
        // far, G / T per token (G = holder metal incl. what was rolled, T = tokens outstanding incl. those rolled),
        // so a later pooled draw on the Holdback finds its metal in the series. Cumulative: a second round cannot
        // take what the first left for them.
        num = Math.min(num, _rollable(s, den));
        // PC-2: no round for rounding dust (it pauses the vintage and can never complete); dust settles at 30 Sept.
        if (num < _minRound(s)) num = 0;
        uint256 need = Math.mulDiv(num, s.assetOne, s.one);
        if (num == 0 || need > s.funded - s.paidOut) {
            if (!strict) return; // a receipt during funding gaps still records; the keeper starts later
            if (num == 0) revert NothingToRoll();
            revert Underfunded(need, s.funded - s.paidOut);
        }
        RollRound storage rr = s.round;
        rr.active = true;
        rr.id += 1;
        rr.startedAt = uint64(block.timestamp);
        rr.visited = 0;
        rr.num = num;
        rr.den = den;
        rr.burned = 0;
        rr.pausedByRoll = !s.token.paused();
        if (rr.pausedByRoll) s.token.pause();
        emit RollStarted(year, rr.id, num, den);
    }

    /// @notice Roll a batch of holders at the round's fraction. Permissionless and
    /// deterministic: a holder is rolled at most once per round, and skipped
    /// addresses (Holdback escrow, excluded, already rolled) cost nothing. With no
    /// round running, it first starts one for vault-confirmed metal not yet rolled
    /// (a receipt that arrived during a round, or metal funded by hand).
    function rollBatch(
        Series storage s,
        mapping(address => uint64) storage lastRound,
        mapping(address => bool) storage excluded,
        address[] storage excludedList,
        mapping(address => uint256) storage claims,
        mapping(address => uint256) storage held,
        uint16 year,
        address[] calldata holders
    ) external {
        RollRound storage rr = s.round;
        if (!rr.active) {
            if (s.stage != Stage.Open) revert WrongStage(year, s.stage);
            _start(s, excluded, excludedList, year, true);
        }
        for (uint256 i; i < holders.length; ++i) {
            address h = holders[i];
            if (h == address(s.escrow) || h == address(this) || excluded[h] || lastRound[h] == rr.id) continue;
            lastRound[h] = rr.id;
            rr.visited += 1;
            uint256 bal = s.token.balanceOf(h);
            uint256 amt = Math.mulDiv(bal, rr.num, rr.den);
            if (amt == 0) continue;
            _rollOne(s, rr, claims, held, year, h, bal, amt);
        }
    }

    function _rollOne(
        Series storage s,
        RollRound storage rr,
        mapping(address => uint256) storage claims,
        mapping(address => uint256) storage held,
        uint16 year,
        address h,
        uint256 bal,
        uint256 amt
    ) private {
        // Frozen tokens roll too (the agent burn unfreezes them), so hold their proceeds for enforcement.
        uint256 free = bal - s.token.getFrozenTokens(h);
        uint256 heldTokens = s.token.isFrozen(h) ? amt : (amt > free ? amt - free : 0);
        s.token.burn(h, amt);
        rr.burned += amt;
        s.holderGold -= amt;
        s.rolled += amt;
        uint256 gross = Math.mulDiv(amt, s.assetOne, s.one);
        uint256 avail = s.funded - s.paidOut;
        if (gross > avail) revert Underfunded(gross, avail);
        s.paidOut += gross;
        uint256 commission = Math.mulDiv(gross, s.terms.burnCommissionBps, BPS);
        s.commissionAccrued += commission;
        uint256 paid = gross - commission;
        uint256 toHold = Math.mulDiv(paid, heldTokens, amt);
        uint256 toSend = paid - toHold;
        if (toHold > 0) held[h] += toHold;
        uint256 toClaim;
        if (toSend > 0 && !s.asset.trySafeTransfer(h, toSend)) {
            toClaim = toSend; // e.g. the wallet is not (yet) eligible to hold the vault token
            claims[h] += toSend;
        }
        emit HolderRolled(year, rr.id, h, amt, toSend - toClaim, commission, toHold, toClaim);
    }

    /// @notice Finish a complete round and resume transfers. Anyone may; an incomplete
    /// round needs proposeForce + approveForce.
    function finish(Series storage s, uint16 year, bytes32 ref) external {
        _finish(s, year, false, ref);
    }

    /// @notice Maker: a roll operator proposes forcing the current (incomplete) round.
    function proposeForce(Series storage s, ForceProposal storage p, uint16 year, bytes32 ref, address proposer)
        external
        returns (bytes32 id)
    {
        RollRound storage rr = s.round;
        if (!rr.active) revert NoRound(year);
        id = keccak256(abi.encode(year, rr.id, ref, proposer, block.timestamp));
        p.id = id;
        p.proposer = proposer;
        p.proposedAt = uint64(block.timestamp);
        p.round = rr.id;
        p.ref = ref;
        emit ForceFinishProposed(year, rr.id, id, proposer, ref);
    }

    /// @notice Checker: a different roll operator approves within 24 hours; the round is then
    /// forced (still only a day after it started).
    function approveForce(Series storage s, ForceProposal storage p, uint16 year, bytes32 id, address approver)
        external
    {
        if (p.id == 0 || p.id != id) revert NoProposal(year);
        if (approver == p.proposer) revert SameOperator(approver);
        RollRound storage rr = s.round;
        if (!rr.active || p.round != rr.id || block.timestamp > p.proposedAt + PROPOSAL_TTL) {
            revert ProposalExpired(id);
        }
        bytes32 ref = p.ref;
        delete p.id;
        delete p.proposer;
        delete p.proposedAt;
        delete p.round;
        delete p.ref;
        emit ForceFinishApproved(year, rr.id, id, approver);
        _finish(s, year, true, ref);
    }

    function _finish(Series storage s, uint16 year, bool operator, bytes32 ref) private {
        RollRound storage rr = s.round;
        if (!rr.active) revert NoRound(year);
        bool complete = rr.burned + rr.visited >= rr.num;
        bool forced = !complete;
        if (forced && !(operator && block.timestamp >= rr.startedAt + FORCE_AFTER)) {
            revert RoundIncomplete(rr.burned, rr.num);
        }
        rr.active = false;
        if (rr.pausedByRoll) {
            rr.pausedByRoll = false;
            s.token.unpause();
        }
        emit RollFinished(year, rr.id, rr.num, rr.burned, forced, ref);
    }

    function claim(Series storage s, mapping(address => uint256) storage claims, uint16 year) external {
        uint256 a = claims[msg.sender];
        if (a == 0) revert ZeroAmount();
        claims[msg.sender] = 0;
        s.asset.safeTransfer(msg.sender, a);
        emit RollClaimed(year, msg.sender, a);
    }

    function releaseHeld(
        Series storage s,
        mapping(address => uint256) storage held,
        uint16 year,
        address holder,
        address to,
        bytes32 docId
    ) external {
        uint256 a = held[holder];
        if (a == 0) revert ZeroAmount();
        held[holder] = 0;
        s.asset.safeTransfer(to, a);
        emit RollHeldReleased(year, holder, to, a, docId);
    }

    // -------------------------------------------------------------- config

    /// @notice what 1: excluded from rolls (e.g. a liquidity pool) · 2: the series' minter (unused by
    /// receipts) · 3: the VaultLedger, the one vault-signer registry (`on` false clears it). what 0
    /// (a vault signer in this contract) is retired: signers and k live in the VaultLedger only.
    function configure(
        Series storage s,
        VaultQuorum storage quorum,
        mapping(address => bool) storage excluded,
        address[] storage excludedList,
        uint8 what,
        address who,
        bool on,
        uint16 year
    ) external {
        if (what == 0) {
            revert SignersLiveInLedger(quorum.ledger); // retired: vault signers and k live in the VaultLedger
        } else if (what == 1) {
            if (s.round.active) revert RoundActive(year); // never change a running round
            // Push once ever (audit #2): on → off → on must not list the address twice, or
            // eligibleSupply would subtract its balance twice.
            if (on && !excluded[who] && !_listed(excludedList, who)) excludedList.push(who);
            excluded[who] = on;
        } else if (what == 3) {
            if (s.round.active) revert RoundActive(year);
            quorum.ledger = on ? who : address(0);
        } else {
            if (!s.listed) revert BadReceipt();
            s.minter = who;
        }
        emit RollConfigSet(who, what, on, year);
    }

    function _listed(address[] storage list, address who) private view returns (bool) {
        for (uint256 i; i < list.length; ++i) {
            if (list[i] == who) return true;
        }
        return false;
    }

    // --------------------------------------------------------------- views

    /// @notice Supply that rolls: all tokens on this chain except the Holdback
    /// escrow (first loss), the service's own balance (commission held for a
    /// Treasury not yet set) and excluded addresses.
    function eligibleSupply(Series storage s, mapping(address => bool) storage excluded, address[] storage excludedList)
        internal
        view
        returns (uint256 e)
    {
        e = s.token.totalSupply() - s.token.balanceOf(address(s.escrow)) - s.token.balanceOf(address(this));
        for (uint256 i; i < excludedList.length; ++i) {
            if (excluded[excludedList[i]]) e -= s.token.balanceOf(excludedList[i]);
        }
    }
}
