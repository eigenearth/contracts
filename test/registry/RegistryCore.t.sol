// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

import {RegistrySuite} from "./RegistrySuite.sol";
import {Registry} from "../../src/registry/Registry.sol";
import {NoteSettlement} from "../../src/registry/NoteSettlement.sol";
import {Rectifications} from "../../src/registry/Rectifications.sol";
import {RegisterRecords} from "../../src/registry/RegisterRecords.sol";
import {
    SecurityParams,
    Mode,
    AccountKind,
    AccountStatus,
    ControllerKind,
    Reason,
    LockKind,
    Account as RegAccount
} from "../../src/registry/RegistryTypes.sol";

contract MockStable is ERC20 {
    constructor() ERC20("USD Coin (test)", "USDC") {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 a) external {
        _mint(to, a);
    }
}

/// @notice The register itself, on a Native series (a 3-year US$ Conventional Note, D28 / Note
/// Trust Deed Schedule 1 Part D): accounts and privacy, the three kinds of controller, the
/// minimum holding, eligibility, locks and DvP, record-date checkpoints, rectification,
/// reconciliation of an external subregister, the Trustee's powers, and programme records.
contract RegistryCoreTest is RegistrySuite {
    uint64 internal note; // "RCHUSD29": Native, 6 decimals (US$ face value in cents' millionths)
    uint256 internal constant ONE = 1e6;
    bytes32 internal constant ALICE = "ACC-ALICE";
    bytes32 internal constant BOB = "ACC-BOB";
    bytes32 internal constant CUSTODIAN_CLIENT = "ACC-CUSTODY-1";
    bytes32 internal constant SELF = "ACC-SELF";
    bytes32 internal constant BROKER = "PART-BROKER";

    address internal brokerOp = makeAddr("broker-operator");
    address internal selfKey;
    uint256 internal selfPk;

    function setUp() public {
        _deploySuite();
        SecurityParams memory p = _params("RCHUSD29", Mode.Native, 6, address(0));
        p.currency = "USD";
        note = nreg.createSecurity(p, "ipfs://pricing-supplement-RCHUSD29");
        _open(ALICE);
        _open(BOB);
        nreg.setParticipant(BROKER, brokerOp, true);
        nreg.openAccount(
            CUSTODIAN_CLIENT, AccountKind.Nominee, ControllerKind.Participant, BROKER, address(0), keccak256("c1"), 0
        );
        (selfKey, selfPk) = makeAddrAndKey("self-holder");
        nreg.openAccount(SELF, AccountKind.Company, ControllerKind.Self, bytes32(0), selfKey, keccak256("s1"), 0);
        nreg.issue(note, ALICE, 1_000 * ONE, Reason.Issue, "subscription-1");
    }

    // ------------------------------------------------------------ accounts and privacy

    function test_AccountCarriesOnlyACommitmentAndVersions() public {
        RegAccount memory a = nreg.getAccount(ALICE);
        assertEq(a.commitment, keccak256(abi.encode(ALICE)));
        assertEq(a.version, 1);
        assertFalse(a.named);
        nreg.updateRegistration(ALICE, keccak256("new address, new salt"));
        a = nreg.getAccount(ALICE);
        assertEq(a.version, 2, "every change of record leaves a new version");
        assertEq(a.commitment, keccak256("new address, new salt"));
    }

    function test_NamedIsAFlagAndTheNameIsOnlyInTheEvent() public {
        vm.expectEmit(true, false, false, true, address(nreg));
        emit Registry.Named(ALICE, "Alice Pty Ltd");
        nreg.setNamed(ALICE, "Alice Pty Ltd");
        assertTrue(nreg.getAccount(ALICE).named);
        nreg.withdrawName(ALICE);
        assertFalse(nreg.getAccount(ALICE).named);
    }

    /// Invariant 7 (plan §7.9): the only string inputs anywhere in the Registry ABI are the
    /// Series Supplement CIDs and the opt-in legal name. No address, no ID number, no free text.
    function test_AbiHasNoOtherStrings() public view {
        string memory abiJson = vm.readFile("out/Registry.sol/Registry.json");
        bytes memory b = bytes(abiJson);
        bytes memory needle = bytes('"type":"string"');
        bytes memory endOfAbi = bytes('"bytecode"');
        uint256 count;
        for (uint256 i; i + needle.length <= b.length; ++i) {
            if (_at(b, i, endOfAbi)) break; // count only the "abi" section, which comes first
            bool hit = true;
            for (uint256 j; j < needle.length; ++j) {
                if (b[i + j] != needle[j]) {
                    hit = false;
                    break;
                }
            }
            if (hit) ++count;
        }
        // ours: createSecurity(termsCid), setTerms(termsCid), setNamed(legalName_) and their events
        // SecurityCreated, SecurityTermsSet, Named; inherited constants: UPGRADE_INTERFACE_VERSION
        // and eip712Domain's name and version
        assertEq(count, 9, "only CIDs, the opt-in name and standard constants are strings");
    }

    // ------------------------------------------------------------ who may move a holding

    function test_RegistrarTransfersOnAnInstruction() public {
        nreg.transfer(note, ALICE, BOB, 400 * ONE, Reason.OffMarket, "transfer-form-1");
        assertEq(nreg.balanceOf(note, ALICE), 600 * ONE);
        assertEq(nreg.balanceOf(note, BOB), 400 * ONE);
        assertEq(nreg.supplyOf(note), 1_000 * ONE, "a transfer never changes supply");
    }

    function test_RegistrarCannotUseAModuleReason() public {
        vm.expectRevert(abi.encodeWithSelector(Registry.BadReason.selector, Reason.ConvertOut));
        nreg.transfer(note, ALICE, BOB, ONE, Reason.ConvertOut, "x");
    }

    function test_ParticipantMovesOnlyItsSponsoredAccounts() public {
        nreg.transfer(note, ALICE, CUSTODIAN_CLIENT, 100 * ONE, Reason.Transfer, "t");
        vm.prank(brokerOp);
        nreg.transfer(note, CUSTODIAN_CLIENT, BOB, 60 * ONE, Reason.Transfer, "broker-trade");
        assertEq(nreg.balanceOf(note, BOB), 60 * ONE);
        vm.prank(brokerOp);
        vm.expectRevert(abi.encodeWithSelector(Registry.NotController.selector, ALICE));
        nreg.transfer(note, ALICE, BOB, ONE, Reason.Transfer, "not its account");
    }

    function test_SelfControlledAccountSignsItsOwnTransfer() public {
        nreg.transfer(note, ALICE, SELF, 100 * ONE, Reason.Transfer, "t");
        Registry.TransferInstruction memory t =
            Registry.TransferInstruction(note, SELF, BOB, 25 * ONE, 0, uint64(block.timestamp + 1 hours), "self-1");
        bytes memory sig = _signTransfer(t);
        vm.prank(makeAddr("any-relayer"));
        nreg.transferWithSignature(t, sig);
        assertEq(nreg.balanceOf(note, BOB), 25 * ONE);
        vm.expectRevert(Registry.BadNonce.selector);
        nreg.transferWithSignature(t, sig);
    }

    function test_SelfSignatureFromTheWrongKeyRefused() public {
        nreg.transfer(note, ALICE, SELF, 100 * ONE, Reason.Transfer, "t");
        Registry.TransferInstruction memory t =
            Registry.TransferInstruction(note, SELF, BOB, ONE, 0, uint64(block.timestamp + 1 hours), "x");
        (, uint256 otherPk) = makeAddrAndKey("intruder");
        bytes32 digest = _transferDigest(t);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(otherPk, digest);
        vm.expectRevert(Registry.BadSignature.selector);
        nreg.transferWithSignature(t, abi.encodePacked(r, s, v));
    }

    // ------------------------------------------------------------ restrictions

    /// D28: the minimum holding and transfer, a parameter the Issuer resets. A transfer may not
    /// leave either side with a holding above zero but below it.
    function test_MinimumHolding() public {
        nreg.setParam(note, "minHolding", 10 * ONE);
        vm.expectRevert(abi.encodeWithSelector(Registry.BelowMinimumHolding.selector, BOB, 5 * ONE, 10 * ONE));
        nreg.transfer(note, ALICE, BOB, 5 * ONE, Reason.Transfer, "too small");
        vm.expectRevert(abi.encodeWithSelector(Registry.BelowMinimumHolding.selector, ALICE, 5 * ONE, 10 * ONE));
        nreg.transfer(note, ALICE, BOB, 995 * ONE, Reason.Transfer, "leaves dust");
        nreg.transfer(note, ALICE, BOB, 1_000 * ONE, Reason.Transfer, "the whole holding is fine");
        assertEq(nreg.balanceOf(note, ALICE), 0);
    }

    function test_EligibilityMaskGatesReceiving() public {
        uint256 WHOLESALE = 1;
        nreg.setParam(note, "eligibilityMask", WHOLESALE);
        vm.expectRevert(abi.encodeWithSelector(Registry.NotEligible.selector, BOB));
        nreg.transfer(note, ALICE, BOB, ONE, Reason.Transfer, "x");
        nreg.setEligibility(BOB, WHOLESALE);
        nreg.transfer(note, ALICE, BOB, ONE, Reason.Transfer, "x");
    }

    function test_LockedAccountCannotSend() public {
        nreg.setAccountStatus(ALICE, AccountStatus.Locked);
        vm.expectRevert(abi.encodeWithSelector(Registry.AccountNotActive.selector, ALICE));
        nreg.transfer(note, ALICE, BOB, ONE, Reason.Transfer, "x");
    }

    function test_TransmissionMovesADeceasedHoldersEntry() public {
        nreg.setAccountStatus(ALICE, AccountStatus.Transmission);
        vm.expectRevert(abi.encodeWithSelector(Registry.AccountNotActive.selector, ALICE));
        nreg.transfer(note, ALICE, BOB, ONE, Reason.Transfer, "ordinary transfer refused");
        nreg.transfer(note, ALICE, BOB, 1_000 * ONE, Reason.Transmission, "probate-123");
        assertEq(nreg.balanceOf(note, BOB), 1_000 * ONE);
    }

    function test_OnlyTheIssuerIssuesANativeSeries() public {
        vm.prank(makeAddr("stranger"));
        vm.expectRevert();
        nreg.issue(note, BOB, ONE, Reason.Issue, "x");
    }

    // ------------------------------------------------------------ record dates

    function test_BalanceAtARecordBlock() public {
        uint256 recordBlock = vm.getBlockNumber(); // via-IR may re-read block.number after vm.roll
        vm.roll(recordBlock + 10);
        nreg.transfer(note, ALICE, BOB, 300 * ONE, Reason.Transfer, "after record");
        assertEq(nreg.balanceOfAt(note, ALICE, recordBlock), 1_000 * ONE);
        assertEq(nreg.balanceOfAt(note, BOB, recordBlock), 0);
        assertEq(nreg.balanceOf(note, BOB), 300 * ONE);
        assertEq(nreg.supplyAt(note, recordBlock), 1_000 * ONE);
    }

    // ------------------------------------------------------------ DvP (NoteSettlement)

    function test_FiatDvpNeedsTwoConfirmations() public {
        uint256 id = dvp.open(
            note, ALICE, BOB, 200 * ONE, address(0), 0, address(0), uint64(block.timestamp + 2 days), "trade-1"
        );
        assertEq(nreg.lockedOf(note, ALICE), 200 * ONE);
        vm.expectRevert(); // the locked Notes can't be sent elsewhere
        nreg.transfer(note, ALICE, BOB, 900 * ONE, Reason.Transfer, "double sale");
        dvp.confirmFiat(id);
        assertEq(nreg.balanceOf(note, BOB), 0, "one confirmation is not enough");
        vm.expectRevert(NoteSettlement.AlreadyConfirmed.selector);
        dvp.confirmFiat(id);
        vm.prank(confirmerB);
        dvp.confirmFiat(id);
        assertEq(nreg.balanceOf(note, BOB), 200 * ONE);
        assertEq(nreg.lockedOf(note, ALICE), 0);
        assertEq(uint8(dvp.settlement(id).status), uint8(NoteSettlement.Status.Settled));
    }

    function test_StablecoinDvpIsAtomic() public {
        MockStable usdc = new MockStable();
        address seller = makeAddr("alice-payee");
        address buyerWallet = makeAddr("bob-wallet");
        usdc.mint(buyerWallet, 250_000e6);
        uint256 id = dvp.open(
            note, ALICE, BOB, 250 * ONE, address(usdc), 250_000e6, seller, uint64(block.timestamp + 1 days), "t"
        );
        vm.startPrank(buyerWallet);
        usdc.approve(address(dvp), 250_000e6);
        dvp.payAndSettle(id);
        vm.stopPrank();
        assertEq(usdc.balanceOf(seller), 250_000e6);
        assertEq(nreg.balanceOf(note, BOB), 250 * ONE);
    }

    function test_UnpaidSettlementExpiresAndUnlocks() public {
        uint256 id =
            dvp.open(note, ALICE, BOB, 200 * ONE, address(0), 0, address(0), uint64(block.timestamp + 1 days), "t");
        vm.expectRevert(abi.encodeWithSelector(NoteSettlement.NotExpired.selector, id));
        dvp.expire(id);
        vm.warp(block.timestamp + 1 days + 1);
        dvp.expire(id);
        assertEq(nreg.lockedOf(note, ALICE), 0);
        vm.expectRevert(abi.encodeWithSelector(NoteSettlement.NotOpen.selector, id));
        dvp.confirmFiat(id);
    }

    function test_SettlementRefusedForAnIneligibleBuyer() public {
        nreg.setParam(note, "eligibilityMask", 1);
        nreg.setEligibility(ALICE, 1);
        vm.expectRevert(abi.encodeWithSelector(NoteSettlement.BuyerNotEligible.selector, BOB));
        dvp.open(note, ALICE, BOB, ONE, address(0), 0, address(0), uint64(block.timestamp + 1 days), "t");
    }

    // ------------------------------------------------------------ rectification

    function test_RectificationNeedsTwoRectifiers() public {
        bytes32 id = rect.propose(note, ALICE, BOB, 100 * ONE, "court-order-1");
        vm.expectRevert(Rectifications.SameRectifier.selector);
        rect.approve(id);
        vm.prank(rectifierB);
        rect.approve(id);
        assertEq(nreg.balanceOf(note, BOB), 100 * ONE);
        vm.prank(rectifierB);
        vm.expectRevert(abi.encodeWithSelector(Rectifications.Closed.selector, id));
        rect.approve(id);
    }

    function test_RectificationProposalLapses() public {
        bytes32 id = rect.propose(note, ALICE, BOB, ONE, "c");
        vm.warp(block.timestamp + 8 days);
        vm.prank(rectifierB);
        vm.expectRevert(abi.encodeWithSelector(Rectifications.Closed.selector, id));
        rect.approve(id);
    }

    function test_RectificationCreatesAnOmittedEntry() public {
        bytes32 id = rect.propose(note, bytes32(0), BOB, 5 * ONE, "omitted-subscription");
        vm.prank(rectifierB);
        rect.approve(id);
        assertEq(nreg.supplyOf(note), 1_005 * ONE);
    }

    // ------------------------------------------------------------ external subregisters

    function test_ReconciliationBreakLocksTheCsdAccount() public {
        bytes32 chess = "ACC-CHESS";
        nreg.openAccount(
            chess, AccountKind.ExternalSubregister, ControllerKind.Registrar, 0, address(0), keccak256("chess"), 0
        );
        nreg.transfer(note, ALICE, chess, 300 * ONE, Reason.SubregisterMove, "into CHESS");
        assertTrue(nreg.reconcile(note, chess, 300 * ONE, "chess-statement-day-1"));
        assertFalse(nreg.reconcile(note, chess, 299 * ONE, "chess-statement-day-2"));
        assertEq(uint8(nreg.getAccount(chess).status), uint8(AccountStatus.Locked));
        vm.expectRevert(abi.encodeWithSelector(Registry.AccountNotActive.selector, chess));
        nreg.transfer(note, chess, BOB, ONE, Reason.SubregisterMove, "out of CHESS during a break");
        vm.expectRevert(abi.encodeWithSelector(Registry.NotExternalSubregister.selector, ALICE));
        nreg.reconcile(note, ALICE, 0, "x");
    }

    /// D30: Vault Notes trade on the ASX and the TSX in units of 1/1000 oz. Moves into or out of
    /// an exchange subregister (CHESS, CDS) are whole units; the direct register keeps any fraction.
    function test_ExchangeSubregistersHoldWholeTradingUnits() public {
        bytes32 chess = "ACC-CHESS";
        bytes32 cds = "ACC-CDS";
        nreg.openAccount(
            chess, AccountKind.ExternalSubregister, ControllerKind.Registrar, 0, address(0), keccak256("chess"), 0
        );
        nreg.openAccount(cds, AccountKind.ExternalSubregister, ControllerKind.Registrar, 0, address(0), keccak256("cds"), 0);
        uint256 unit = ONE / 1000; // 1/1000 of a whole unit (an ounce, for a gold series)
        nreg.setParam(note, "tradingUnit", unit);
        assertEq(nreg.getSecurity(note).tradingUnit, unit);

        nreg.transfer(note, ALICE, chess, 3 * unit, Reason.SubregisterMove, "into CHESS");
        vm.expectRevert(abi.encodeWithSelector(Registry.NotWholeUnits.selector, unit + 1, unit));
        nreg.transfer(note, ALICE, chess, unit + 1, Reason.SubregisterMove, "a fraction into CHESS");
        // Sydney to Toronto: a register move from the CHESS account to the CDS & Co. account
        nreg.transfer(note, chess, cds, 2 * unit, Reason.SubregisterMove, "CHESS to CDS");
        vm.expectRevert(abi.encodeWithSelector(Registry.NotWholeUnits.selector, unit / 2, unit));
        nreg.transfer(note, cds, BOB, unit / 2, Reason.SubregisterMove, "half a unit out of CDS");
        // between direct holders a fraction is fine
        nreg.transfer(note, ALICE, BOB, unit + 1, Reason.Transfer, "direct");
        assertEq(nreg.balanceOf(note, cds), 2 * unit);
        assertEq(nreg.balanceOf(note, chess), unit);
    }

    // ------------------------------------------------------------ the Trustee

    function test_TrusteeReplacesTheRegistrar() public {
        address newRegistrar = makeAddr("new-registrar");
        address trustee = makeAddr("australian-security-trustee");
        nreg.grantRole(nreg.TRUSTEE_ROLE(), trustee);
        vm.startPrank(trustee);
        nreg.revokeRole(nreg.REGISTRAR_ROLE(), address(this));
        nreg.grantRole(nreg.REGISTRAR_ROLE(), newRegistrar);
        vm.stopPrank();
        vm.expectRevert();
        nreg.transfer(note, ALICE, BOB, ONE, Reason.Transfer, "old registrar");
        vm.prank(newRegistrar);
        nreg.transfer(note, ALICE, BOB, ONE, Reason.Transfer, "new registrar");
        assertEq(nreg.balanceOf(note, BOB), ONE);
    }

    // ------------------------------------------------------------ programme records

    function test_ProgrammeRecords() public {
        records.recordDocument("DEED", 0, keccak256("Note Trust Deed v1 executed"), "ipfs://deed");
        assertEq(records.deedHash(), keccak256("Note Trust Deed v1 executed"));
        vm.expectRevert(
            abi.encodeWithSelector(RegisterRecords.AlreadyRecorded.selector, keccak256("Note Trust Deed v1 executed"))
        );
        records.recordDocument("NOTICE", note, keccak256("Note Trust Deed v1 executed"), "ipfs://x");
        vm.expectRevert(abi.encodeWithSelector(RegisterRecords.BadKind.selector, bytes32("GOSSIP")));
        records.recordDocument("GOSSIP", 0, keccak256("y"), "");
        vm.roll(block.number + 5);
        records.publishSnapshot(note, uint64(block.number - 1), keccak256("root"), "ipfs://snap");
        assertEq(records.latestSnapshot(note).root, keccak256("root"));
    }

    // ------------------------------------------------------------ helpers

    function _at(bytes memory b, uint256 i, bytes memory n) internal pure returns (bool) {
        if (i + n.length > b.length) return false;
        for (uint256 j; j < n.length; ++j) {
            if (b[i + j] != n[j]) return false;
        }
        return true;
    }

    function _transferDigest(Registry.TransferInstruction memory t) internal view returns (bytes32) {
        return _typed(
            _domain("EigenGold Registry", address(nreg)),
            keccak256(
                abi.encode(nreg.TRANSFER_TYPEHASH(), t.security, t.from, t.to, t.amount, t.nonce, t.deadline, t.ref)
            )
        );
    }

    function _signTransfer(Registry.TransferInstruction memory t) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(selfPk, _transferDigest(t));
        return abi.encodePacked(r, s, v);
    }
}
