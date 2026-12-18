// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {SimpleBase} from "../simple/SimpleBase.sol";
import {RegistrySuite} from "./RegistrySuite.sol";
import {EigenToken} from "../../src/simple/EigenToken.sol";
import {Registry} from "../../src/registry/Registry.sol";
import {NoteForms} from "../../src/registry/NoteForms.sol";
import {Rectifications} from "../../src/registry/Rectifications.sol";
import {Mode, Reason} from "../../src/registry/RegistryTypes.sol";

/// @notice The two forms of one series (D28, framing B; Note Trust Deed cl. 8): EigenGold Gold
/// Notes 2028 against the gated EEAU2028 token, and Vault Notes against the open EEAU token. Every
/// test ends with the forms in line: tokens at the form address == Notes on the Registry.
contract NoteFormsTest is SimpleBase, RegistrySuite {
    EigenToken internal vintage; // EEAU2028, gated (D27: allow-list on for vintages)
    uint64 internal VIN; // EigenGold Gold Notes 2028
    uint64 internal VAULT; // EigenGold Vault Notes (tok = EEAU, open)

    bytes32 internal constant ALICE = "ACC-ALICE";
    bytes32 internal constant BOB = "ACC-BOB";
    bytes32 internal constant SALT = keccak256("alice's fallback salt");
    address internal aliceWallet = makeAddr("alice-wallet");
    address internal aliceFallback = makeAddr("alice-fallback-wallet");

    function setUp() public override {
        super.setUp(); // SimpleBase: EEAU (tok) on the Travel Rule compliance
        _deploySuite();
        vintage = _token(DEC, address(reg), true);
        reg.setPolicy(address(vintage), true, 0);
        vintage.grantRole(vintage.MINTER_ROLE(), address(this));
        vintage.grantRole(vintage.ALLOWLIST_ROLE(), address(this));
        vintage.grantRole(vintage.ALLOWLIST_ROLE(), address(forms)); // adds proved wallets on conversion
        vintage.grantRole(vintage.ENFORCER_ROLE(), address(this));
        vintage.setMintAllowance(address(this), type(uint256).max);

        VIN = nreg.createSecurity(_params("EEAU2028", Mode.TwoForm, DEC, address(forms)), "ipfs://supplement-2028");
        VAULT = nreg.createSecurity(_params("EEAU", Mode.TwoForm, DEC, address(forms)), "ipfs://supplement-vault");
        forms.link(VIN, address(vintage));
        forms.link(VAULT, address(tok));

        // the form address and the Issuer's wallet are verified holders of the vintage
        vintage.registerIdentity(address(forms), address(0), 0);
        vintage.registerIdentity(address(this), address(0), 0);
        vintage.registerIdentity(aliceWallet, address(0), 0);
        vintage.mint(address(this), 10_000 * one);
        vintage.approve(address(forms), type(uint256).max);
        tok.mint(address(this), 10_000 * one);
        tok.approve(address(forms), type(uint256).max);

        _openWithFallback(ALICE, aliceFallback, SALT);
        _open(BOB);
    }

    function _assertInLine() internal view {
        assertTrue(forms.inSync(VIN), "Gold Notes == EEAU2028 at the form address");
        assertTrue(forms.inSync(VAULT), "Vault Notes == EEAU at the form address");
        assertEq(vintage.balanceOf(address(forms)), nreg.supplyOf(VIN));
    }

    // ------------------------------------------------------------ primary issue in Note form

    function test_IssueAsNote() public {
        forms.issueAsNote(VIN, ALICE, 1_000 * one, "placement-1");
        assertEq(nreg.balanceOf(VIN, ALICE), 1_000 * one);
        assertEq(vintage.balanceOf(address(forms)), 1_000 * one);
        assertEq(vintage.totalSupply(), 10_000 * one, "no new tokens: the same ounces, in Note form");
        _assertInLine();
    }

    function test_OnlyTheModuleIssuesATwoFormSeries() public {
        vm.expectRevert(abi.encodeWithSelector(Registry.NotModule.selector, VIN));
        nreg.issue(VIN, ALICE, one, Reason.Issue, "unbacked");
    }

    // ------------------------------------------------------------ token -> Note

    function test_DepositNeedsTheRegistrarsTicket() public {
        vintage.transfer(aliceWallet, 500 * one);
        (NoteForms.DepositTicket memory t, bytes memory sig) = _ticket(aliceWallet, ALICE, VIN, 500 * one, 1);
        vm.startPrank(aliceWallet);
        vintage.approve(address(forms), 500 * one);
        forms.depositToNote(t, sig);
        vm.expectRevert(NoteForms.TicketUsed.selector);
        forms.depositToNote(t, sig);
        vm.stopPrank();
        assertEq(nreg.balanceOf(VIN, ALICE), 500 * one, "1:1, no fee");
        assertEq(vintage.balanceOf(aliceWallet), 0);
        _assertInLine();
    }

    function test_DepositRefusesAnotherSenderOrAForgedSigner() public {
        vintage.transfer(aliceWallet, 500 * one);
        (NoteForms.DepositTicket memory t, bytes memory sig) = _ticket(aliceWallet, ALICE, VIN, 500 * one, 2);
        vm.expectRevert(NoteForms.NotSender.selector);
        forms.depositToNote(t, sig);
        (address fake, uint256 fakeKey) = makeAddrAndKey("not-the-registrar");
        bytes32 digest = _typed(
            _domain("EigenGold NoteForms", address(forms)),
            keccak256(
                abi.encode(forms.DEPOSIT_TYPEHASH(), t.wallet, t.account, t.security, t.amount, t.nonce, t.deadline)
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(fakeKey, digest);
        vm.prank(aliceWallet);
        vm.expectRevert(NoteForms.BadTicket.selector);
        forms.depositToNote(t, abi.encode(fake, abi.encodePacked(r, s, v)));
    }

    // ------------------------------------------------------------ Note -> token

    function test_ConvertToTheFallbackWallet() public {
        forms.issueAsNote(VIN, ALICE, 1_000 * one, "p");
        assertFalse(vintage.isVerified(aliceFallback));
        forms.convertToToken(VIN, ALICE, 400 * one, aliceFallback, NoteForms.WalletProof(SALT, 0, ""), "conv-1");
        assertEq(vintage.balanceOf(aliceFallback), 400 * one, "1:1, no fee");
        assertTrue(vintage.isVerified(aliceFallback), "the proved wallet joins the vintage allow-list");
        assertEq(nreg.balanceOf(VIN, ALICE), 600 * one);
        _assertInLine();
    }

    function test_ConvertRefusesAWrongSaltOrWallet() public {
        forms.issueAsNote(VIN, ALICE, 1_000 * one, "p");
        vm.expectRevert(NoteForms.BadWalletProof.selector);
        forms.convertToToken(VIN, ALICE, one, aliceFallback, NoteForms.WalletProof(keccak256("guess"), 0, ""), "x");
        vm.expectRevert(NoteForms.BadWalletProof.selector);
        forms.convertToToken(VIN, ALICE, one, makeAddr("thief"), NoteForms.WalletProof(SALT, 0, ""), "x");
    }

    function test_ConvertToAWalletThatConsents() public {
        forms.issueAsNote(VAULT, BOB, 100 * one, "p");
        (address bobWallet, uint256 bobKey) = makeAddrAndKey("bob-wallet");
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes32 digest = _typed(
            _domain("EigenGold NoteForms", address(forms)),
            keccak256(abi.encode(forms.WALLET_TYPEHASH(), BOB, bobWallet, VAULT, 30 * one, deadline))
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(bobKey, digest);
        NoteForms.WalletProof memory proof = NoteForms.WalletProof(bytes32(0), deadline, abi.encodePacked(r, s, v));
        forms.convertToToken(VAULT, BOB, 30 * one, bobWallet, proof, "conv-bob");
        assertEq(tok.balanceOf(bobWallet), 30 * one);
        vm.expectRevert(NoteForms.TicketUsed.selector);
        forms.convertToToken(VAULT, BOB, 30 * one, bobWallet, proof, "replay");
        _assertInLine();
    }

    function test_BlockedWalletRefused() public {
        forms.issueAsNote(VIN, ALICE, 10 * one, "p");
        vintage.setBlocked(aliceFallback, true);
        vm.expectRevert(abi.encodeWithSelector(NoteForms.WalletBlocked.selector, aliceFallback));
        forms.convertToToken(VIN, ALICE, one, aliceFallback, NoteForms.WalletProof(SALT, 0, ""), "x");
    }

    function test_OnlyTheControllerConverts() public {
        forms.issueAsNote(VIN, ALICE, 10 * one, "p");
        vm.prank(makeAddr("stranger"));
        vm.expectRevert(abi.encodeWithSelector(NoteForms.NotController.selector, ALICE));
        forms.convertToToken(VIN, ALICE, one, aliceFallback, NoteForms.WalletProof(SALT, 0, ""), "x");
    }

    // ------------------------------------------------------------ a surplus: unallocated until shared (REG-01)

    function test_StrayTokensAreUnallocatedUntilShared() public {
        forms.issueAsNote(VIN, ALICE, 300 * one, "p");
        forms.issueAsNote(VIN, BOB, 100 * one, "p");
        vintage.transfer(address(forms), 40 * one); // tokens sent straight to the form address
        // Since REG-01 a surplus no longer stops conversions: it is unallocated until the keeper shares it out.
        assertEq(forms.surplus(VIN), 40 * one);
        uint256 id = forms.syncDistribution(VIN, VIN, "stray-40");
        bytes32[] memory accts = new bytes32[](2);
        (accts[0], accts[1]) = (ALICE, BOB);
        cact.process(id, accts);
        cact.finish(id);
        assertEq(nreg.balanceOf(VIN, ALICE), 330 * one, "shared pro rata: 3/4 of 40");
        assertEq(nreg.balanceOf(VIN, BOB), 110 * one);
        _assertInLine();
    }

    function test_RecoveryTokensDistributedAsNotes() public {
        forms.issueAsNote(VIN, ALICE, 300 * one, "p");
        forms.issueAsNote(VIN, BOB, 100 * one, "p");
        // settlement: recovery-style tokens of another linked series arrive at the form address
        tok.transfer(address(forms), 8 * one);
        uint256 id = forms.syncDistribution(VIN, VAULT, "recovery");
        bytes32[] memory accts = new bytes32[](2);
        (accts[0], accts[1]) = (ALICE, BOB);
        cact.process(id, accts);
        cact.finish(id);
        assertEq(nreg.balanceOf(VAULT, ALICE), 6 * one);
        assertEq(nreg.balanceOf(VAULT, BOB), 2 * one);
        assertEq(nreg.balanceOf(VIN, ALICE), 300 * one, "the source is not debited by a distribution");
        _assertInLine();
    }

    // ------------------------------------------------------------ wind-down

    function test_WindDownSelfConversion() public {
        forms.issueAsNote(VIN, ALICE, 50 * one, "p");
        vm.prank(aliceFallback);
        vm.expectRevert(abi.encodeWithSelector(NoteForms.NotWindDown.selector, VIN));
        forms.selfConvert(VIN, ALICE, 50 * one, SALT);
        nreg.setWindDown(VIN, true); // the Australian Security Trustee
        vm.prank(makeAddr("thief"));
        vm.expectRevert(NoteForms.BadWalletProof.selector);
        forms.selfConvert(VIN, ALICE, 50 * one, SALT);
        vm.prank(aliceFallback);
        forms.selfConvert(VIN, ALICE, 50 * one, SALT);
        assertEq(vintage.balanceOf(aliceFallback), 50 * one);
        _assertInLine();
    }

    // ------------------------------------------------------------ rectification

    function test_RectificationCannotChangeATwoFormSupply() public {
        forms.issueAsNote(VIN, ALICE, 50 * one, "p");
        bytes32 id = rect.propose(VIN, bytes32(0), BOB, one, "court-order");
        vm.prank(rectifierB);
        vm.expectRevert(abi.encodeWithSelector(Registry.ModeMismatch.selector, VIN));
        rect.approve(id);
        bytes32 id2 = rect.propose(VIN, ALICE, BOB, 5 * one, "court-order-2"); // a move is fine
        vm.prank(rectifierB);
        rect.approve(id2);
        assertEq(nreg.balanceOf(VIN, BOB), 5 * one);
        _assertInLine();
    }

    // ------------------------------------------------------------ fuzz: 1:1 both ways

    function testFuzz_ConversionsAreOneForOne(uint96 inAmt, uint96 outAmt) public {
        uint256 a = bound(uint256(inAmt), 1, 10_000 * one);
        uint256 b = bound(uint256(outAmt), 1, a);
        uint256 supplyBefore = vintage.totalSupply();
        forms.issueAsNote(VIN, ALICE, a, "in");
        forms.convertToToken(VIN, ALICE, b, aliceFallback, NoteForms.WalletProof(SALT, 0, ""), "out");
        assertEq(vintage.totalSupply(), supplyBefore, "conversions never mint or burn");
        assertEq(nreg.balanceOf(VIN, ALICE), a - b);
        assertEq(vintage.balanceOf(aliceFallback), b);
        _assertInLine();
    }
}
