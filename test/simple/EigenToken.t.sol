// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {IAccessControlDefaultAdminRules} from
    "@openzeppelin/contracts/access/extensions/IAccessControlDefaultAdminRules.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {EigenToken} from "../../src/simple/EigenToken.sol";
import {TravelRuleRegistry} from "../../src/simple/TravelRuleRegistry.sol";
import {
    SimpleBase,
    MockReserve,
    SilentRevertCompliance,
    ReenteringCompliance,
    Wallet1271,
    EigenTokenV2Mock
} from "./SimpleBase.sol";

contract EigenTokenTest is SimpleBase {
    bytes32 internal constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");

    // ---------------------------------------------------------------- basics

    function test_Metadata() public view {
        assertEq(tok.name(), "EigenEarth Gold");
        assertEq(tok.symbol(), "EEAU");
        assertEq(tok.decimals(), DEC);
        assertEq(tok.identityRegistry(), address(tok));
        assertEq(tok.onchainID(), address(0));
        assertEq(tok.topicsRegistry(), address(0));
        assertEq(tok.issuersRegistry(), address(0));
        assertEq(tok.owner(), address(this));
        assertEq(tok.compliance(), address(reg));
        assertFalse(tok.gated());
    }

    function testFuzz_DecimalsNeverAssumed(uint8 dec) public {
        EigenToken t = _token(dec, address(reg), false);
        assertEq(t.decimals(), dec);
    }

    function test_InitializeRejectsZeroAdmin() public {
        address impl = address(new EigenToken());
        vm.expectRevert(EigenToken.ZeroValue.selector);
        new ERC1967Proxy(impl, abi.encodeCall(EigenToken.initialize, ("n", "s", 6, address(0), 0, address(reg), false)));
    }

    function test_ImplementationIsLocked() public {
        EigenToken impl = new EigenToken();
        vm.expectRevert();
        impl.initialize("n", "s", 6, address(this), 0, address(reg), false);
    }

    // --------------------------------------------------------------- minting

    function test_MintWithRefEmitsAndCountsAllowance() public {
        address m = makeAddr("minter");
        tok.grantRole(tok.MINTER_ROLE(), m);
        tok.setMintAllowance(m, 10 * one);
        vm.expectEmit(address(tok));
        emit EigenToken.Minted(m, alice, 4 * one, "order-1");
        vm.prank(m);
        tok.mintWithRef(alice, 4 * one, "order-1");
        assertEq(tok.mintAllowance(m), 6 * one);
        vm.prank(m);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.MintAllowanceExceeded.selector, m, 6 * one, 7 * one));
        tok.mint(alice, 7 * one);
    }

    function test_MintNeedsRole() public {
        bytes32 role = tok.MINTER_ROLE();
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, alice, role));
        tok.mint(alice, one);
    }

    function test_MintRejectsZero() public {
        vm.expectRevert(EigenToken.ZeroValue.selector);
        tok.mint(alice, 0);
        vm.expectRevert(EigenToken.ZeroValue.selector);
        tok.mint(address(0), one);
    }

    function test_SupplyCap() public {
        tok.setSupplyCap(5 * one);
        assertEq(tok.supplyCap(), 5 * one);
        tok.mint(alice, 5 * one);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.SupplyCapExceeded.selector, 5 * one, 6 * one));
        tok.mint(alice, one);
    }

    function test_ReserveCheck() public {
        MockReserve r = new MockReserve();
        r.set(10 * one, uint64(block.timestamp));
        tok.setReserveOracle(address(r), 1 days);
        (address o, uint64 age) = tok.reserveOracle();
        assertEq(o, address(r));
        assertEq(age, 1 days);
        tok.mint(alice, 10 * one);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.ReserveExceeded.selector, 10 * one, 11 * one));
        tok.mint(alice, one);
        // stale
        r.set(100 * one, uint64(block.timestamp));
        vm.warp(block.timestamp + 1 days + 1);
        vm.expectRevert(
            abi.encodeWithSelector(EigenToken.ReserveStale.selector, uint64(block.timestamp - 1 days - 1), 1 days)
        );
        tok.mint(alice, one);
        // oracle down: fail closed
        r.set(100 * one, uint64(block.timestamp));
        r.breakIt(true);
        vm.expectRevert(EigenToken.ReserveUnavailable.selector);
        tok.mint(alice, one);
        // switched off (vintage tokens)
        tok.setReserveOracle(address(0), 0);
        tok.mint(alice, one);
    }

    // ------------------------------------------------------------- transfers

    function test_OpenTransferToAnyone() public {
        tok.mint(alice, 10 * one);
        vm.prank(alice);
        tok.transfer(carol, 3 * one);
        assertEq(tok.balanceOf(carol), 3 * one);
        assertTrue(tok.isVerified(carol));
    }

    function test_TransferToTokenItselfReverts() public {
        tok.mint(alice, one);
        vm.prank(alice);
        vm.expectRevert(EigenToken.TransferToToken.selector);
        tok.transfer(address(tok), one);
    }

    function test_BlockedCanNeitherSendNorReceive() public {
        tok.mint(alice, 10 * one);
        tok.mint(bob, 10 * one);
        tok.setBlocked(bob, true);
        assertTrue(tok.isBlocked(bob));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.AddressBlocked.selector, bob));
        tok.transfer(bob, one);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.AddressBlocked.selector, bob));
        tok.transfer(alice, one);
        // via transferFrom too (XAUT checks only the caller and the sender)
        vm.prank(bob);
        tok.approve(carol, one);
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.AddressBlocked.selector, bob));
        tok.transferFrom(bob, carol, one);
        // a blocked address cannot be minted to
        vm.expectRevert(abi.encodeWithSelector(EigenToken.AddressBlocked.selector, bob));
        tok.mint(bob, one);
    }

    function test_SanctionsBothPartiesAndFailClosed() public {
        tok.mint(alice, 10 * one);
        sanctions.set(bob, true);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(TravelRuleRegistry.Sanctioned.selector, bob));
        tok.transfer(bob, one);
        sanctions.set(bob, false);
        sanctions.set(alice, true);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(TravelRuleRegistry.Sanctioned.selector, alice));
        tok.transfer(bob, one);
        vm.expectRevert(abi.encodeWithSelector(TravelRuleRegistry.Sanctioned.selector, alice));
        tok.mint(alice, one);
        sanctions.set(alice, false);
        sanctions.breakIt(true); // oracle down: everyone counts as sanctioned
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(TravelRuleRegistry.Sanctioned.selector, alice));
        tok.transfer(bob, one);
    }

    function test_RegistryBlocklist() public {
        tok.mint(alice, 10 * one);
        reg.setBlocked(carol, true);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(TravelRuleRegistry.Blocked.selector, carol));
        tok.transfer(carol, one);
    }

    function test_ComplianceMissingFailsClosed() public {
        tok.mint(alice, 10 * one);
        tok.setCompliance(address(0));
        vm.prank(alice);
        vm.expectRevert(EigenToken.ComplianceNotSet.selector);
        tok.transfer(bob, one);
        vm.expectRevert(EigenToken.ComplianceNotSet.selector);
        tok.mint(alice, one);
        tok.setCompliance(makeAddr("eoa")); // no code
        vm.prank(alice);
        vm.expectRevert(EigenToken.ComplianceNotSet.selector);
        tok.transfer(bob, one);
        tok.setCompliance(address(new SilentRevertCompliance()));
        vm.prank(alice);
        vm.expectRevert(EigenToken.ComplianceFailed.selector);
        tok.transfer(bob, one);
    }

    function test_ComplianceCannotReenter() public {
        tok.mint(alice, 10 * one);
        tok.mint(address(this), 10 * one);
        ReenteringCompliance rc = new ReenteringCompliance();
        tok.setCompliance(address(rc));
        tok.mint(address(rc), one);
        rc.arm(tok, bob);
        vm.prank(alice);
        vm.expectRevert(EigenToken.ReentrantCall.selector);
        tok.transfer(bob, one);
    }

    // --------------------------------------------------------- pause and roll

    function test_EmergencyPauseStopsTransfersNotIssuer() public {
        tok.mint(alice, 10 * one);
        tok.pause();
        assertTrue(tok.paused());
        assertTrue(tok.emergencyPaused());
        vm.prank(alice);
        vm.expectRevert(EigenToken.EnforcedPause.selector);
        tok.transfer(bob, one);
        tok.mint(alice, one); // issuer actions continue (ERC-3643 behaviour)
        tok.burn(alice, one);
        tok.forcedTransfer(alice, bob, one);
        vm.expectRevert(EigenToken.EnforcedPause.selector);
        tok.pause();
        tok.unpause();
        vm.expectRevert(EigenToken.ExpectedPause.selector);
        tok.unpause();
    }

    function test_PauseNeedsPauserOrRoller() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.NotPauserOrRoller.selector, alice));
        tok.pause();
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.NotPauserOrRoller.selector, alice));
        tok.unpause();
    }

    function test_RollPauseIndependentOfEmergencyPause() public {
        address roller = makeAddr("roller");
        tok.grantRole(tok.ROLLER_ROLE(), roller);
        tok.mint(alice, 10 * one);
        vm.prank(roller);
        tok.pause();
        assertTrue(tok.rollPaused());
        assertFalse(tok.emergencyPaused());
        vm.prank(alice);
        vm.expectRevert(EigenToken.RollInProgress.selector);
        tok.transfer(bob, one);
        tok.pause(); // emergency during a roll
        vm.prank(roller);
        tok.unpause(); // roll ends: the emergency pause stays
        assertTrue(tok.paused());
        vm.prank(alice);
        vm.expectRevert(EigenToken.EnforcedPause.selector);
        tok.transfer(bob, one);
        tok.unpause();
        vm.prank(alice);
        tok.transfer(bob, one);
    }

    // ------------------------------------------------------------- freezing

    function test_WholeWalletFreeze() public {
        tok.mint(alice, 10 * one);
        tok.setAddressFrozen(alice, true);
        assertTrue(tok.isFrozen(alice));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.WalletFrozen.selector, alice));
        tok.transfer(bob, one);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.WalletFrozen.selector, alice));
        tok.transfer(alice, 0);
    }

    function test_PartialFreeze() public {
        tok.mint(alice, 10 * one);
        tok.freezePartialTokens(alice, 7 * one);
        assertEq(tok.getFrozenTokens(alice), 7 * one);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.InsufficientFreeBalance.selector, alice, 3 * one, 4 * one));
        tok.transfer(bob, 4 * one);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.BadFreezeAmount.selector, alice, 4 * one));
        tok.freezePartialTokens(alice, 4 * one);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.BadFreezeAmount.selector, alice, 8 * one));
        tok.unfreezePartialTokens(alice, 8 * one);
        tok.unfreezePartialTokens(alice, 2 * one);
        vm.prank(alice);
        tok.transfer(bob, 5 * one);
    }

    function test_BurnDipsIntoFrozen() public {
        tok.mint(alice, 10 * one);
        tok.freezePartialTokens(alice, 8 * one);
        vm.expectEmit(address(tok));
        emit EigenToken.TokensUnfrozen(alice, 3 * one);
        tok.burnWithRef(alice, 5 * one, "settle");
        assertEq(tok.getFrozenTokens(alice), 5 * one);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.InsufficientBalance.selector, alice, 5 * one, 6 * one));
        tok.burn(alice, 6 * one);
        vm.expectRevert(EigenToken.ZeroValue.selector);
        tok.burn(alice, 0);
    }

    // ------------------------------------------------------- enforcement

    function test_ForcedTransferFromBlockedSender() public {
        tok.mint(alice, 10 * one);
        tok.setBlocked(alice, true);
        vm.expectEmit(address(tok));
        emit EigenToken.ForcedTransfer(address(this), alice, bob, 4 * one, 10 * one, 6 * one, 0, 4 * one);
        assertTrue(tok.forcedTransfer(alice, bob, 4 * one));
        // ... but never TO a blocked or sanctioned recipient
        tok.setBlocked(carol, true);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.AddressBlocked.selector, carol));
        tok.forcedTransfer(alice, carol, one);
        sanctions.set(bob, true);
        vm.expectRevert(abi.encodeWithSelector(TravelRuleRegistry.Sanctioned.selector, bob));
        tok.forcedTransfer(alice, bob, one);
        vm.expectRevert(EigenToken.ZeroValue.selector);
        tok.forcedTransfer(alice, address(0), one);
    }

    function test_RecoveryMovesEverything() public {
        tok.mint(alice, 10 * one);
        tok.freezePartialTokens(alice, 3 * one);
        tok.setAddressFrozen(alice, true);
        address fresh = makeAddr("fresh");
        address idRef = makeAddr("kycRecord");
        assertTrue(tok.recoveryAddress(alice, fresh, idRef));
        assertEq(tok.balanceOf(fresh), 10 * one);
        assertEq(tok.getFrozenTokens(fresh), 3 * one);
        assertTrue(tok.isFrozen(fresh));
        assertTrue(tok.isBlocked(alice));
        assertFalse(tok.contains(alice));
        assertTrue(tok.contains(fresh));
        assertEq(tok.identity(fresh), idRef);
        vm.expectRevert(abi.encodeWithSelector(EigenToken.NothingToRecover.selector, alice));
        tok.recover(alice, fresh);
        vm.expectRevert(EigenToken.ZeroValue.selector);
        tok.recover(fresh, address(0));
    }

    // ------------------------------------------------------------- allow-list

    function test_GatedMode() public {
        tok.setGated(true);
        assertFalse(tok.isVerified(carol));
        vm.expectRevert(abi.encodeWithSelector(EigenToken.NotAllowListed.selector, carol));
        tok.mint(carol, one);
        tok.registerIdentity(carol, address(0), 36);
        assertTrue(tok.isVerified(carol));
        assertEq(tok.identity(carol), carol);
        assertEq(tok.investorCountry(carol), 36);
        tok.mint(carol, one);
        tok.deleteIdentity(carol);
        assertFalse(tok.isVerified(carol));
        assertTrue(tok.isBlocked(carol));
        // re-registering lifts the block
        tok.registerIdentity(carol, makeAddr("id"), 36);
        assertFalse(tok.isBlocked(carol));
        vm.expectRevert(EigenToken.ZeroValue.selector);
        tok.registerIdentity(address(0), address(0), 36);
    }

    // ---------------------------------------------------------------- agents

    function test_AgentShim() public {
        address a = makeAddr("agent");
        tok.addAgent(a);
        assertTrue(tok.isAgent(a));
        assertTrue(tok.hasRole(tok.MINTER_ROLE(), a));
        assertEq(tok.mintAllowance(a), type(uint256).max);
        vm.prank(a);
        tok.mint(alice, one);
        assertEq(tok.mintAllowance(a), type(uint256).max); // unlimited is not decremented
        tok.removeAgent(a);
        assertFalse(tok.isAgent(a));
        assertEq(tok.mintAllowance(a), 0);
        vm.expectRevert(EigenToken.ZeroValue.selector);
        tok.addAgent(address(0));
    }

    // ------------------------------------------------------------ admin rules

    function test_SingleAdminTwoStepWithDelay() public {
        EigenToken t = EigenToken(
            address(
                new ERC1967Proxy(
                    address(new EigenToken()),
                    abi.encodeCall(EigenToken.initialize, ("n", "s", 6, address(this), 2 days, address(reg), false))
                )
            )
        );
        bytes32 admin = t.DEFAULT_ADMIN_ROLE();
        vm.expectRevert(IAccessControlDefaultAdminRules.AccessControlEnforcedDefaultAdminRules.selector);
        t.grantRole(admin, alice);
        address safe = makeAddr("safe+timelock");
        t.beginDefaultAdminTransfer(safe);
        vm.prank(safe);
        vm.expectRevert();
        t.acceptDefaultAdminTransfer(); // delay not passed
        vm.warp(block.timestamp + 2 days + 1);
        vm.prank(safe);
        t.acceptDefaultAdminTransfer();
        assertEq(t.owner(), safe);
        assertEq(t.defaultAdmin(), safe);
        assertFalse(t.hasRole(admin, address(this)));
    }

    function test_AdminSettersNeedAdmin() public {
        vm.startPrank(alice);
        vm.expectRevert();
        tok.setCompliance(address(0));
        vm.expectRevert();
        tok.setGated(true);
        vm.expectRevert();
        tok.setSupplyCap(1);
        vm.expectRevert();
        tok.setReserveOracle(address(0), 0);
        vm.expectRevert();
        tok.setMintAllowance(alice, 1);
        vm.expectRevert();
        tok.addAgent(alice);
        vm.stopPrank();
        vm.expectRevert(EigenToken.ZeroValue.selector);
        tok.setMintAllowance(address(0), 1);
    }

    // ---------------------------------------------------------------- permit

    function test_PermitEOA() public {
        (address owner_, uint256 pk) = makeAddrAndKey("permitOwner");
        tok.mint(owner_, 10 * one);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _permitDigest(owner_, bob, 5 * one, tok.nonces(owner_), deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        tok.permit(owner_, bob, 5 * one, deadline, v, r, s);
        assertEq(tok.allowance(owner_, bob), 5 * one);
        vm.prank(bob);
        tok.transferFrom(owner_, carol, 5 * one);
        assertEq(tok.balanceOf(carol), 5 * one);
    }

    function test_PermitBytesFor1271Wallet() public {
        (address key, uint256 pk) = makeAddrAndKey("safeOwner");
        Wallet1271 w = new Wallet1271(key);
        tok.mint(address(w), 10 * one);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _permitDigest(address(w), bob, 2 * one, tok.nonces(address(w)), deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        tok.permit(address(w), bob, 2 * one, deadline, abi.encodePacked(r, s, v));
        assertEq(tok.allowance(address(w), bob), 2 * one);
        // replay fails (nonce used)
        vm.expectRevert();
        tok.permit(address(w), bob, 2 * one, deadline, abi.encodePacked(r, s, v));
        // expired
        vm.warp(deadline + 1);
        vm.expectRevert();
        tok.permit(address(w), bob, 2 * one, deadline, abi.encodePacked(r, s, v));
    }

    function test_Eip712Domain() public view {
        (, string memory name_, string memory version,, address verifying,,) = tok.eip712Domain();
        assertEq(name_, "EigenEarth Gold");
        assertEq(version, "1");
        assertEq(verifying, address(tok));
    }

    // --------------------------------------------------------- Travel Rule, DEX

    function test_TravelRuleThresholdAndOnceOnly() public {
        reg.setPolicyWhole(address(tok), 1_000); // 1,000 whole tokens, from decimals()
        assertEq(reg.policyOf(address(tok)).threshold, 1_000 * one);
        tok.mint(alice, 5_000 * one);
        vm.prank(alice);
        tok.transfer(bob, 999 * one); // below threshold: free
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                TravelRuleRegistry.TravelRuleRecordMissing.selector, address(tok), alice, bob, 1_000 * one
            )
        );
        tok.transfer(bob, 1_000 * one);
        reg.preclear(
            address(tok), alice, bob, 1_000 * one, "ivms", "VASP-A", "VASP-B", uint64(block.timestamp + 1 hours), 1
        );
        assertTrue(reg.canTransfer(address(tok), alice, bob, 1_000 * one));
        vm.prank(alice);
        tok.transfer(bob, 1_000 * one);
        vm.prank(alice); // consumed: a second identical transfer needs a second record
        vm.expectRevert(
            abi.encodeWithSelector(
                TravelRuleRegistry.TravelRuleRecordMissing.selector, address(tok), alice, bob, 1_000 * one
            )
        );
        tok.transfer(bob, 1_000 * one);
    }

    /// @dev D(2): a pool (or the v4 PoolManager, router, Permit2) is exempt from the Travel Rule
    /// only; sanctions and the blocklist still apply to the end user on both legs.
    function test_DexBothLegsScreenedEvenWhenPoolExempt() public {
        reg.setPolicyWhole(address(tok), 1_000);
        reg.setExempt(address(tok), pool, true);
        tok.mint(alice, 5_000 * one);
        tok.mint(pool, 5_000 * one);
        // swap in (user -> pool) and out (pool -> user), above the threshold, no record needed
        vm.prank(alice);
        tok.transfer(pool, 2_000 * one);
        vm.prank(pool);
        tok.transfer(alice, 2_000 * one);
        // a sanctioned user is refused on both legs
        sanctions.set(alice, true);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(TravelRuleRegistry.Sanctioned.selector, alice));
        tok.transfer(pool, one);
        vm.prank(pool);
        vm.expectRevert(abi.encodeWithSelector(TravelRuleRegistry.Sanctioned.selector, alice));
        tok.transfer(alice, one);
    }

    // --------------------------------------------------------------- upgrades

    function test_UpgradeKeepsStorageAndNeedsUpgrader() public {
        tok.mint(alice, 10 * one);
        tok.freezePartialTokens(alice, 2 * one);
        tok.setBlocked(carol, true);
        tok.setSupplyCap(1_000 * one);
        address v2 = address(new EigenTokenV2Mock());
        vm.prank(alice);
        vm.expectRevert();
        tok.upgradeToAndCall(v2, "");
        tok.grantRole(tok.UPGRADER_ROLE(), address(this));
        tok.upgradeToAndCall(v2, "");
        assertEq(EigenTokenV2Mock(address(tok)).version(), 2);
        assertEq(tok.balanceOf(alice), 10 * one);
        assertEq(tok.getFrozenTokens(alice), 2 * one);
        assertTrue(tok.isBlocked(carol));
        assertEq(tok.supplyCap(), 1_000 * one);
        assertEq(tok.decimals(), DEC);
        assertEq(tok.compliance(), address(reg));
        assertEq(tok.owner(), address(this));
    }

    function test_StorageSlotIsErc7201() public view {
        bytes32 expected =
            keccak256(abi.encode(uint256(keccak256("eigengold.storage.EigenToken")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(expected, 0x1fe01e62fca18ff9a32883dd75732c0fd5badd0b193a302e68c9a941abf59500);
        // decimals live in the first word of the namespace (packed with the flags)
        uint256 word = uint256(vm.load(address(tok), expected));
        assertEq(uint8(word), DEC);
    }

    function test_SupportsInterface() public view {
        assertTrue(tok.supportsInterface(type(IAccessControl).interfaceId));
    }

    // -------------------------------------------------------------- gas, hook

    /// @dev Gas of a holder transfer through the full hook (compliance, sanctions oracle,
    /// Travel Rule below threshold). Logged for docs/TOKEN_STANDARD_COMPARISON.md.
    function test_GasHookTransfer() public {
        tok.mint(alice, 10 * one);
        tok.mint(bob, 10 * one);
        vm.prank(alice);
        uint256 g = gasleft();
        tok.transfer(bob, one);
        uint256 used = g - gasleft();
        emit log_named_uint("gas: transfer through the compliance hook (warm recipient)", used);
        assertLt(used, 120_000);
    }

    function _permitDigest(address owner_, address spender, uint256 value, uint256 nonce, uint256 deadline)
        internal
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(abi.encode(PERMIT_TYPEHASH, owner_, spender, value, nonce, deadline));
        return keccak256(abi.encodePacked("\x19\x01", tok.DOMAIN_SEPARATOR(), structHash));
    }
}
