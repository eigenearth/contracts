// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";

import {EigenToken} from "../../src/simple/EigenToken.sol";
import {VaultLedger} from "../../src/simple/VaultLedger.sol";
import {DocumentRegistry} from "../../src/DocumentRegistry.sol";
import {EigenGoldTreasury} from "../../src/Treasury.sol";
import {EigenEarth} from "../../src/earth/EigenEarth.sol";
import {LandAsset, LandType, InterestType, LandState} from "../../src/earth/EigenTypes.sol";
import {ServiceRegistry} from "../../src/services/ServiceRegistry.sol";
import {ServiceKind} from "../../src/services/IEigenService.sol";
import {TreasuryTwin} from "../../src/treasury/TreasuryTwin.sol";
import {SimpleBase, StubApprover, STUB_APPROVER, TEST_VAULT} from "../simple/SimpleBase.sol";
import {Test} from "forge-std/Test.sol";

/// @dev A UUPS target with one extra function: the upgrade keeps the twin's storage.
contract TreasuryTwinV2 is TreasuryTwin {
    function version() external pure returns (uint256) {
        return 2;
    }
}

/// @dev The stateful invariant handler (D36: cap >= issued always; lowering below issued reverts; only the roles act).
/// Every call is made by a chosen actor: the Safe and the KMS key (TREASURY_ROLE), the timelock (TREASURY_CAP_ADMIN),
/// or an outsider. A call that must be refused and was not is counted in `breaches`.
contract TwinHandler is Test {
    TreasuryTwin internal twin;
    EigenToken[2] internal vs;
    address internal safe;
    address internal kmsKey;
    address internal timelock;
    bytes32 internal res;
    uint256 public breaches;
    uint256 public minted;
    uint256 public burned;
    uint256 public calls;
    address internal inventory;

    constructor(TreasuryTwin twin_, EigenToken a, EigenToken b, address safe_, address kms_, address tl, bytes32 res_, address inv) {
        twin = twin_;
        vs[0] = a;
        vs[1] = b;
        safe = safe_;
        kmsKey = kms_;
        timelock = tl;
        res = res_;
        inventory = inv;
    }

    function _v(uint256 s) internal view returns (address) {
        return address(vs[s % 2]);
    }

    function _operator(uint256 s) internal view returns (address) {
        return s % 2 == 0 ? safe : kmsKey;
    }

    function _outsider(uint256 s) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encode("outsider", s % 7)))));
    }

    function issue(uint256 s, uint256 oz) external {
        ++calls;
        address v = _v(s);
        uint256 amt = bound(oz, 1, 3_000) * 1e18;
        (,, uint256 cap, uint256 issued,,,,,) = twin.vintageBook(v);
        (uint256 cCap, uint256 cIssued,,,,,,,) = twin.chainBook();
        vm.prank(_operator(s));
        try twin.issue(v, amt, res) {
            minted += amt;
            if (issued + amt > cap || cIssued + amt > cCap) ++breaches; // must have been refused
        } catch {}
    }

    function decrease(uint256 s, uint256 to) external {
        ++calls;
        address v = s % 3 == 2 ? address(0) : _v(s);
        uint256 issued;
        uint256 cap;
        if (v == address(0)) (cap, issued,,,,,,,) = twin.chainBook();
        else (,, cap, issued,,,,,) = twin.vintageBook(v);
        uint256 newCap = bound(to, 0, cap);
        vm.prank(_operator(s));
        try twin.decreaseCap(v, newCap, "inv") {
            if (newCap < issued || newCap >= cap) ++breaches; // below issued (or not a decrease) must revert
        } catch {}
    }

    function increaseByTimelock(uint256 s, uint256 by) external {
        ++calls;
        address v = s % 3 == 2 ? address(0) : _v(s);
        uint256 cap;
        if (v == address(0)) (cap,,,,,,,,) = twin.chainBook();
        else (,, cap,,,,,,) = twin.vintageBook(v);
        uint256 newCap = cap + bound(by, 1, 2_000) * 1e18;
        vm.prank(timelock);
        twin.increaseCap(v, newCap, res); // the cap admin's path (the timelock executes the Safe's batch)
    }

    function outsiderTries(uint256 s, uint256 kind, uint256 amt) external {
        ++calls;
        address who = _outsider(s);
        address v = _v(s);
        amt = bound(amt, 1, 1_000) * 1e18;
        (,, uint256 cap,,,,,,) = twin.vintageBook(v);
        vm.startPrank(who);
        kind %= 4;
        bool ok;
        if (kind == 0) {
            try twin.issue(v, amt, res) {
                ok = true;
            } catch {}
        } else if (kind == 1) {
            try twin.decreaseCap(v, cap > 0 ? cap - 1 : 0, "x") {
                ok = true;
            } catch {}
        } else if (kind == 2) {
            try twin.increaseCap(v, cap + amt, res) {
                ok = true;
            } catch {}
        } else {
            try twin.buyBack(v, amt, "x") {
                ok = true;
            } catch {}
        }
        vm.stopPrank();
        if (ok) ++breaches;
    }

    function operatorTriesIncrease(uint256 s, uint256 by) external {
        ++calls;
        address v = _v(s);
        (,, uint256 cap,,,,,,) = twin.vintageBook(v);
        vm.prank(_operator(s));
        try twin.increaseCap(v, cap + bound(by, 1, 1_000) * 1e18, res) {
            ++breaches; // TREASURY_ROLE never raises a cap
        } catch {}
    }

    function buyBack(uint256 s, uint256 oz) external {
        ++calls;
        address v = _v(s);
        uint256 out = twin.outstanding(v);
        uint256 bal = EigenToken(v).balanceOf(inventory);
        uint256 lim = out < bal ? out : bal;
        if (lim == 0) return;
        uint256 amt = bound(oz, 1, lim);
        vm.prank(_operator(s));
        twin.buyBack(v, amt, "bb");
        burned += amt;
    }
}

/// @notice The Treasury twin (D36, docs/TREASURY_NFT.md §7.4): the design's ten tests, the owner's cap questions
/// (decrease at once and never below issued; increase only through the timelock after its delay; TREASURY_ROLE can't
/// increase), the cap across issue, substitution and buy-back, and the migration from the interim vintage minter.
contract TreasuryTwinTest is SimpleBase {
    bytes32 internal constant GOLD = "gold";
    bytes32 internal constant RES1 = keccak256("board resolution: Treasury tranche 1");
    bytes32 internal constant RES2 = keccak256("board resolution: cap increase");
    bytes32 internal constant AGR1 = keccak256("mine agreement: gold loan, example mine");
    uint256 internal constant OZ = 1e18;
    uint256 internal constant DELAY = 1 days;

    address internal safe = makeAddr("safe");
    address internal kmsKey = makeAddr("mn-treasury");
    address internal ops = makeAddr("ops");
    address internal inventory = makeAddr("inventory");
    address internal interim = makeAddr("interim-minter");
    address internal minerEscrow = makeAddr("miner-holdback-escrow");

    EigenToken internal v27;
    EigenToken internal v28;
    EigenToken internal eeau;
    DocumentRegistry internal docs;
    EigenEarth internal earth;
    ServiceRegistry internal services;
    TimelockController internal timelock;
    VaultLedger internal ledger;
    EigenGoldTreasury internal treasury;
    TreasuryTwin internal twin;
    uint256 internal twinId;
    uint256 internal mineId;

    function setUp() public override {
        super.setUp();
        v27 = _vintage("EEAU2027");
        v28 = _vintage("EEAU2028");
        eeau = _token(18, address(reg), false);
        reg.setPolicy(address(eeau), true, 0);
        eeau.grantRole(eeau.MINTER_ROLE(), address(this));
        eeau.setMintAllowance(address(this), type(uint256).max);

        docs = DocumentRegistry(
            address(new ERC1967Proxy(address(new DocumentRegistry()), abi.encodeCall(DocumentRegistry.initialize, (address(this)))))
        );
        docs.grantRole(docs.REGISTRAR_ROLE(), address(this));
        docs.register(RES1, "rch", "BOARD_RESOLUTION", "ipfs://res1");
        docs.register(RES2, "rch", "BOARD_RESOLUTION", "ipfs://res2");
        docs.register(AGR1, "mine", "GOLD_LOAN", "ipfs://agr1");

        earth = EigenEarth(
            address(new ERC1967Proxy(address(new EigenEarth()), abi.encodeCall(EigenEarth.initialize, ("EigenEarth", "EARTH", address(this)))))
        );
        earth.grantRole(earth.TREASURY_REGISTRAR_ROLE(), address(this));
        twinId = earth.mint(safe, _treasuryAsset());
        earth.setLandVerified(twinId, true);
        mineId = earth.mint(makeAddr("miner"), _mineAsset());
        earth.setLandVerified(mineId, true);

        services = ServiceRegistry(
            address(
                new ERC1967Proxy(
                    address(new ServiceRegistry()), abi.encodeCall(ServiceRegistry.initialize, (address(earth), address(this)))
                )
            )
        );

        address[] memory proposers = new address[](1);
        proposers[0] = safe;
        timelock = new TimelockController(DELAY, proposers, proposers, address(0));

        ledger = VaultLedger(
            address(new ERC1967Proxy(address(new VaultLedger()), abi.encodeCall(VaultLedger.initialize, (address(this), 0))))
        );
        treasury = EigenGoldTreasury(
            address(new ERC1967Proxy(address(new EigenGoldTreasury()), abi.encodeCall(EigenGoldTreasury.initialize, (address(this), 1200, 5000))))
        );

        twin = _deployTwin();
        // The token's side: MINTER with an allowance (a backstop: the twin's own caps bind), BURNER (buy-back from the
        // inventory only).
        for (uint256 i; i < 2; ++i) {
            EigenToken t = i == 0 ? v27 : v28;
            t.grantRole(t.MINTER_ROLE(), address(twin));
            t.setMintAllowance(address(twin), (i == 0 ? 7_000 : 3_000) * OZ);
            t.grantRole(t.BURNER_ROLE(), address(twin));
        }
        // The service attachment (D19): governance approves, the NFT owner (the Safe) consents, an operator attaches.
        services.approveService(address(twin), ServiceKind.Commodity, true);
        vm.prank(safe);
        services.consentToAttach(twinId, address(twin), true);
        services.attach(twinId, address(twin));

        // The stateful invariants (invariant_* below) drive only this handler.
        handler = new TwinHandler(twin, v27, v28, safe, kmsKey, address(timelock), RES1, inventory);
        targetContract(address(handler));
    }

    // ========================================== stateful invariants (D36, tests first)

    TwinHandler internal handler;

    /// Every vintage's cap, and the chain cap, is never below what was issued.
    function invariant_CapAtLeastIssued() public view {
        (uint256 cCap, uint256 cIssued,,,,,,,) = twin.chainBook();
        assertLe(cIssued, cCap, "chain cap >= issued");
        for (uint256 j; j < 2; ++j) {
            (,, uint256 cap, uint256 issued,,,,,) = twin.vintageBook(j == 0 ? address(v27) : address(v28));
            assertLe(issued, cap, "vintage cap >= issued");
        }
    }

    /// No call that had to be refused succeeded: an issue past a cap, a decrease below issued, an outsider's issue,
    /// decrease, increase or buy-back, and TREASURY_ROLE raising a cap.
    function invariant_OnlyTheRolesAct() public view {
        assertEq(handler.breaches(), 0, "a refused action succeeded");
    }

    /// The tokens follow the books: supply = minted - burned = issued - bought back.
    function invariant_SupplyFollowsBooks() public view {
        assertEq(v27.totalSupply() + v28.totalSupply(), handler.minted() - handler.burned());
        assertEq(twin.issuedTotal() - twin.boughtBackTotal(), handler.minted() - handler.burned());
    }

    // ---------------------------------------------------------------- fixture

    function _vintage(string memory sym) internal returns (EigenToken t) {
        t = EigenToken(
            address(
                new ERC1967Proxy(
                    address(new EigenToken()),
                    abi.encodeCall(EigenToken.initialize, (sym, sym, 18, address(this), 0, address(reg), false))
                )
            )
        );
        reg.setPolicy(address(t), true, 0);
        t.grantRole(t.MINTER_ROLE(), address(this));
        t.grantRole(t.BURNER_ROLE(), address(this));
        t.setMintAllowance(address(this), type(uint256).max);
    }

    function _treasuryAsset() internal pure returns (LandAsset memory a) {
        a.title = "EigenGold Treasury: Reserve Capital Holdings Ltd";
        a.metadataCid = "bafy-treasury";
        a.geojsonCid = "bafy-point-charlestown";
        a.geomKey = keccak256("KN-N:Charlestown:registered-office");
        a.landType = LandType.UrbanLand;
        a.interest = InterestType.Treasury;
        a.jurisdiction = 659;
        a.subdivision = "KN-N";
        a.soulbound = false; // forced to true for a Treasury interest
    }

    function _mineAsset() internal pure returns (LandAsset memory a) {
        a.title = "Example mine (fictional)";
        a.geomKey = keccak256("example-mine");
        a.landType = LandType.MinedLand;
        a.interest = InterestType.ProjectEnvelope;
        a.jurisdiction = 36;
        a.subdivision = "AU-QLD";
    }

    function _deployTwin() internal returns (TreasuryTwin t) {
        return _deployTwinOf(GOLD);
    }

    function _deployTwinOf(bytes32 metal) internal returns (TreasuryTwin t) {
        TreasuryTwin.Init memory p;
        p.admin = address(timelock);
        p.treasuryOperators = new address[](2);
        p.treasuryOperators[0] = safe;
        p.treasuryOperators[1] = kmsKey;
        p.pausers = new address[](1);
        p.pausers[0] = ops;
        p.guardians = new address[](1);
        p.guardians[0] = safe;
        p.earth = address(earth);
        p.twinTokenId = twinId;
        p.serviceRegistry = address(services);
        p.documents = address(docs);
        p.vaultLedger = address(ledger);
        p.commodity = metal;
        p.treasury = address(treasury);
        p.inventory = inventory;
        p.chainCap = 10_000 * OZ; // Base's share of the 20,000 oz programme (D36 as raised, owner 7 Dec 2026)
        p.maxPerIssue = 2_500 * OZ;
        p.holdbackBps = 1200;
        p.vintageTokens = new address[](2);
        p.vintageTokens[0] = address(v27);
        p.vintageTokens[1] = address(v28);
        p.vintageYears = new uint16[](2);
        p.vintageYears[0] = 2027;
        p.vintageYears[1] = 2028;
        p.vintageCaps = new uint256[](2);
        p.vintageCaps[0] = 3_500 * OZ;
        p.vintageCaps[1] = 1_500 * OZ;
        p.vintageCoverBy = new uint64[](2);
        p.vintageCoverBy[0] = 1806451200; // 31 March 2027 00:00 UTC
        p.vintageCoverBy[1] = 1838073600; // 31 March 2028 00:00 UTC
        t = TreasuryTwin(address(new ERC1967Proxy(address(new TreasuryTwin()), abi.encodeCall(TreasuryTwin.initialize, (p)))));
    }

    function _issue(EigenToken v, uint256 oz) internal {
        vm.prank(safe);
        twin.issue(address(v), oz * OZ, RES1);
    }

    /// The timelock batch the admin panel builds for a cap increase (the twin, then the token's backstops).
    function _increaseBatch(address vintage, uint256 newCap)
        internal
        view
        returns (address[] memory targets, uint256[] memory values, bytes[] memory payloads)
    {
        targets = new address[](1);
        values = new uint256[](1);
        payloads = new bytes[](1);
        targets[0] = address(twin);
        payloads[0] = abi.encodeCall(TreasuryTwin.increaseCap, (vintage, newCap, RES2));
    }

    // ============================================== the design's ten tests (§7.4)

    /// 1. The cap: issuance above the cap reverts, across two vintages; inventory (unsold tokens) counts.
    function test_01_CapAcrossVintagesInventoryCounts() public {
        _issue(v27, 2_500);
        _issue(v27, 1_000);
        assertEq(v27.balanceOf(inventory), 3_500 * OZ, "minted to RCH's inventory, unsold: counted");
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.CapExceeded.selector, address(v27), 3_500 * OZ, 3_501 * OZ));
        twin.issue(address(v27), OZ, RES1);
        _issue(v28, 1_500);
        assertEq(twin.issuedTotal(), 5_000 * OZ);
        // The cap raised to 20,000 oz out to 2031 (owner, 7 Dec 2026): 10,000 a chain; the launch split (3,500 / 1,500)
        // unchanged; the other 5,000 a chain go to 2029-2031 (2,500 / 1,500 / 1,000, docs/ROLL_POOLS_PLAN.md section 6),
        // listed by the timelock's addVintage.
        uint16[3] memory yrs = [uint16(2029), 2030, 2031];
        uint256[3] memory caps = [uint256(2_500), 1_500, 1_000];
        string[3] memory syms = ["EEAU2029", "EEAU2030", "EEAU2031"];
        EigenToken[3] memory later;
        for (uint256 i; i < 3; ++i) {
            later[i] = _vintage(syms[i]);
            later[i].grantRole(later[i].MINTER_ROLE(), address(twin));
            later[i].setMintAllowance(address(twin), caps[i] * OZ);
            vm.prank(address(timelock));
            twin.addVintage(address(later[i]), yrs[i], caps[i] * OZ, 0);
            _issue(later[i], caps[i]);
        }
        assertEq(twin.issuedTotal(), 10_000 * OZ, "the whole chain cap, across five vintages");
        // The chain cap binds across vintages even where a vintage has room.
        vm.prank(address(timelock));
        twin.increaseCap(address(v28), 2_000 * OZ, RES2);
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.ChainCapExceeded.selector, 10_000 * OZ, 10_001 * OZ));
        twin.issue(address(v28), OZ, RES1);
        // Selling from the inventory frees nothing: issued is what counts.
        vm.prank(inventory);
        v27.transfer(alice, 100 * OZ);
        assertEq(twin.room(address(v27)), 0);
    }

    /// 2. No sunset, and the pause: issuance continues for as long as there is room under the caps; the pause stops
    /// Treasury issuance only.
    function test_02_NoSunsetAndPause() public {
        vm.prank(ops);
        twin.pauseIssuance();
        vm.prank(safe);
        vm.expectRevert(TreasuryTwin.IssuancePausedError.selector);
        twin.issue(address(v27), OZ, RES1);
        // Transfers continue: the pause is the twin's, not the token's.
        v27.mint(alice, OZ);
        vm.prank(alice);
        v27.transfer(bob, OZ);
        vm.prank(ops);
        twin.unpauseIssuance();
        _issue(v27, 1);
        // No sunset (owner, 4 Dec 2026: "we need it forever"): years on, issuance is still limited only by the caps.
        vm.warp(block.timestamp + 20 * 365 days);
        _issue(v27, 1);
        assertEq(twin.issuedTotal(), 2 * OZ);
    }

    /// 3. Who issues: only TREASURY_ROLE; each issue names a valid resolution; a revoked one blocks it; the per-call
    /// limit applies.
    function test_03_OnlyTreasuryRoleWithValidResolution() public {
        bytes32 treasuryRole = twin.TREASURY_ROLE();
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, alice, treasuryRole)
        );
        twin.issue(address(v27), OZ, RES1);
        vm.prank(address(timelock)); // not even the timelock: it holds the cap admin, not the issuing role
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, address(timelock), treasuryRole
            )
        );
        twin.issue(address(v27), OZ, RES1);
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.InvalidDocument.selector, keccak256("never registered")));
        twin.issue(address(v27), OZ, keccak256("never registered"));
        vm.prank(kmsKey); // the server's KMS key issues too (its KMS policy: issue and decreaseCap only)
        twin.issue(address(v27), OZ, RES1);
        docs.grantRole(docs.ENFORCER_ROLE(), address(this));
        docs.invalidate(RES1, "case-1", "resolution rescinded");
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.InvalidDocument.selector, RES1));
        twin.issue(address(v27), OZ, RES1);
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.PerIssueExceeded.selector, 2_500 * OZ, 2_501 * OZ));
        twin.issue(address(v27), 2_501 * OZ, RES2);
    }

    /// 4. Substitution: a verified mine twin and a valid agreement; no tokens minted or burned; the Treasury book and
    /// the mine's figure move together; never onto the Treasury twin itself or an unverified mine.
    function test_04_Substitution() public {
        _issue(v28, 1_000);
        uint256 supply = v28.totalSupply();
        vm.prank(safe);
        bytes32 sid = twin.recordSubstitution(address(v28), mineId, 400 * OZ, AGR1);
        assertEq(twin.outstanding(address(v28)), 1_000 * OZ, "a proposal moves nothing (TWIN-01)");
        vm.prank(kmsKey); // a different TREASURY_ROLE key approves
        twin.approveSubstitution(sid);
        assertEq(v28.totalSupply(), supply, "no tokens minted or burned");
        assertEq(twin.outstanding(address(v28)), 600 * OZ);
        assertEq(twin.substitutedToMine(mineId), 400 * OZ);
        vm.startPrank(safe);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.NotAMine.selector, twinId));
        twin.recordSubstitution(address(v28), twinId, OZ, AGR1);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.InvalidDocument.selector, RES2 ^ AGR1));
        twin.recordSubstitution(address(v28), mineId, OZ, RES2 ^ AGR1);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.ExceedsOutstanding.selector, 600 * OZ, 601 * OZ));
        twin.recordSubstitution(address(v28), mineId, 601 * OZ, AGR1);
        vm.stopPrank();
        earth.setState(mineId, LandState.Disputed);
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.NotAMine.selector, mineId));
        twin.recordSubstitution(address(v28), mineId, OZ, AGR1);
    }

    /// 5. A Treasury shortfall never touches a miner's Holdback or the Top-Up: the twin has no route to them, burns
    /// only from RCH's inventory, and is never called on a mine; its shortfall is met from the Treasury (the Treasury
    /// Holdback in the hard layer, then the reserve), then holders.
    function test_05_TreasuryShortfallNeverDrawsOnMiners() public {
        v28.mint(minerEscrow, 100 * OZ); // a miner's Holdback, escrowed
        _issue(v28, 1_000);
        vm.prank(safe);
        bytes32 sid = twin.recordSubstitution(address(v28), mineId, 100 * OZ, AGR1);
        vm.prank(kmsKey);
        twin.approveSubstitution(sid);
        vm.startPrank(safe);
        twin.buyBack(address(v28), 50 * OZ, "bb-1");
        twin.decreaseCap(address(v28), 1_000 * OZ, "lower");
        vm.stopPrank();
        assertEq(v28.balanceOf(minerEscrow), 100 * OZ, "the miner's Holdback is untouched by every twin action");
        // The twin holds no role on the Treasury, the ledger, the escrow or the pool.
        assertFalse(treasury.hasRole(treasury.APPLIER_ROLE(), address(twin)));
        assertFalse(ledger.hasRole(ledger.DEFAULT_ADMIN_ROLE(), address(twin)));
        // Settlement of the Treasury shortfall (850 oz outstanding at 30 September, nothing substituted further):
        // the Treasury Holdback (gold in the hard layer) first, through the Treasury's own waterfall.
        eeau.mint(address(treasury), 120 * OZ);
        treasury.listAsset(address(eeau), EigenGoldTreasury.Kind.Gold, 0, address(0));
        treasury.listVintage("EEAU2028", address(v28));
        vm.prank(safe);
        twin.setTreasuryHoldback(120 * OZ, "earmark-1");
        treasury.grantRole(treasury.SETTLER_ROLE(), address(this));
        treasury.grantRole(treasury.APPLIER_ROLE(), address(this));
        treasury.recordSettlement("EEAU2028", 120 * OZ, 0, 0, "treasury-shortfall");
        treasury.makeHoldersWhole("EEAU2028", address(eeau), alice, 120 * OZ, "settle");
        assertEq(eeau.balanceOf(alice), 120 * OZ, "holders paid from the Treasury Holdback's gold");
        assertEq(v28.balanceOf(minerEscrow), 100 * OZ, "still untouched");
    }

    /// 6. The other way: a mine's shortfall can draw the Treasury Holdback (it gives, never receives). The gold the
    /// twin records as its Holdback is in the Treasury's hard layer, so the D3 waterfall reaches it for a mine vintage.
    function test_06_TreasuryHoldbackGivesToMines() public {
        _issue(v27, 1_000);
        eeau.mint(address(treasury), 120 * OZ);
        treasury.listAsset(address(eeau), EigenGoldTreasury.Kind.Gold, 0, address(0));
        vm.prank(safe);
        twin.setTreasuryHoldback(120 * OZ, "earmark-1");
        (, uint256 required, uint256 earmarked, uint256 hardHeld,) = twin.holdbackBook();
        assertEq(required, 120 * OZ, "12% of 1,000 oz");
        assertEq(earmarked, 120 * OZ);
        assertEq(hardHeld, 120 * OZ, "the hard layer the Treasury holds");
        treasury.listVintage("MINE-2027", address(v27));
        treasury.grantRole(treasury.SETTLER_ROLE(), address(this));
        treasury.grantRole(treasury.APPLIER_ROLE(), address(this));
        treasury.recordSettlement("MINE-2027", 30 * OZ, 0, 0, "mine shortfall after Holdback");
        treasury.makeHoldersWhole("MINE-2027", address(eeau), bob, 30 * OZ, "settle");
        assertEq(eeau.balanceOf(bob), 30 * OZ);
        // Nothing here moved the twin's books: a reference only (no auto movement).
        (,, earmarked, hardHeld,) = twin.holdbackBook();
        assertEq(earmarked, 120 * OZ);
        assertEq(hardHeld, 90 * OZ, "the page shows the hard layer short of the earmark");
    }

    /// 7. The standby facility is a record: no reserve figure moves; its event is emitted; drawn ≤ limit.
    function test_07_StandbyFacilityNeverReserve() public {
        uint256 before = treasury.reserveValue();
        vm.expectEmit(address(twin));
        emit TreasuryTwin.StandbyFacilitySet(10_000_000e18, 0, 2, 0);
        vm.prank(safe);
        twin.setStandbyFacility(10_000_000e18, 0, 2, 0);
        assertEq(treasury.reserveValue(), before);
        (uint256 limit, uint256 drawn, uint8 status, bytes32 doc,) = twin.facilityBook();
        assertEq(limit, 10_000_000e18);
        assertEq(drawn, 0);
        assertEq(status, 2);
        assertEq(doc, bytes32(0), "availability not yet evidenced");
        vm.prank(safe);
        vm.expectRevert(TreasuryTwin.BadFacility.selector);
        twin.setStandbyFacility(1, 2, 3, 0);
    }

    /// 8. Delivery from bought bars: a vault receipt naming the Treasury twin (lot of RCH's bar list, signed by the
    /// vault and RCH's approver) is what a delivery is recorded against, and no more than it holds.
    function test_08_DeliveryFromBoughtBarsNamingTheTwin() public {
        _issue(v28, 500);
        (address signer, uint256 key) = makeAddrAndKey("vault-signer");
        ledger.grantRole(ledger.LOT_OPERATOR_ROLE(), address(this));
        ledger.setVault(TEST_VAULT, true, "vault record");
        vm.etch(STUB_APPROVER, address(new StubApprover()).code);
        ledger.setIssuerApprover(STUB_APPROVER, true);
        ledger.setVaultSigner(TEST_VAULT, signer, true);
        ledger.setVaultThreshold(TEST_VAULT, 1);
        bytes32 lotId = "RCH-BARS-0001";
        ledger.openLot(GOLD, 2028, twinId, lotId, 200 * OZ);
        VaultLedger.VaultReceipt memory r = VaultLedger.VaultReceipt(
            TEST_VAULT, GOLD, 2028, twinId, lotId, 200 * OZ, "bar list hash", uint64(block.timestamp), uint64(block.timestamp + 1 hours)
        );
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(key, this.digestOf(r));
        address[] memory who = new address[](2);
        bytes[] memory sigs = new bytes[](2);
        who[0] = signer;
        who[1] = STUB_APPROVER;
        sigs[0] = abi.encodePacked(rr, s, v);
        sigs[1] = "RCH-APPROVED";
        ledger.confirmReceipt(r, who, sigs);
        vm.startPrank(safe);
        twin.recordDelivered(address(v28), 150 * OZ, lotId);
        vm.expectRevert(
            abi.encodeWithSelector(TreasuryTwin.ExceedsLot.selector, ledger.lotKey(GOLD, 2028, twinId, lotId), 50 * OZ, 51 * OZ)
        );
        twin.recordDelivered(address(v28), 51 * OZ, lotId);
        // A lot naming a mine (not the twin) does not count.
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.ExceedsLot.selector, ledger.lotKey(GOLD, 2028, twinId, "OTHER"), 0, OZ));
        twin.recordDelivered(address(v28), OZ, "OTHER");
        vm.stopPrank();
        assertEq(twin.outstanding(address(v28)), 350 * OZ);
    }

    function digestOf(VaultLedger.VaultReceipt calldata r) external view returns (bytes32) {
        return ledger.receiptDigest(r);
    }

    /// 9. Invariants, fuzzed: outstanding ≤ cap and issued ≤ cap at every step; the token's supply minted by the twin
    /// = outstanding + substituted + delivered (substitution and delivery move books, not tokens; buy-backs burn).
    function testFuzz_09_Invariants(uint256 seed) public {
        uint256 minted;
        uint256 burned;
        for (uint256 i; i < 24; ++i) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            EigenToken v = r & 1 == 0 ? v27 : v28;
            uint256 amt = ((r >> 8) % 900 + 1) * OZ;
            uint256 kind = (r >> 64) % 4;
            vm.startPrank(safe);
            if (kind == 0 && amt <= twin.room(address(v))) {
                twin.issue(address(v), amt, RES1);
                minted += amt;
            } else if (kind == 1 && amt <= twin.outstanding(address(v))) {
                bytes32 sid = twin.recordSubstitution(address(v), mineId, amt, AGR1);
                vm.stopPrank();
                vm.prank(kmsKey);
                twin.approveSubstitution(sid);
                vm.startPrank(safe);
            } else if (kind == 2 && amt <= twin.outstanding(address(v)) && amt <= v.balanceOf(inventory)) {
                twin.buyBack(address(v), amt, "bb");
                burned += amt;
            } else if (kind == 3) {
                (,, uint256 cap, uint256 issued,,,,,) = twin.vintageBook(address(v));
                uint256 newCap = issued + (cap - issued) / 2;
                if (newCap < cap) twin.decreaseCap(address(v), newCap, "lower");
            }
            vm.stopPrank();
            (uint256 cCap, uint256 cIssued,,,, uint256 cOut,,,) = twin.chainBook();
            assertLe(cIssued, cCap);
            assertLe(cOut, cIssued);
            for (uint256 j; j < 2; ++j) {
                (,, uint256 cap, uint256 issued, uint256 sub, uint256 bb, uint256 del, uint256 out,) =
                    twin.vintageBook(j == 0 ? address(v27) : address(v28));
                assertLe(issued, cap);
                assertEq(out + sub + bb + del, issued);
            }
        }
        assertEq(v27.totalSupply() + v28.totalSupply(), minted - burned);
        assertEq(twin.issuedTotal() - twin.boughtBackTotal(), minted - burned);
        assertEq(twin.obligationsOutstanding(twinId), twin.outstandingTotal());
    }

    /// 10. Upgrade: the twin's storage survives a UUPS upgrade by the timelock; EigenEarth's records and the new
    /// interest type sit beside the old ones (append-only enum).
    function test_10_UpgradeKeepsStorage() public {
        _issue(v27, 700);
        TreasuryTwinV2 impl = new TreasuryTwinV2();
        vm.prank(safe);
        vm.expectRevert();
        twin.upgradeToAndCall(address(impl), "");
        vm.prank(address(timelock));
        twin.upgradeToAndCall(address(impl), "");
        assertEq(TreasuryTwinV2(address(twin)).version(), 2);
        assertEq(twin.issuedTotal(), 700 * OZ);
        (,, uint256 cap, uint256 issued,,,,,) = twin.vintageBook(address(v27));
        assertEq(cap, 3_500 * OZ);
        assertEq(issued, 700 * OZ);
        assertEq(uint8(InterestType.Treasury), 12, "appended after MiningClaim");
        assertEq(uint8(InterestType.MiningClaim), 11);
        LandAsset memory a = earth.getLandAsset(mineId);
        assertEq(uint8(a.interest), uint8(InterestType.ProjectEnvelope));
    }

    // ===================================================== the owner's cap questions

    /// Decrease: immediate, by TREASURY_ROLE (Safe or the KMS key), never below issued; vintage and chain caps.
    function test_DecreaseImmediateRefusedBelowIssued() public {
        _issue(v27, 1_200);
        vm.prank(kmsKey);
        twin.decreaseCap(address(v27), 2_000 * OZ, "board minute 7");
        (,, uint256 cap,,,,,,) = twin.vintageBook(address(v27));
        assertEq(cap, 2_000 * OZ, "in force at once, no delay");
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.BelowIssued.selector, 1_200 * OZ, 1_199 * OZ));
        twin.decreaseCap(address(v27), 1_199 * OZ, "too low");
        vm.prank(safe);
        twin.decreaseCap(address(v27), 1_200 * OZ, "to issued exactly");
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.NotADecrease.selector, 1_200 * OZ, 1_200 * OZ));
        twin.decreaseCap(address(v27), 1_200 * OZ, "same");
        vm.prank(safe);
        twin.decreaseCap(address(0), 4_000 * OZ, "chain cap");
        assertEq(twin.chainCap(), 4_000 * OZ);
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.BelowIssued.selector, 1_200 * OZ, 1_000 * OZ));
        twin.decreaseCap(address(0), 1_000 * OZ, "below the chain's issued");
        vm.prank(alice);
        vm.expectRevert(TreasuryTwin.Unauthorized.selector);
        twin.decreaseCap(address(v28), 1, "stranger");
    }

    /// Increase: only through the timelock, after its delay; the scheduled increase is reported on chain.
    function test_IncreaseOnlyViaTimelockWithDelay() public {
        (address[] memory t, uint256[] memory v, bytes[] memory p) = _increaseBatch(address(v27), 5_000 * OZ);
        bytes32 salt = "increase-1";
        vm.prank(safe);
        timelock.scheduleBatch(t, v, p, bytes32(0), salt, DELAY);
        bytes32 id = timelock.hashOperationBatch(t, v, p, bytes32(0), salt);
        vm.expectEmit(address(twin));
        emit TreasuryTwin.TreasuryCapIncreaseScheduled(id, address(v27), 3_500 * OZ, 5_000 * OZ, RES2, block.timestamp + DELAY);
        vm.prank(alice); // anyone may report it; the twin checks the timelock
        twin.noteCapIncreaseScheduled(t, v, p, bytes32(0), salt);
        // Not before the delay.
        vm.warp(block.timestamp + DELAY - 1);
        vm.prank(safe);
        vm.expectRevert();
        timelock.executeBatch(t, v, p, bytes32(0), salt);
        vm.warp(block.timestamp + 1);
        vm.expectEmit(address(twin));
        emit TreasuryTwin.TreasuryCapIncreaseExecuted(address(v27), 3_500 * OZ, 5_000 * OZ, RES2);
        vm.prank(safe);
        timelock.executeBatch(t, v, p, bytes32(0), salt);
        (,, uint256 cap,,,,,,) = twin.vintageBook(address(v27));
        assertEq(cap, 5_000 * OZ);
        // Once executed it is no longer pending: reporting it again is refused.
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.NotPending.selector, id));
        twin.noteCapIncreaseScheduled(t, v, p, bytes32(0), salt);
    }

    /// TREASURY_ROLE can't increase anything, nor take the cap admin's role.
    function test_TreasuryRoleCannotIncrease() public {
        bytes32 capAdmin = twin.TREASURY_CAP_ADMIN();
        bytes32 treasuryRole = twin.TREASURY_ROLE();
        for (uint256 i; i < 2; ++i) {
            address who = i == 0 ? safe : kmsKey;
            vm.startPrank(who);
            vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, who, capAdmin));
            twin.increaseCap(address(v27), 9_999 * OZ, RES2);
            vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, who, capAdmin));
            twin.increaseCap(address(0), 9_999 * OZ, RES2);
            vm.expectRevert(TreasuryTwin.Unauthorized.selector);
            twin.setMaxPerIssue(5_000 * OZ);
            vm.expectRevert(
                abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, who, twin.DEFAULT_ADMIN_ROLE())
            );
            twin.grantRole(capAdmin, who);
            vm.stopPrank();
        }
        // Not even the admin may give one account both roles.
        vm.prank(address(timelock));
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.RoleConflict.selector, capAdmin, safe));
        twin.grantRole(capAdmin, safe);
        vm.prank(address(timelock));
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.RoleConflict.selector, treasuryRole, address(timelock)));
        twin.grantRole(treasuryRole, address(timelock));
        // A batch with no increase in it is not reported as one.
        address[] memory t = new address[](1);
        uint256[] memory v = new uint256[](1);
        bytes[] memory p = new bytes[](1);
        t[0] = address(twin);
        p[0] = abi.encodeCall(TreasuryTwin.unpauseIssuance, ());
        vm.prank(safe);
        timelock.scheduleBatch(t, v, p, bytes32(0), "x", DELAY);
        vm.expectRevert(TreasuryTwin.NoCapIncreaseInBatch.selector);
        twin.noteCapIncreaseScheduled(t, v, p, bytes32(0), "x");
    }

    /// The cap across issue, substitution and buy-back: retiring ounces frees no room (decision 4); a decrease is
    /// measured against issued, not outstanding.
    function test_CapRespectedAcrossIssueSubstituteBuyBack() public {
        _issue(v28, 1_500);
        vm.prank(safe);
        bytes32 sid = twin.recordSubstitution(address(v28), mineId, 500 * OZ, AGR1);
        vm.prank(kmsKey);
        twin.approveSubstitution(sid);
        vm.startPrank(safe);
        twin.buyBack(address(v28), 200 * OZ, "bb-1");
        assertEq(twin.outstanding(address(v28)), 800 * OZ);
        assertEq(twin.room(address(v28)), 0, "no room reused");
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.CapExceeded.selector, address(v28), 1_500 * OZ, 1_501 * OZ));
        twin.issue(address(v28), OZ, RES1);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.NotADecrease.selector, 1_500 * OZ, 1_500 * OZ));
        twin.decreaseCap(address(v28), 1_500 * OZ, "x");
        // Above what is outstanding (800 oz) is refused first; the inventory check follows (below).
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.ExceedsOutstanding.selector, 800 * OZ, 1_301 * OZ));
        twin.buyBack(address(v28), 1_301 * OZ, "more than outstanding");
        vm.stopPrank();
        assertEq(v28.balanceOf(inventory), 1_300 * OZ);
        assertEq(v28.totalSupply(), 1_300 * OZ);
        // A buy-back burns only from the inventory: a holder's tokens are out of reach.
        v28.mint(alice, 10 * OZ);
        vm.prank(inventory);
        v28.transfer(alice, 1_300 * OZ);
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.ExceedsInventory.selector, 0, OZ));
        twin.buyBack(address(v28), OZ, "nothing in the inventory");
        assertEq(v28.balanceOf(alice), 1_310 * OZ);
    }

    // ================================================================= the NFT

    /// The Treasury twin NFT: only the registrar mints one; always soulbound; no tenements; attached service.
    function test_TreasuryNft() public {
        vm.prank(alice);
        vm.expectRevert(EigenEarth.NotTreasuryRegistrar.selector);
        earth.mint(alice, _treasuryAsset());
        assertTrue(earth.isTreasury(twinId));
        assertFalse(earth.isTreasury(mineId));
        assertTrue(earth.locked(twinId), "soulbound though minted with soulbound = false");
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(EigenEarth.Soulbound.selector, twinId));
        earth.transferFrom(safe, alice, twinId);
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(EigenEarth.TreasuryHasNoTenements.selector, twinId));
        earth.linkTenement(twinId, "x", "y", "AU-QLD:ML", "uri");
        LandAsset memory a = earth.getLandAsset(twinId);
        assertEq(a.jurisdiction, 659);
        assertEq(a.subdivision, bytes32("KN-N"));
        assertEq(earth.ownerOf(twinId), safe);
        assertTrue(services.isAttached(twinId, address(twin)));
        // The service can't detach while Treasury ounces are outstanding.
        _issue(v27, 10);
        vm.expectRevert();
        services.detach(twinId, address(twin));
        vm.prank(safe);
        twin.buyBack(address(v27), 10 * OZ, "all back");
        services.detach(twinId, address(twin));
        // A twin that is disputed or retired issues nothing.
        services.approveService(address(twin), ServiceKind.Commodity, true);
        earth.setState(twinId, LandState.Disputed);
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.TwinNotActive.selector, twinId));
        twin.issue(address(v27), OZ, RES1);
    }

    // ============================================================ the migration

    /// The interim vintage minter (MAINNET_LAUNCH §3.1) replaced by the twin in one timelock batch: the twin gets
    /// MINTER with the interim minter's remaining allowance and BURNER; the interim minter loses its allowance and
    /// MINTER; the twin imports what the interim minter issued, read at execution.
    /// One twin per metal (owner, 6 December 2026; D19): the service's obligation asset is the twin's own commodity,
    /// never a hard-coded "gold"; troy ounces for the precious metals, pounds for copper (D18), 18 places.
    function test_ObligationAssetIsTheTwinsMetal() public {
        (bytes32 asset, bytes32 unit, uint8 dec) = twin.obligationAsset();
        assertEq(asset, GOLD);
        assertEq(unit, bytes32("ozt"));
        assertEq(dec, 18);
        bytes32[3] memory metals = [bytes32("silver"), bytes32("platinum"), bytes32("palladium")];
        for (uint256 i; i < metals.length; ++i) {
            TreasuryTwin t = _deployTwinOf(metals[i]);
            (asset, unit, dec) = t.obligationAsset();
            assertEq(asset, metals[i]);
            assertEq(asset, t.commodity());
            assertEq(unit, bytes32("ozt"));
            assertEq(dec, 18);
        }
        (asset, unit,) = _deployTwinOf("copper").obligationAsset();
        assertEq(asset, bytes32("copper"));
        assertEq(unit, bytes32("lb"));
    }

    function test_MigrationFromInterimMinter() public {
        // As DeployStack left it: the interim minter with an allowance of the split; it has minted 1,000 oz.
        TreasuryTwin fresh = _deployTwin();
        EigenToken[2] memory vs = [v27, v28];
        uint256[2] memory split = [uint256(3_500 * OZ), 1_500 * OZ];
        for (uint256 i; i < 2; ++i) {
            vs[i].grantRole(vs[i].MINTER_ROLE(), interim);
            vs[i].setMintAllowance(interim, split[i]);
            vs[i].beginDefaultAdminTransfer(address(timelock)); // the token's admin is the timelock (two steps)
        }
        vm.warp(block.timestamp + 1);
        for (uint256 i; i < 2; ++i) {
            vm.prank(address(timelock));
            vs[i].acceptDefaultAdminTransfer();
        }
        vm.prank(interim);
        v27.mintWithRef(inventory, 1_000 * OZ, "D33-tranche-1");
        (address[] memory t, uint256[] memory v, bytes[] memory p) = migrationBatch(address(fresh), vs, split);
        vm.prank(safe);
        timelock.scheduleBatch(t, v, p, bytes32(0), "migrate", DELAY);
        vm.prank(interim); // the interim minter mints in the window: the import still reads it exactly
        v27.mintWithRef(inventory, 100 * OZ, "D33-tranche-2");
        vm.warp(block.timestamp + DELAY);
        vm.prank(safe);
        timelock.executeBatch(t, v, p, bytes32(0), "migrate");
        for (uint256 i; i < 2; ++i) {
            assertFalse(vs[i].hasRole(vs[i].MINTER_ROLE(), interim));
            assertEq(vs[i].mintAllowance(interim), 0);
            assertTrue(vs[i].hasRole(vs[i].MINTER_ROLE(), address(fresh)));
            assertTrue(vs[i].hasRole(vs[i].BURNER_ROLE(), address(fresh)));
        }
        (,,, uint256 issued27,,,,,) = fresh.vintageBook(address(v27));
        assertEq(issued27, 1_100 * OZ, "imported at execution");
        assertEq(fresh.room(address(v27)), 2_400 * OZ);
        vm.prank(interim);
        vm.expectRevert();
        v27.mintWithRef(inventory, OZ, "after");
        vm.prank(safe);
        fresh.issue(address(v27), 2_400 * OZ, RES1);
        assertEq(fresh.room(address(v27)), 0);
    }

    /// The migration batch (script/TreasuryTwinMigration.s.sol builds the same), per vintage: import, grant MINTER and
    /// BURNER to the twin, the twin's allowance = the interim minter's remaining allowance, the interim minter's to 0,
    /// revoke its MINTER.
    function migrationBatch(address twin_, EigenToken[2] memory vs, uint256[2] memory split)
        public
        view
        returns (address[] memory t, uint256[] memory v, bytes[] memory p)
    {
        t = new address[](12);
        v = new uint256[](12);
        p = new bytes[](12);
        uint256 k;
        for (uint256 i; i < 2; ++i) {
            address tok_ = address(vs[i]);
            t[k] = twin_;
            p[k++] = abi.encodeCall(TreasuryTwin.importFromInterim, (tok_, interim, split[i], "interim-minter"));
            t[k] = tok_;
            p[k++] = abi.encodeCall(IAccessControl.grantRole, (vs[i].MINTER_ROLE(), twin_));
            t[k] = tok_;
            p[k++] = abi.encodeCall(IAccessControl.grantRole, (vs[i].BURNER_ROLE(), twin_));
            t[k] = tok_;
            p[k++] = abi.encodeCall(EigenToken.setMintAllowance, (twin_, vs[i].mintAllowance(interim)));
            t[k] = tok_;
            p[k++] = abi.encodeCall(EigenToken.setMintAllowance, (interim, 0));
            t[k] = tok_;
            p[k++] = abi.encodeCall(IAccessControl.revokeRole, (vs[i].MINTER_ROLE(), interim));
        }
    }

    // ====================== compromise hardening (9 December 2026; docs/security/COMPROMISE_RESILIENCE.md 5.1)

    /// The upgrade's initialiser, run as the timelock would in upgradeToAndCall.
    function _harden(uint256 perDayOz) internal {
        vm.prank(address(timelock));
        twin.initializeV2(address(timelock), perDayOz * OZ);
    }

    /// A resolution registered by the timelock (grant, register, revoke: the board-resolution batch).
    function _timelockResolution(bytes32 docId) internal {
        docs.grantRole(docs.REGISTRAR_ROLE(), address(timelock));
        vm.prank(address(timelock));
        docs.register(docId, "rch", "BOARD_RESOLUTION", "");
        docs.revokeRole(docs.REGISTRAR_ROLE(), address(timelock));
    }

    /// A hot key with REGISTRAR_ROLE (the lot operator) registers a "resolution"; the hardened twin refuses it, even
    /// for the Treasury key, and accepts one the timelock registered.
    function test_hardening_FabricatedResolutionRefused() public {
        _harden(5_000);
        address lotOperator = makeAddr("mn-lot-operator");
        docs.grantRole(docs.REGISTRAR_ROLE(), lotOperator);
        bytes32 fake = keccak256("a board resolution nobody passed");
        vm.prank(lotOperator);
        docs.register(fake, "rch", "BOARD_RESOLUTION", "");
        vm.prank(kmsKey);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.ResolutionNotFromRegistrar.selector, fake, lotOperator, address(timelock)));
        twin.issue(address(v27), 100 * OZ, fake);
        // RES1 was registered by the test (not the timelock): refused too once hardened.
        vm.prank(safe);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.ResolutionNotFromRegistrar.selector, RES1, address(this), address(timelock)));
        twin.issue(address(v27), 100 * OZ, RES1);
        bytes32 real = keccak256("board resolution through the timelock");
        _timelockResolution(real);
        vm.prank(kmsKey);
        twin.issue(address(v27), 100 * OZ, real);
        assertEq(twin.issuedTotal(), 100 * OZ);
    }

    /// The cap increase needs a timelock-registered resolution too.
    function test_hardening_CapIncreaseNeedsRegistrarResolution() public {
        _harden(5_000);
        vm.prank(address(timelock));
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.ResolutionNotFromRegistrar.selector, RES2, address(this), address(timelock)));
        twin.increaseCap(address(0), 12_000 * OZ, RES2);
        bytes32 real = keccak256("board resolution: raise");
        _timelockResolution(real);
        vm.prank(address(timelock));
        twin.increaseCap(address(0), 12_000 * OZ, real);
        assertEq(twin.chainCap(), 12_000 * OZ);
    }

    /// The day's ceiling: every vintage together, per UTC day; a new day starts again.
    function test_hardening_DailyCeiling() public {
        _harden(1_000);
        bytes32 r = keccak256("board resolution: tranche");
        _timelockResolution(r);
        vm.startPrank(kmsKey);
        twin.issue(address(v27), 600 * OZ, r);
        twin.issue(address(v28), 400 * OZ, r);
        assertEq(twin.issuableToday(), 0);
        vm.expectRevert(abi.encodeWithSelector(TreasuryTwin.DailyIssueExceeded.selector, 1_000 * OZ, 1_000 * OZ + 1));
        twin.issue(address(v27), 1, r);
        vm.stopPrank();
        vm.warp(block.timestamp + 1 days);
        vm.prank(kmsKey);
        twin.issue(address(v27), 1_000 * OZ, r);
        assertEq(twin.issuedTotal(), 2_000 * OZ);
    }

    /// Lowering the day is the safe direction (the Treasury key, the guardian); raising or removing it is the
    /// timelock's; an outsider does neither.
    function test_hardening_DailyCeilingRoles() public {
        _harden(1_000);
        vm.prank(kmsKey);
        twin.setMaxIssuePerDay(500 * OZ);
        vm.prank(safe); // the guardian (and a Treasury operator)
        twin.setMaxIssuePerDay(250 * OZ);
        assertEq(twin.maxIssuePerDay(), 250 * OZ);
        vm.prank(kmsKey);
        vm.expectRevert(TreasuryTwin.Unauthorized.selector);
        twin.setMaxIssuePerDay(10_000 * OZ);
        vm.prank(kmsKey);
        vm.expectRevert(TreasuryTwin.Unauthorized.selector);
        twin.setMaxIssuePerDay(0);
        vm.prank(makeAddr("outsider"));
        vm.expectRevert(TreasuryTwin.Unauthorized.selector);
        twin.setMaxIssuePerDay(1);
        vm.prank(address(timelock));
        twin.setMaxIssuePerDay(2_000 * OZ);
        assertEq(twin.maxIssuePerDay(), 2_000 * OZ);
    }

    /// The initialiser runs once, only by the admin, never with a zero registrar or limit; the registrar is the admin's.
    function test_hardening_InitializerAndRegistrar() public {
        vm.prank(kmsKey);
        vm.expectRevert();
        twin.initializeV2(address(timelock), 1_000 * OZ);
        vm.prank(address(timelock));
        vm.expectRevert(TreasuryTwin.ZeroValue.selector);
        twin.initializeV2(address(timelock), 0);
        _harden(1_000);
        vm.prank(address(timelock));
        vm.expectRevert();
        twin.initializeV2(address(timelock), 1_000 * OZ);
        vm.prank(safe);
        vm.expectRevert();
        twin.setResolutionRegistrar(safe);
        vm.prank(address(timelock));
        vm.expectRevert(TreasuryTwin.ZeroValue.selector);
        twin.setResolutionRegistrar(address(0));
        assertEq(twin.resolutionRegistrar(), address(timelock));
    }

    /// Before the upgrade's initialiser runs, the twin behaves exactly as before (no registrar, no day).
    function test_hardening_UnsetIsUnchanged() public {
        assertEq(twin.resolutionRegistrar(), address(0));
        assertEq(twin.issuableToday(), type(uint256).max);
        _issue(v27, 2_500);
        _issue(v27, 1_000);
        assertEq(twin.issuedTotal(), 3_500 * OZ);
    }
}
