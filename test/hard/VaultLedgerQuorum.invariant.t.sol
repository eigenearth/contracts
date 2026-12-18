// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {EigenToken} from "../../src/simple/EigenToken.sol";
import {TravelRuleRegistry} from "../../src/simple/TravelRuleRegistry.sol";
import {VaultLedger} from "../../src/simple/VaultLedger.sol";
import {EEAUFacility} from "../../src/EEAUFacility.sol";
import {MockSanctions} from "../simple/SimpleBase.sol";

/// @notice Hard tests (6 December 2026): the VaultLedger under random signer sets, forged and
/// replayed signatures, guardian removals, and EEAU mints and burns against it.
///   - no EEAU without receipts: supply ≤ the reserve the ledger reports, always;
///   - holdings = accepted receipts − accepted releases, exactly;
///   - every accepted message carried k distinct signers of its vault and k' issuer approvals;
///   - no digest is ever accepted twice.
contract VaultLedgerHandler is Test {
    bytes32 internal constant GOLD = "gold";
    bytes32 internal constant LOT = "HARD-LOT";
    bytes32 internal constant VAULT = "vault-A";
    bytes32 internal constant OTHER = "vault-B";

    VaultLedger public ledger;
    EigenToken public eeau;
    EEAUFacility public facility;
    address public admin;

    uint256[] internal vKeys; // vault-A signers' keys
    uint256 internal otherKey; // vault-B signer
    uint256 internal approverKey;
    uint256 internal malloryKey;
    mapping(address => bool) internal removed;

    uint256 public ghostIn;
    uint256 public ghostOut;
    uint256 public ghostMinted;
    uint256 public ghostBurned;
    uint256 public badAccepted; // accepted with fewer than k vault signers or no approver
    uint256 public replayAccepted;
    uint256 public accepted;
    uint256 public refused;
    mapping(bytes32 => bool) internal seen;
    uint256 internal nonce;

    constructor(VaultLedger l, EigenToken e, EEAUFacility f, uint256[] memory keys, uint256 ok, uint256 ak) {
        (ledger, eeau, facility, admin) = (l, e, f, msg.sender);
        vKeys = keys;
        otherKey = ok;
        approverKey = ak;
        malloryKey = 0xBAD;
    }

    function receiptDigestOf(VaultLedger.VaultReceipt calldata r) external view returns (bytes32) {
        return ledger.receiptDigest(r);
    }

    function releaseDigestOf(VaultLedger.VaultRelease calldata r) external view returns (bytes32) {
        return ledger.releaseDigest(r);
    }

    /// @dev Pick a signer set from a bitmask over [vault-A keys…, vault-B key, approver, mallory].
    function _set(uint256 mask, bytes32 digest, bool corrupt)
        internal
        view
        returns (address[] memory s, bytes[] memory g, uint256 nv, uint256 na)
    {
        uint256 n = vKeys.length + 3;
        uint256[] memory ks = new uint256[](n);
        for (uint256 i; i < vKeys.length; ++i) ks[i] = vKeys[i];
        ks[vKeys.length] = otherKey;
        ks[vKeys.length + 1] = approverKey;
        ks[vKeys.length + 2] = malloryKey;
        uint256 c;
        for (uint256 i; i < n; ++i) if (mask & (1 << i) != 0) ++c;
        s = new address[](c);
        g = new bytes[](c);
        uint256 j;
        for (uint256 i; i < n; ++i) {
            if (mask & (1 << i) == 0) continue;
            s[j] = vm.addr(ks[i]);
            (uint8 v, bytes32 r, bytes32 ss) = vm.sign(ks[i], digest);
            g[j] = abi.encodePacked(r, ss, v);
            if (i < vKeys.length && !removed[s[j]]) ++nv;
            if (i == vKeys.length + 1) ++na;
            ++j;
        }
        // sort ascending (insertion sort, tiny arrays)
        for (uint256 a = 1; a < c; ++a) {
            for (uint256 b = a; b > 0 && s[b - 1] > s[b]; --b) {
                (s[b - 1], s[b]) = (s[b], s[b - 1]);
                (g[b - 1], g[b]) = (g[b], g[b - 1]);
            }
        }
        if (corrupt && c > 0) g[0] = abi.encodePacked(bytes32(uint256(1)), bytes32(uint256(2)), uint8(27));
    }

    function receipt(uint256 amount, uint256 mask, bool corrupt, bool replay) external {
        amount = bound(amount, 1, 200e18);
        mask = bound(mask, 0, (1 << (vKeys.length + 3)) - 1);
        if (!replay) ++nonce;
        VaultLedger.VaultReceipt memory r = VaultLedger.VaultReceipt(
            VAULT, GOLD, 2028, 7, LOT, amount, keccak256(abi.encode("bars", nonce)), uint64(block.timestamp),
            uint64(block.timestamp + 1 hours)
        );
        if (replay) r.amount = 1e18; // a fixed message, resubmitted
        bytes32 d = this.receiptDigestOf(r);
        (address[] memory s, bytes[] memory g, uint256 nv, uint256 na) = _set(mask, d, corrupt);
        try ledger.confirmReceipt(r, s, g) {
            ++accepted;
            if (seen[d]) ++replayAccepted;
            seen[d] = true;
            if (nv < ledger.threshold(VAULT) || na < ledger.issuerThreshold() || corrupt) ++badAccepted;
            ghostIn += r.amount;
        } catch {
            ++refused;
        }
    }

    function release(uint256 amount, uint256 mask) external {
        amount = bound(amount, 1, 200e18);
        mask = bound(mask, 0, (1 << (vKeys.length + 3)) - 1);
        ++nonce;
        VaultLedger.VaultRelease memory r = VaultLedger.VaultRelease(
            VAULT, GOLD, 2028, 7, LOT, amount, "bars-out", "REDEMPTION", bytes32(nonce), uint64(block.timestamp),
            uint64(block.timestamp + 1 hours)
        );
        bytes32 d = this.releaseDigestOf(r);
        (address[] memory s, bytes[] memory g, uint256 nv, uint256 na) = _set(mask, d, false);
        try ledger.confirmRelease(r, s, g) {
            ++accepted;
            if (seen[d]) ++replayAccepted;
            seen[d] = true;
            if (nv < ledger.threshold(VAULT) || na < ledger.issuerThreshold()) ++badAccepted;
            ghostOut += amount;
        } catch {
            ++refused;
        }
    }

    function mint(uint256 amount) external {
        amount = bound(amount, 1, 300e18);
        vm.prank(admin);
        try facility.mintAgainstVault(address(0xA11CE), amount, "mint") {
            ghostMinted += amount;
        } catch {}
    }

    function rawMint(uint256 amount) external {
        // the issuer's direct mint (MINTER on EEAU): still bound by the reserve
        amount = bound(amount, 1, 300e18);
        vm.prank(admin);
        try eeau.mint(address(0xB0B), amount) {
            ghostMinted += amount;
        } catch {}
    }

    function burn(uint256 amount) external {
        uint256 bal = eeau.balanceOf(address(0xA11CE));
        if (bal == 0) return;
        amount = bound(amount, 1, bal);
        vm.prank(admin);
        eeau.burn(address(0xA11CE), amount);
        ghostBurned += amount;
    }

    function guardianRemove(uint256 idx) external {
        idx = bound(idx, 0, vKeys.length - 1);
        address a = vm.addr(vKeys[idx]);
        if (removed[a]) return;
        vm.prank(admin);
        try ledger.guardianRemoveVaultSigner(VAULT, a) {
            removed[a] = true;
        } catch {}
    }

    function warp(uint256 s) external {
        vm.warp(block.timestamp + bound(s, 1, 2 days));
    }
}

contract VaultLedgerQuorumInvariant is Test {
    bytes32 internal constant GOLD = "gold";
    VaultLedgerHandler internal h;
    VaultLedger internal ledger;
    EigenToken internal eeau;
    EEAUFacility internal facility;

    function setUp() public {
        MockSanctions sanctions = new MockSanctions();
        TravelRuleRegistry reg = TravelRuleRegistry(
            address(
                new ERC1967Proxy(
                    address(new TravelRuleRegistry()),
                    abi.encodeCall(TravelRuleRegistry.initialize, (address(this), 0, address(sanctions)))
                )
            )
        );
        reg.grantRole(reg.POLICY_ROLE(), address(this));
        ledger = VaultLedger(
            address(
                new ERC1967Proxy(address(new VaultLedger()), abi.encodeCall(VaultLedger.initialize, (address(this), 0)))
            )
        );
        eeau = EigenToken(
            address(
                new ERC1967Proxy(
                    address(new EigenToken()),
                    abi.encodeCall(EigenToken.initialize, ("EigenEarth Gold", "EEAU", 18, address(this), 0, address(reg), false))
                )
            )
        );
        reg.setPolicy(address(eeau), true, 0);
        facility = EEAUFacility(
            address(
                new ERC1967Proxy(
                    address(new EEAUFacility()), abi.encodeCall(EEAUFacility.initialize, (address(eeau), address(this)))
                )
            )
        );

        uint256[] memory keys = new uint256[](3);
        keys[0] = 0xA1;
        keys[1] = 0xA2;
        keys[2] = 0xA3;
        uint256 otherKey = 0xB1;
        uint256 approverKey = 0xC1;

        ledger.setVault("vault-A", true, "A");
        ledger.setVault("vault-B", true, "B");
        for (uint256 i; i < 3; ++i) ledger.setVaultSigner("vault-A", vm.addr(keys[i]), true);
        ledger.setVaultSigner("vault-B", vm.addr(otherKey), true);
        ledger.setVaultThreshold("vault-A", 2);
        ledger.setIssuerApprover(vm.addr(approverKey), true);
        ledger.grantRole(ledger.LOT_OPERATOR_ROLE(), address(this));
        ledger.openLot(GOLD, 2028, 7, "HARD-LOT", type(uint128).max);

        h = new VaultLedgerHandler(ledger, eeau, facility, keys, otherKey, approverKey);
        // the handler's admin is this contract: give it the roles the handler uses through prank
        facility.grantRole(facility.ISSUER_ROLE(), address(this));
        facility.grantRole(facility.ATTESTOR_ROLE(), address(ledger));
        eeau.grantRole(eeau.MINTER_ROLE(), address(facility));
        eeau.setMintAllowance(address(facility), type(uint256).max);
        eeau.grantRole(eeau.MINTER_ROLE(), address(this));
        eeau.setMintAllowance(address(this), type(uint256).max);
        eeau.grantRole(eeau.BURNER_ROLE(), address(this));
        ledger.grantRole(ledger.GUARDIAN_ROLE(), address(this));
        ledger.setVaultToken(address(eeau), GOLD, address(facility));
        eeau.setReserveOracle(address(ledger), 0);
        targetContract(address(h));
    }

    /// The handler's paths are reachable (the invariants are not vacuous): a 2-of-3 receipt with the issuer's
    /// approval counts; 1-of-3, a vault-B signer, mallory, no approver, a corrupted signature and a replay don't;
    /// EEAU mints up to the reserve and no further; a release counts.
    function test_handlerPathsReachable() public {
        h.receipt(100e18, 19, false, false); // vault-A #0, #1 + approver
        assertEq(h.accepted(), 1);
        h.receipt(100e18, 17, false, false); // one vault signer + approver
        h.receipt(100e18, 11, false, false); // two vault-A signers + vault-B, no approver
        h.receipt(100e18, 27, false, false); // two vault-A + vault-B signer + approver: wrong vault
        h.receipt(100e18, 51, false, false); // + mallory
        h.receipt(100e18, 19, true, false); // corrupted signature
        assertEq(h.accepted(), 1);
        assertEq(h.refused(), 5);
        h.receipt(0, 19, false, true); // the fixed replay message: first time counts
        h.receipt(0, 19, false, true); // second time refused
        assertEq(h.accepted(), 2);
        assertEq(h.replayAccepted(), 0);
        h.mint(300e18); // above the 101 oz reserve: refused
        assertEq(h.ghostMinted(), 0);
        h.mint(101e18);
        assertEq(h.ghostMinted(), 101e18);
        h.release(1, 19); // would under-back EEAU: refused
        h.burn(50e18);
        h.release(50e18, 19);
        assertEq(h.ghostOut(), 50e18);
        invariant_SupplyNeverAboveReserve();
        invariant_HoldingsAreReceiptsLessReleases();
    }

    function invariant_SupplyNeverAboveReserve() public view {
        (uint256 reserve,) = ledger.reserveOf(address(eeau));
        assertLe(eeau.totalSupply(), reserve, "EEAU above its reserve");
    }

    function invariant_HoldingsAreReceiptsLessReleases() public view {
        assertEq(ledger.holdingsOf(GOLD), h.ghostIn() - h.ghostOut(), "holdings drift");
    }

    function invariant_SupplyIsMintedLessBurned() public view {
        assertEq(eeau.totalSupply(), h.ghostMinted() - h.ghostBurned());
    }

    function invariant_QuorumAlwaysEnforced() public view {
        assertEq(h.badAccepted(), 0, "a message counted without k vault signers and the issuer");
    }

    function invariant_NoReplay() public view {
        assertEq(h.replayAccepted(), 0, "a digest counted twice");
    }
}
