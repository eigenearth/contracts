// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {EigenToken} from "../../src/simple/EigenToken.sol";
import {VaultLedger} from "../../src/simple/VaultLedger.sol";
import {SimpleBase, StubApprover, STUB_APPROVER, STUB_APPROVAL, TEST_VAULT} from "./SimpleBase.sol";

/// @dev Drives EigenToken (as EEAU, backed by the VaultLedger) through random sequences:
/// vault receipts and releases, mints, burns, transfers, freezes, blocks and pauses.
/// Ghost variables record any success that should have been impossible.
contract EigenTokenHandler is Test {
    EigenToken public tok;
    VaultLedger public ledger;
    address public signer;
    uint256 internal signerKey;
    address public minter;
    uint256 public minterAllowanceStart;
    uint256 public mintedByMinter;

    address[] public actors;
    bool public transferredWhilePaused;
    bool public blockedMoved;
    uint256 internal nonce;

    bytes32 internal constant GOLD = "gold";
    bytes32 internal constant LOT = "LOT";

    constructor(EigenToken t, VaultLedger l, address s, uint256 sk, address m) {
        (tok, ledger, signer, signerKey, minter) = (t, l, s, sk, m);
        minterAllowanceStart = t.mintAllowance(m);
        for (uint256 i; i < 4; ++i) {
            actors.push(makeAddr(string.concat("actor", vm.toString(i))));
        }
    }

    function actorCount() external view returns (uint256) {
        return actors.length;
    }

    function _actor(uint256 seed) internal view returns (address) {
        return actors[seed % actors.length];
    }

    function receive_(uint256 amount) external {
        amount = bound(amount, 1, 1_000e18);
        VaultLedger.VaultReceipt memory r = VaultLedger.VaultReceipt(
            TEST_VAULT,
            GOLD,
            2028,
            1,
            LOT,
            amount,
            keccak256(abi.encode(++nonce)),
            uint64(block.timestamp),
            uint64(block.timestamp + 1)
        );
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(signerKey, this.rd(r));
        try ledger.confirmReceipt(r, _a(signer), _b(abi.encodePacked(rr, s, v))) {} catch {}
    }

    function release(uint256 amount) external {
        amount = bound(amount, 1, 1_000e18);
        VaultLedger.VaultRelease memory r = VaultLedger.VaultRelease(
            TEST_VAULT,
            GOLD,
            2028,
            1,
            LOT,
            amount,
            keccak256(abi.encode(++nonce)),
            "REDEMPTION",
            bytes32(nonce),
            uint64(block.timestamp),
            uint64(block.timestamp + 1)
        );
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(signerKey, this.rl(r));
        try ledger.confirmRelease(r, _a(signer), _b(abi.encodePacked(rr, s, v))) {} catch {}
    }

    function rd(VaultLedger.VaultReceipt calldata r) external view returns (bytes32) {
        return ledger.receiptDigest(r);
    }

    function rl(VaultLedger.VaultRelease calldata r) external view returns (bytes32) {
        return ledger.releaseDigest(r);
    }

    function mint(uint256 seed, uint256 amount) external {
        amount = bound(amount, 1, 500e18);
        vm.prank(minter);
        try tok.mint(_actor(seed), amount) {
            mintedByMinter += amount;
        } catch {}
    }

    function burn(uint256 seed, uint256 amount) external {
        address a = _actor(seed);
        uint256 bal = tok.balanceOf(a);
        if (bal == 0) return;
        try tok.burn(a, bound(amount, 1, bal)) {} catch {}
    }

    function transfer(uint256 fromSeed, uint256 toSeed, uint256 amount) external {
        address from = _actor(fromSeed);
        address to = _actor(toSeed);
        amount = bound(amount, 0, tok.balanceOf(from));
        bool wasPaused = tok.paused();
        bool fromBlocked = tok.isBlocked(from);
        bool toBlocked = tok.isBlocked(to);
        vm.prank(from);
        try tok.transfer(to, amount) {
            if (wasPaused) transferredWhilePaused = true;
            if (fromBlocked || toBlocked) blockedMoved = true;
        } catch {}
    }

    function freeze(uint256 seed, uint256 amount) external {
        address a = _actor(seed);
        try tok.freezePartialTokens(a, bound(amount, 0, tok.balanceOf(a))) {} catch {}
    }

    function unfreeze(uint256 seed, uint256 amount) external {
        address a = _actor(seed);
        try tok.unfreezePartialTokens(a, bound(amount, 0, tok.getFrozenTokens(a))) {} catch {}
    }

    function setBlocked(uint256 seed, bool b) external {
        tok.setBlocked(_actor(seed), b);
    }

    function togglePause() external {
        if (tok.emergencyPaused()) tok.unpause();
        else tok.pause();
    }

    function forced(uint256 fromSeed, uint256 toSeed, uint256 amount) external {
        address from = _actor(fromSeed);
        uint256 bal = tok.balanceOf(from);
        if (bal == 0) return;
        try tok.forcedTransfer(from, _actor(toSeed), bound(amount, 1, bal)) {} catch {}
    }

    /// The vault signer, then the stub issuer approver (top address: always last).
    function _a(address x) internal pure returns (address[] memory y) {
        y = new address[](2);
        y[0] = x;
        y[1] = STUB_APPROVER;
    }

    function _b(bytes memory x) internal pure returns (bytes[] memory y) {
        y = new bytes[](2);
        y[0] = x;
        y[1] = STUB_APPROVAL;
    }
}

contract EigenTokenInvariantTest is SimpleBase {
    EigenTokenHandler internal h;
    VaultLedger internal ledger;
    EigenToken internal eeau;
    address internal minter = makeAddr("rateLimitedMinter");

    function setUp() public override {
        super.setUp();
        (address signer, uint256 sk) = makeAddrAndKey("vault");
        ledger = VaultLedger(
            address(
                new ERC1967Proxy(address(new VaultLedger()), abi.encodeCall(VaultLedger.initialize, (address(this), 0)))
            )
        );
        ledger.setVault(TEST_VAULT, true, "");
        vm.etch(STUB_APPROVER, address(new StubApprover()).code);
        ledger.setIssuerApprover(STUB_APPROVER, true);
        ledger.setVaultSigner(TEST_VAULT, signer, true);
        ledger.setVaultThreshold(TEST_VAULT, 1); // single-signer unit cases; k-of-m is covered in VaultLedgerQuorum.t.sol
        ledger.grantRole(ledger.LOT_OPERATOR_ROLE(), address(this));
        ledger.openLot("gold", 2028, 1, "LOT", type(uint128).max);
        eeau = _token(18, address(reg), false);
        reg.setPolicy(address(eeau), true, 0);
        ledger.setVaultToken(address(eeau), "gold", address(0));
        eeau.setReserveOracle(address(ledger), 0);
        eeau.setSupplyCap(50_000e18);
        eeau.grantRole(eeau.MINTER_ROLE(), minter);
        eeau.setMintAllowance(minter, 20_000e18);

        h = new EigenTokenHandler(eeau, ledger, signer, sk, minter);
        eeau.grantRole(eeau.BURNER_ROLE(), address(h));
        eeau.grantRole(eeau.PAUSER_ROLE(), address(h));
        eeau.grantRole(eeau.ENFORCER_ROLE(), address(h));
        eeau.grantRole(eeau.ALLOWLIST_ROLE(), address(h));
        targetContract(address(h));
    }

    function _sum() internal view returns (uint256 s) {
        for (uint256 i; i < h.actorCount(); ++i) {
            s += eeau.balanceOf(h.actors(i));
        }
    }

    /// supply = Σ balances (only the actors ever hold EEAU here)
    function invariant_SupplyEqualsBalances() public view {
        assertEq(eeau.totalSupply(), _sum());
    }

    /// frozen ≤ balance, for every holder
    function invariant_FrozenNeverExceedsBalance() public view {
        for (uint256 i; i < h.actorCount(); ++i) {
            address a = h.actors(i);
            assertLe(eeau.getFrozenTokens(a), eeau.balanceOf(a));
        }
    }

    /// no holder transfer succeeds while paused
    function invariant_NoTransferWhilePaused() public view {
        assertFalse(h.transferredWhilePaused());
    }

    /// a blocked party can neither send nor receive by transfer
    function invariant_BlockedNeverMoves() public view {
        assertFalse(h.blockedMoved());
    }

    /// minted by the rate-limited minter ≤ its allowance; supply ≤ cap
    function invariant_MintWithinAllowanceAndCap() public view {
        assertLe(h.mintedByMinter(), h.minterAllowanceStart());
        assertEq(eeau.mintAllowance(minter), h.minterAllowanceStart() - h.mintedByMinter());
        assertLe(eeau.totalSupply(), eeau.supplyCap());
    }

    /// EEAU supply ≤ attested vault holdings, always
    function invariant_ReserveNeverExceeded() public view {
        assertLe(eeau.totalSupply(), ledger.holdingsOf("gold"));
    }
}
