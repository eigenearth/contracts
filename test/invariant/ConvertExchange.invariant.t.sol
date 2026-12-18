// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";

import {EigenToken} from "../../src/simple/EigenToken.sol";
import {EEAUConvertVault} from "../../src/exchange/EEAUConvertVault.sol";
import {EEAUConvertFulfiller} from "../../src/exchange/EEAUConvertFulfiller.sol";
import {MockAggregatorV3} from "../../script/lib/MockAggregatorV3.sol";
import {ConvertFixture, MockStable} from "../utils/ConvertFixture.sol";
import {MockSanctions} from "../simple/SimpleBase.sol";

/// @dev Drives random buys, sell-backs, refunds, holds, replays and price moves. Every call that
/// should fail is wrapped in try/catch so the run continues; ghosts record what succeeded.
contract ConvertHandler is Test {
    uint256 internal constant OZ = 1e18;

    EEAUConvertFulfiller public f;
    EigenToken public eeau;
    MockStable public usdc;
    MockStable public usdt;
    EEAUConvertVault public buyVault;
    EEAUConvertVault public sellVault;
    MockAggregatorV3 public feed;
    MockSanctions public sanctions;
    address public server;
    address public admin;
    address[3] internal customers;

    struct Pending {
        EEAUConvertFulfiller.ReceiptRef ref;
        EEAUConvertFulfiller.Receipt r;
    }

    Pending[] internal pending; // sent, not yet processed (or held)
    Pending[] internal done; // processed: any further action must fail

    mapping(bytes32 => uint256) public timesProcessed; // fulfil + refund + forfeit successes per receipt
    mapping(address vault => mapping(address asset => uint256)) public ghostSent;
    uint256 public ghostReplaySucceeded;
    uint256 public ghostMaxDeviationBpsSeen; // largest |price − oracle| / oracle among fulfilments, in bps·1e4
    uint256 public ghostEeauIntoInventory; // sell-backs
    uint256 public ghostEeauOut; // buys
    uint256 internal nonce;

    constructor(
        EEAUConvertFulfiller f_,
        EigenToken eeau_,
        MockStable usdc_,
        MockStable usdt_,
        EEAUConvertVault buyVault_,
        EEAUConvertVault sellVault_,
        MockAggregatorV3 feed_,
        MockSanctions sanctions_,
        address server_,
        address admin_,
        address inventory
    ) {
        (f, eeau, usdc, usdt, buyVault, sellVault, feed, sanctions, server, admin) =
            (f_, eeau_, usdc_, usdt_, buyVault_, sellVault_, feed_, sanctions_, server_, admin_);
        customers = [makeAddr("c1"), makeAddr("c2"), makeAddr("c3")];
        // customers start with some EEAU to sell back
        for (uint256 i; i < 3; ++i) {
            vm.prank(inventory);
            eeau.transfer(customers[i], 5 * OZ);
        }
    }

    function _cust(uint256 seed) internal view returns (address) {
        return customers[seed % 3];
    }

    function _newRef() internal returns (EEAUConvertFulfiller.ReceiptRef memory) {
        nonce++;
        return EEAUConvertFulfiller.ReceiptRef(keccak256(abi.encode(nonce)), uint32(nonce), uint64(block.number), uint64(block.timestamp));
    }

    // ----------------------------------------------------------- customer sends

    function sendStable(uint256 seed, uint256 amount, bool useUsdt) external {
        address c = _cust(seed);
        MockStable s = useUsdt ? usdt : usdc;
        amount = bound(amount, 1, 2_000_000e6); // includes below-min and above-max
        s.mint(c, amount);
        vm.prank(c);
        s.transfer(address(buyVault), amount);
        ghostSent[address(buyVault)][address(s)] += amount;
        pending.push(Pending(_newRef(), EEAUConvertFulfiller.Receipt(address(buyVault), c, address(s), amount)));
    }

    function sendEeau(uint256 seed, uint256 amount) external {
        address c = _cust(seed);
        uint256 bal = eeau.balanceOf(c);
        if (bal == 0) return;
        amount = bound(amount, 1, bal);
        vm.prank(c);
        eeau.transfer(address(sellVault), amount);
        ghostSent[address(sellVault)][address(eeau)] += amount;
        pending.push(Pending(_newRef(), EEAUConvertFulfiller.Receipt(address(sellVault), c, address(eeau), amount)));
    }

    // --------------------------------------------------------------- server

    function fulfil(uint256 idx, int256 priceOffsetBps) external {
        if (pending.length == 0) return;
        idx = bound(idx, 0, pending.length - 1);
        Pending memory p = pending[idx];
        priceOffsetBps = bound(priceOffsetBps, -150, 150); // sometimes outside the 1% band
        uint256 oracle = uint256(feed.answer());
        uint256 price = uint256(int256(oracle) + int256(oracle) * priceOffsetBps / 10_000);
        EEAUConvertFulfiller.Pricing memory pr;
        pr.pricePerOz = price;
        uint256 invBefore = eeau.balanceOf(f.eeauInventory());
        vm.prank(server);
        try f.fulfil(p.ref, p.r, p.r.sender, pr) returns (bytes32 key, uint256 out) {
            timesProcessed[key]++;
            uint256 gap = price > oracle ? price - oracle : oracle - price;
            uint256 devE4 = gap * 1e8 / oracle;
            if (devE4 > ghostMaxDeviationBpsSeen) ghostMaxDeviationBpsSeen = devE4;
            if (p.r.asset == address(eeau)) {
                ghostEeauIntoInventory += p.r.amountIn;
                assertEq(eeau.balanceOf(f.eeauInventory()), invBefore + p.r.amountIn);
            } else {
                ghostEeauOut += out;
                assertEq(eeau.balanceOf(f.eeauInventory()), invBefore - out);
            }
            _retire(idx);
        } catch {}
    }

    function refund(uint256 idx) external {
        if (pending.length == 0) return;
        idx = bound(idx, 0, pending.length - 1);
        Pending memory p = pending[idx];
        vm.prank(server);
        try f.refund(p.ref, p.r, EEAUConvertFulfiller.RefundReason.Other, "inv") returns (bytes32 key) {
            timesProcessed[key]++;
            _retire(idx);
        } catch {}
    }

    function hold(uint256 idx) external {
        if (pending.length == 0) return;
        idx = bound(idx, 0, pending.length - 1);
        Pending memory p = pending[idx];
        vm.prank(server);
        try f.hold(p.ref, p.r, "case") {} catch {}
    }

    function forfeit(uint256 idx) external {
        if (pending.length == 0) return;
        idx = bound(idx, 0, pending.length - 1);
        Pending memory p = pending[idx];
        vm.prank(admin);
        try f.forfeit(p.ref, p.r, admin, "case") returns (bytes32 key) {
            timesProcessed[key]++;
            _retire(idx);
        } catch {}
    }

    /// Replays of processed receipts must all fail.
    function replay(uint256 idx, uint8 how) external {
        if (done.length == 0) return;
        Pending memory p = done[bound(idx, 0, done.length - 1)];
        EEAUConvertFulfiller.Pricing memory pr;
        pr.pricePerOz = uint256(feed.answer());
        if (how % 3 == 0) {
            vm.prank(server);
            try f.fulfil(p.ref, p.r, p.r.sender, pr) {
                ghostReplaySucceeded++;
            } catch {}
        } else if (how % 3 == 1) {
            vm.prank(server);
            try f.refund(p.ref, p.r, EEAUConvertFulfiller.RefundReason.Other, "replay") {
                ghostReplaySucceeded++;
            } catch {}
        } else {
            vm.prank(admin);
            try f.forfeit(p.ref, p.r, admin, "replay") {
                ghostReplaySucceeded++;
            } catch {}
        }
    }

    // ---------------------------------------------------------------- world

    function movePrice(int256 bps) external {
        bps = bound(bps, -300, 300);
        int256 a = feed.answer();
        feed.setAnswer(a + a * bps / 10_000);
    }

    function toggleSanction(uint256 seed) external {
        address c = _cust(seed);
        sanctions.set(c, !sanctions.listed(c));
    }

    function _retire(uint256 idx) internal {
        done.push(pending[idx]);
        pending[idx] = pending[pending.length - 1];
        pending.pop();
    }

    function pendingCount() external view returns (uint256) {
        return pending.length;
    }
}

/// @notice Invariants of the exchange.
contract ConvertExchangeInvariant is ConvertFixture {
    ConvertHandler internal h;
    uint256 internal supply0;
    uint256 internal houseEeau0;

    function setUp() public override {
        super.setUp();
        h = new ConvertHandler(fulfiller, eeau, usdc, usdt, buyVault, sellVaultUsdc, feed, sanctions, server, admin, inventory);
        supply0 = eeau.totalSupply();
        houseEeau0 = eeau.balanceOf(inventory);
        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](9);
        sel[0] = ConvertHandler.sendStable.selector;
        sel[1] = ConvertHandler.sendEeau.selector;
        sel[2] = ConvertHandler.fulfil.selector;
        sel[3] = ConvertHandler.refund.selector;
        sel[4] = ConvertHandler.hold.selector;
        sel[5] = ConvertHandler.forfeit.selector;
        sel[6] = ConvertHandler.replay.selector;
        sel[7] = ConvertHandler.movePrice.selector;
        sel[8] = ConvertHandler.toggleSanction.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: sel}));
    }

    /// Collateral conservation, per vault and asset: sent in = released to RCH + refunded +
    /// forfeited + still in the vault (pending or held).
    function invariant_collateralConserved() public view {
        address[3] memory assets = [address(usdc), address(usdt), address(eeau)];
        address[2] memory vaults = [address(buyVault), address(sellVaultUsdc)];
        uint256 sentTotal;
        uint256 inVaults;
        for (uint256 a; a < 3; ++a) {
            uint256 sent;
            uint256 held;
            for (uint256 v; v < 2; ++v) {
                sent += h.ghostSent(vaults[v], assets[a]);
                held += MockStable(assets[a]).balanceOf(vaults[v]);
            }
            assertEq(
                sent,
                fulfiller.totalReleasedToHouse(assets[a]) + fulfiller.totalRefunded(assets[a])
                    + fulfiller.totalForfeited(assets[a]) + held,
                "vault in = house + refunds + forfeits + pending"
            );
            sentTotal += sent;
            inVaults += held;
        }
        assertLe(inVaults, sentTotal);
        // every stablecoin released to the house is at the treasury
        assertEq(usdc.balanceOf(treasury), fulfiller.totalReleasedToHouse(address(usdc)));
        assertEq(usdt.balanceOf(treasury), fulfiller.totalReleasedToHouse(address(usdt)));
    }

    /// The exchange never mints or burns EEAU, and pays out no more than the inventory had.
    function invariant_noMint_eeauOutWithinInventory() public view {
        assertEq(eeau.totalSupply(), supply0);
        assertLe(h.ghostEeauOut(), houseEeau0 + h.ghostEeauIntoInventory());
        assertEq(eeau.balanceOf(inventory), houseEeau0 + h.ghostEeauIntoInventory() - h.ghostEeauOut());
    }

    /// No receipt is processed twice; no replay ever succeeds.
    function invariant_exactlyOnce() public view {
        assertEq(h.ghostReplaySucceeded(), 0);
    }

    /// Every fulfilment's price was within the 1% oracle band.
    function invariant_priceWithinBand() public view {
        assertLe(h.ghostMaxDeviationBpsSeen(), 100 * 1e4);
    }

    /// Every sell-back is paid from RCH's float, never from the vaults.
    function invariant_sellbackPaidFromFloat() public view {
        assertEq(
            usdc.balanceOf(float_) + fulfiller.totalPaidOut(address(usdc)), 10_000_000e6, "float pays every sell-back"
        );
    }
}
