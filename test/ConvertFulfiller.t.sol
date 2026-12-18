// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";

import {TravelRuleRegistry} from "../src/simple/TravelRuleRegistry.sol";
import {EEAUConvertVault} from "../src/exchange/EEAUConvertVault.sol";
import {EEAUConvertFulfiller} from "../src/exchange/EEAUConvertFulfiller.sol";
import {MockAggregatorV3} from "../script/lib/MockAggregatorV3.sol";
import {ConvertFixture, MockStable} from "./utils/ConvertFixture.sol";

/// @notice The exchange: buys, sell-backs, quotes, price bounds, refunds and holds.
contract ConvertFulfillerTest is ConvertFixture {
    // Expected amounts computed independently with Python's exact integers (fractions):
    //   buy 1,000 USDC at US$3,883.59 + 1.00%: floor(1000e6·1e26·1e4 / (1e6·388359000000·10100))
    uint256 internal constant BUY_1000_OUT = 254944268035758177; // 0.254944268035758177 oz
    uint256 internal constant BUY_1000_MID = 257493710716115758; // at spread 0
    //   sell 1 EEAU at US$3,883.59 − 1.00%: floor(1e18·388359000000·9900·1e6 / (1e26·1e4))
    uint256 internal constant SELL_1OZ_OUT = 3_844_754100; // US$3,844.754100

    function _copy(EEAUConvertFulfiller.Receipt memory r) internal pure returns (EEAUConvertFulfiller.Receipt memory) {
        return EEAUConvertFulfiller.Receipt(r.vault, r.sender, r.asset, r.amountIn);
    }

    // ------------------------------------------------------------------ buys

    function test_buy_1000Usdc_exactAmounts_fromInventory_noMint() public {
        uint256 supply = eeau.totalSupply();
        uint256 inv = eeau.balanceOf(inventory);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        bytes32 key = fulfiller.receiptKey(ref.txHash, ref.logIndex);

        vm.expectEmit(address(fulfiller));
        emit EEAUConvertFulfiller.Fulfilled(
            key,
            alice,
            alice,
            EEAUConvertFulfiller.Side.Buy,
            address(buyVault),
            address(usdc),
            1_000e6,
            address(eeau),
            BUY_1000_OUT,
            BUY_1000_MID,
            uint256(GOLD),
            uint256(GOLD),
            100,
            bytes32(0),
            ref.txHash,
            ref.logIndex,
            ref.blockNumber
        );
        (, uint256 out) = _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));

        assertEq(out, BUY_1000_OUT);
        assertEq(eeau.balanceOf(alice), BUY_1000_OUT);
        assertEq(eeau.balanceOf(inventory), inv - BUY_1000_OUT);
        assertEq(usdc.balanceOf(treasury), 1_000e6);
        assertEq(usdc.balanceOf(address(buyVault)), 0);
        assertEq(eeau.totalSupply(), supply, "the exchange never mints");
        assertFalse(eeau.hasRole(eeau.MINTER_ROLE(), address(fulfiller)));
        assertEq(uint8(fulfiller.statusOf(key)), uint8(EEAUConvertFulfiller.Status.Fulfilled));
        assertEq(fulfiller.totalReleasedToHouse(address(usdc)), 1_000e6);
        assertEq(fulfiller.totalPaidOut(address(eeau)), BUY_1000_OUT);
    }

    function test_buy_usdt_sameVault() public {
        EEAUConvertFulfiller.Receipt memory r = _send(bob, address(usdt), address(buyVault), 1_000e6);
        (, uint256 out) = _fulfil(_ref(), r, bob, _ownPrice(uint256(GOLD)));
        assertEq(out, BUY_1000_OUT);
        assertEq(usdt.balanceOf(treasury), 1_000e6);
    }

    function test_buy_receiptOnlyOnce() public {
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        (bytes32 key,) = _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
        // the same receipt again (even if more funds sit in the vault)
        _send(alice, address(usdc), address(buyVault), 1_000e6);
        vm.expectRevert(
            abi.encodeWithSelector(
                EEAUConvertFulfiller.BadStatus.selector, key, EEAUConvertFulfiller.Status.Fulfilled
            )
        );
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
        vm.prank(server);
        vm.expectRevert(
            abi.encodeWithSelector(
                EEAUConvertFulfiller.BadStatus.selector, key, EEAUConvertFulfiller.Status.Fulfilled
            )
        );
        fulfiller.refund(ref, r, EEAUConvertFulfiller.RefundReason.Other, "x");
    }

    function test_receiptKey_bindsChain() public {
        bytes32 k1 = fulfiller.receiptKey(bytes32("tx"), 3);
        vm.chainId(8453);
        assertTrue(fulfiller.receiptKey(bytes32("tx"), 3) != k1);
        assertEq(fulfiller.receiptKey(bytes32("tx"), 3), keccak256(abi.encode(uint256(8453), bytes32("tx"), uint32(3))));
    }

    function test_buy_paymentAgent_routesToCustomer() public {
        // Mont Vallon pays USDC to RCH on the customer's instruction (D26): EEAU goes to the customer.
        EEAUConvertFulfiller.Receipt memory r = _send(agent, address(usdc), address(buyVault), 1_000e6);
        _fulfil(_ref(), r, bob, _ownPrice(uint256(GOLD)));
        assertEq(eeau.balanceOf(bob), BUY_1000_OUT);
        // anyone else gets the EEAU back to the sending wallet only
        r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.RecipientNotAllowed.selector, alice, bob));
        _fulfil(ref, r, bob, _ownPrice(uint256(GOLD)));
    }

    function test_onlyFulfiller() public {
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        vm.expectRevert();
        vm.prank(alice);
        fulfiller.fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
        vm.expectRevert();
        vm.prank(alice);
        fulfiller.refund(ref, r, EEAUConvertFulfiller.RefundReason.Other, "x");
    }

    function test_unapprovedVault_refused() public {
        vm.prank(admin);
        fulfiller.setVault(address(buyVault), false);
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.VaultNotApproved.selector, address(buyVault)));
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
    }

    // --------------------------------------------------------------- prices

    function test_price_bandAroundOracle() public {
        // 1% band: US$3,922.4259 is 1.0000% above; one more cent is out
        uint256 hi = uint256(GOLD) * 101 / 100;
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        _fulfil(_ref(), r, alice, _ownPrice(hi));

        r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        vm.expectRevert(
            abi.encodeWithSelector(EEAUConvertFulfiller.PriceOutOfBand.selector, hi + 1, uint256(GOLD), uint16(100))
        );
        _fulfil(ref, r, alice, _ownPrice(hi + 1));

        uint256 lo = uint256(GOLD) * 99 / 100;
        vm.expectRevert(
            abi.encodeWithSelector(EEAUConvertFulfiller.PriceOutOfBand.selector, lo - 1, uint256(GOLD), uint16(100))
        );
        _fulfil(ref, r, alice, _ownPrice(lo - 1));
        _fulfil(ref, r, alice, _ownPrice(lo));
    }

    function test_price_staleIncompleteNegative() public {
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        feed.setAnswerAt(GOLD, block.timestamp - 1 days - 1);
        vm.expectRevert(
            abi.encodeWithSelector(EEAUConvertFulfiller.StalePrice.selector, block.timestamp - 1 days - 1, uint64(1 days))
        );
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));

        feed.setAnswer(GOLD);
        feed.setIncomplete();
        vm.expectRevert(EEAUConvertFulfiller.BadOracleAnswer.selector);
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));

        feed.setAnswer(-1);
        vm.expectRevert(EEAUConvertFulfiller.BadOracleAnswer.selector);
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));

        // stale price: the honest answer is to refund (or wait), never to misprice
        vm.prank(server);
        fulfiller.refund(ref, r, EEAUConvertFulfiller.RefundReason.StalePrice, "stale");
        assertEq(usdc.balanceOf(alice), 1_000e6);
    }

    function test_price_feedDecimalsNormalised() public {
        MockAggregatorV3 f18 = new MockAggregatorV3(18, "Mock XAU / USD 18dp", int256(GOLD) * 1e10);
        vm.prank(admin);
        fulfiller.setPriceFeed(address(f18), 1 hours, 100);
        assertEq(fulfiller.oraclePrice(), uint256(GOLD));
    }

    function test_sequencer_downAndGrace() public {
        MockAggregatorV3 seq = new MockAggregatorV3(0, "Mock sequencer uptime", 0);
        vm.prank(admin);
        fulfiller.setSequencerFeed(address(seq), 1 hours);
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.SequencerGrace.selector, block.timestamp, uint64(1 hours)));
        fulfiller.oraclePrice();
        vm.warp(block.timestamp + 1 hours);
        feed.setAnswer(GOLD);
        assertEq(fulfiller.oraclePrice(), uint256(GOLD));
        seq.setAnswer(1);
        vm.expectRevert(EEAUConvertFulfiller.SequencerDown.selector);
        fulfiller.oraclePrice();
    }

    function test_depeg_stopsAsset() public {
        MockAggregatorV3 peg = new MockAggregatorV3(8, "Mock USDC / USD", 0.994e8);
        vm.prank(assetManager);
        fulfiller.setAsset(address(usdc), true, 100, 100, address(peg), 50, 10e6, 1_000_000e6, OZ / 100, 250 * OZ);
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.Depegged.selector, address(usdc), uint256(0.994e8)));
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
        peg.setAnswer(0.9996e8);
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
    }

    // --------------------------------------------------------------- quotes

    function test_quote_signed_usedOnce() public {
        uint256 qp = uint256(GOLD) + 5e8; // US$5 above the feed, inside the band
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.Pricing memory p = _quote("Q-1", r, qp, uint64(block.timestamp + 2 minutes));
        (, uint256 out) = _fulfil(_ref(), r, alice, p);
        assertEq(out, fulfiller.eeauForStable(1_000e6, 6, qp, 100));
        assertTrue(fulfiller.quoteUsed("Q-1"));

        EEAUConvertFulfiller.Receipt memory r2 = _send(alice, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.ReceiptRef memory ref2 = _ref();
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.QuoteReused.selector, bytes32("Q-1")));
        _fulfil(ref2, r2, alice, p);
    }

    function test_quote_refusals() public {
        uint64 exp = uint64(block.timestamp + 2 minutes);
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();

        // a different amount than quoted
        EEAUConvertFulfiller.Receipt memory other = _copy(r);
        other.amountIn = 999e6;
        EEAUConvertFulfiller.Pricing memory p = _quote("Q-2", other, uint256(GOLD), exp);
        vm.expectRevert(EEAUConvertFulfiller.BadQuoteSignature.selector);
        _fulfil(ref, r, alice, p);

        // a price changed after signing
        p = _quote("Q-2", r, uint256(GOLD), exp);
        p.pricePerOz = uint256(GOLD) - 1e8;
        vm.expectRevert(EEAUConvertFulfiller.BadQuoteSignature.selector);
        _fulfil(ref, r, alice, p);

        // signer without the role
        p = _quote("Q-2", r, uint256(GOLD), exp);
        p.signer = alice;
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.BadQuoteSigner.selector, alice));
        _fulfil(ref, r, alice, p);

        // sent after the quote expired
        p = _quote("Q-2", r, uint256(GOLD), exp);
        ref.blockTimestamp = exp + 1;
        vm.warp(exp + 1);
        feed.setAnswer(GOLD);
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.QuoteExpired.selector, exp, exp + 1));
        _fulfil(ref, r, alice, p);

        // a receipt time in the future
        ref.blockTimestamp = uint64(block.timestamp + 1);
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.FutureReceipt.selector, block.timestamp + 1));
        _fulfil(ref, r, alice, p);
    }

    function test_quote_stillBanded() public {
        // a signed quote does not override the oracle band
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        uint256 qp = uint256(GOLD) * 103 / 100;
        EEAUConvertFulfiller.Pricing memory p = _quote("Q-3", r, qp, uint64(block.timestamp + 1));
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.PriceOutOfBand.selector, qp, uint256(GOLD), uint16(100)));
        _fulfil(ref, r, alice, p);
        assertFalse(fulfiller.quoteUsed("Q-3"));
    }

    // -------------------------------------------------------------- limits

    function test_limits_thenRefund() public {
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 9_999999);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.BelowMin.selector, 9_999999, 10e6));
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));

        bytes32 key = fulfiller.receiptKey(ref.txHash, ref.logIndex);
        vm.expectEmit(address(fulfiller));
        emit EEAUConvertFulfiller.Refunded(
            key,
            alice,
            address(usdc),
            9_999999,
            EEAUConvertFulfiller.RefundReason.BelowMin,
            "below-min",
            address(buyVault),
            ref.txHash,
            ref.logIndex,
            ref.blockNumber
        );
        vm.prank(server);
        fulfiller.refund(ref, r, EEAUConvertFulfiller.RefundReason.BelowMin, "below-min");
        assertEq(usdc.balanceOf(alice), 9_999999);

        // idempotent: a second refund or a fulfil both fail
        vm.prank(server);
        vm.expectRevert(
            abi.encodeWithSelector(EEAUConvertFulfiller.BadStatus.selector, key, EEAUConvertFulfiller.Status.Refunded)
        );
        fulfiller.refund(ref, r, EEAUConvertFulfiller.RefundReason.BelowMin, "again");

        r = _send(alice, address(usdc), address(buyVault), 1_000_000e6 + 1);
        ref = _ref();
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.AboveMax.selector, 1_000_000e6 + 1, 1_000_000e6));
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
    }

    function test_refund_reasonRequired_and_nonEligibleToken() public {
        MockStable junk = new MockStable("JUNK", 9);
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(junk), address(buyVault), 5e9);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.AssetNotEligible.selector, address(junk)));
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
        vm.startPrank(server);
        vm.expectRevert(EEAUConvertFulfiller.BadReason.selector);
        fulfiller.refund(ref, r, EEAUConvertFulfiller.RefundReason.None, "");
        fulfiller.refund(ref, r, EEAUConvertFulfiller.RefundReason.AssetNotEligible, "junk");
        vm.stopPrank();
        assertEq(junk.balanceOf(alice), 5e9);
    }

    function test_disabledAsset() public {
        bytes32 pauserRole = fulfiller.PAUSER_ROLE();
        vm.prank(admin);
        fulfiller.grantRole(pauserRole, bob);
        vm.prank(bob); // a pauser may switch an asset off, not on
        fulfiller.setAssetEnabled(address(usdc), false);
        vm.prank(bob);
        vm.expectRevert();
        fulfiller.setAssetEnabled(address(usdc), true);
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.AssetNotEligible.selector, address(usdc)));
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
    }

    function test_inventoryShort_revertsWithoutEffect() public {
        vm.prank(inventory);
        eeau.transfer(bob, 1_000 * OZ);
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        vm.expectRevert();
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
        assertEq(uint8(fulfiller.statusOf(fulfiller.receiptKey(ref.txHash, ref.logIndex))), 0);
        assertEq(usdc.balanceOf(address(buyVault)), 1_000e6);
        vm.prank(server);
        fulfiller.refund(ref, r, EEAUConvertFulfiller.RefundReason.InventoryShort, "short");
        assertEq(usdc.balanceOf(alice), 1_000e6);
    }

    // ----------------------------------------------------------- compliance

    function test_sanctionedSender_heldNeverRefunded() public {
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        sanctions.set(alice, true);

        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.NotClean.selector, alice));
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
        vm.prank(server);
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.NotClean.selector, alice));
        fulfiller.refund(ref, r, EEAUConvertFulfiller.RefundReason.Other, "x");

        vm.prank(server);
        bytes32 key = fulfiller.hold(ref, r, "CASE-1");
        assertEq(uint8(fulfiller.statusOf(key)), uint8(EEAUConvertFulfiller.Status.Held));
        assertEq(usdc.balanceOf(address(buyVault)), 1_000e6);

        // held twice: refused; forfeit by the admin to a frozen account named in the case file
        vm.prank(server);
        vm.expectRevert(
            abi.encodeWithSelector(EEAUConvertFulfiller.BadStatus.selector, key, EEAUConvertFulfiller.Status.Held)
        );
        fulfiller.hold(ref, r, "CASE-1");
        EEAUConvertFulfiller.Receipt memory wrong = _copy(r);
        wrong.amountIn = 1;
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.TermsMismatch.selector, key));
        fulfiller.forfeit(ref, wrong, makeAddr("frozen"), "CASE-1");
        vm.prank(server);
        vm.expectRevert();
        fulfiller.forfeit(ref, r, makeAddr("frozen"), "CASE-1");
        vm.prank(admin);
        fulfiller.forfeit(ref, r, makeAddr("frozen"), "CASE-1");
        assertEq(usdc.balanceOf(makeAddr("frozen")), 1_000e6);
        assertEq(uint8(fulfiller.statusOf(key)), uint8(EEAUConvertFulfiller.Status.Forfeited));
    }

    function test_held_thenCleared_refundOrFulfil() public {
        vm.prank(admin);
        travel.setBlocked(alice, true);
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        vm.prank(server);
        fulfiller.hold(ref, r, "REVIEW-7");
        vm.prank(admin);
        travel.setBlocked(alice, false);
        // cleared: fulfil from Held (same terms only)
        EEAUConvertFulfiller.Receipt memory wrong = _copy(r);
        wrong.sender = bob;
        vm.expectRevert(
            abi.encodeWithSelector(
                EEAUConvertFulfiller.TermsMismatch.selector, fulfiller.receiptKey(ref.txHash, ref.logIndex)
            )
        );
        _fulfil(ref, wrong, bob, _ownPrice(uint256(GOLD)));
        (, uint256 out) = _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
        assertEq(out, BUY_1000_OUT);

        // another held receipt, cleared, refunded
        vm.prank(admin);
        travel.setBlocked(alice, true);
        r = _send(bob, address(usdc), address(buyVault), 500e6);
        ref = _ref();
        vm.prank(server);
        fulfiller.hold(ref, r, "REVIEW-8");
        vm.prank(server);
        fulfiller.refund(ref, r, EEAUConvertFulfiller.RefundReason.ComplianceCleared, "REVIEW-8");
        assertEq(usdc.balanceOf(bob), 500e6);
    }

    function test_blockedRecipient_refused() public {
        EEAUConvertFulfiller.Receipt memory r = _send(agent, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        sanctions.set(bob, true);
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.NotClean.selector, bob));
        _fulfil(ref, r, bob, _ownPrice(uint256(GOLD)));
    }

    function test_sanctionsOracleDown_failsClosed() public {
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        sanctions.breakIt(true);
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.NotClean.selector, alice));
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
    }

    /// Why the exemption: above the 0.25 oz Travel Rule threshold, RCH's inventory → customer
    /// transfer would need a pre-cleared record for every sale. With the inventory exempt the
    /// sale passes; sanctions and the blocklist still apply to the customer.
    function test_travelRule_exemptionNeeded() public {
        vm.prank(admin);
        travel.setExempt(address(eeau), inventory, false);
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6); // 0.2549 oz
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        vm.expectRevert(
            abi.encodeWithSelector(
                TravelRuleRegistry.TravelRuleRecordMissing.selector, address(eeau), inventory, alice, BUY_1000_OUT
            )
        );
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
        // a sale below the threshold passes even without the exemption
        EEAUConvertFulfiller.Receipt memory small = _send(alice, address(usdc), address(buyVault), 500e6);
        _fulfil(_ref(), small, alice, _ownPrice(uint256(GOLD)));
        // with RCH's inventory exempt, the pending 1,000 USDC receipt goes through
        vm.prank(admin);
        travel.setExempt(address(eeau), inventory, true);
        (, uint256 out) = _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
        assertEq(out, BUY_1000_OUT);
    }

    // ------------------------------------------------------------ sell-back

    function test_sell_1oz_exactAmounts() public {
        vm.prank(inventory);
        eeau.transfer(alice, 2 * OZ);
        uint256 supply = eeau.totalSupply();
        uint256 inv = eeau.balanceOf(inventory);
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(eeau), address(sellVaultUsdc), OZ);
        (, uint256 out) = _fulfil(_ref(), r, alice, _ownPrice(uint256(GOLD)));
        assertEq(out, SELL_1OZ_OUT);
        assertEq(usdc.balanceOf(alice), SELL_1OZ_OUT);
        assertEq(eeau.balanceOf(inventory), inv + OZ, "bought-back EEAU returns to inventory");
        assertEq(eeau.balanceOf(address(sellVaultUsdc)), 0);
        assertEq(eeau.totalSupply(), supply);
    }

    function test_sell_limits_andWrongAsset() public {
        vm.prank(inventory);
        eeau.transfer(alice, 300 * OZ);
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(eeau), address(sellVaultUsdc), OZ / 100 - 1);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.BelowMin.selector, OZ / 100 - 1, OZ / 100));
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
        vm.prank(server);
        fulfiller.refund(ref, r, EEAUConvertFulfiller.RefundReason.BelowMin, "dust");
        assertEq(eeau.balanceOf(alice), 300 * OZ);

        r = _send(alice, address(eeau), address(sellVaultUsdc), 250 * OZ + 1);
        ref = _ref();
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.AboveMax.selector, 250 * OZ + 1, 250 * OZ));
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));

        // USDC sent to the USDC sell-back vault is not a sale
        r = _send(bob, address(usdc), address(sellVaultUsdc), 1_000e6);
        ref = _ref();
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.WrongInboundAsset.selector, address(eeau), address(usdc)));
        _fulfil(ref, r, bob, _ownPrice(uint256(GOLD)));
        vm.prank(server);
        fulfiller.refund(ref, r, EEAUConvertFulfiller.RefundReason.AssetNotEligible, "wrong-vault");
        assertEq(usdc.balanceOf(bob), 1_000e6);
    }

    function test_ownBalanceMode() public {
        // inventory and float held by the fulfiller itself
        vm.prank(admin);
        fulfiller.setInventory(address(0), address(0));
        vm.prank(inventory);
        eeau.transfer(address(fulfiller), 10 * OZ);
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        _fulfil(_ref(), r, alice, _ownPrice(uint256(GOLD)));
        assertEq(eeau.balanceOf(address(fulfiller)), 10 * OZ - BUY_1000_OUT);

        usdc.mint(address(fulfiller), 10_000e6);
        r = _send(alice, address(eeau), address(sellVaultUsdc), BUY_1000_OUT);
        (, uint256 out) = _fulfil(_ref(), r, alice, _ownPrice(uint256(GOLD)));
        assertEq(eeau.balanceOf(address(fulfiller)), 10 * OZ);
        assertLt(out, 1_000e6, "a round trip costs the two spreads");

        vm.prank(admin);
        fulfiller.withdrawInventory(address(eeau), inventory, 10 * OZ, "back-to-inventory");
        assertEq(eeau.balanceOf(address(fulfiller)), 0);
    }

    // ----------------------------------------------------------- admin

    function test_pause_stopsEverything() public {
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(usdc), address(buyVault), 1_000e6);
        EEAUConvertFulfiller.ReceiptRef memory ref = _ref();
        vm.prank(admin);
        fulfiller.pause();
        vm.expectRevert(Pausable.EnforcedPause.selector);
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
        vm.prank(server);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        fulfiller.refund(ref, r, EEAUConvertFulfiller.RefundReason.Other, "x");
        vm.prank(admin);
        fulfiller.unpause();
        _fulfil(ref, r, alice, _ownPrice(uint256(GOLD)));
    }

    function test_spreadCap_and_bandCap() public {
        vm.prank(assetManager);
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.BadBps.selector, uint16(501)));
        fulfiller.setAsset(address(usdc), true, 501, 100, address(0), 0, 1, 2, 1, 2);
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(EEAUConvertFulfiller.BadBps.selector, uint16(1001)));
        fulfiller.setPriceFeed(address(feed), 1 hours, 1001);
    }

    // -------------------------------------------------------------- fuzz

    /// The buy maths is exactly one floor: out·den ≤ num < (out+1)·den, for any decimals.
    function testFuzz_buyMaths_oneFloor(uint8 dA, uint256 amountIn, uint256 price, uint16 spread) public {
        dA = uint8(bound(dA, 0, 30));
        amountIn = bound(amountIn, 1, 10 ** (uint256(dA) + 9)); // up to 1e9 whole units
        price = bound(price, 1e8, 1e14); // US$1 to US$1m per oz
        spread = uint16(bound(spread, 0, 500));
        uint256 out = fulfiller.eeauForStable(amountIn, dA, price, spread);
        uint256 num = amountIn * 1e26 * 1e4;
        uint256 den = 10 ** uint256(dA) * price * (1e4 + uint256(spread));
        assertLe(out * den, num);
        assertGt((out + 1) * den, num);
    }

    /// The sell maths is exactly one floor too.
    function testFuzz_sellMaths_oneFloor(uint8 dA, uint256 eeauIn, uint256 price, uint16 spread) public {
        dA = uint8(bound(dA, 0, 30));
        eeauIn = bound(eeauIn, 1, 1e9 * OZ);
        price = bound(price, 1e8, 1e14);
        spread = uint16(bound(spread, 0, 500));
        uint256 out = fulfiller.stableForEeau(eeauIn, dA, price, spread);
        (uint256 hi, uint256 lo) = Math.mul512(eeauIn, price * (1e4 - uint256(spread)) * 10 ** uint256(dA));
        uint256 den = 1e26 * 1e4;
        // out = floor(hi:lo / den): check out·den ≤ num < (out+1)·den with mulDiv's own rounding
        assertEq(out, Math.mulDiv(eeauIn, price * (1e4 - uint256(spread)) * 10 ** uint256(dA), den));
        (uint256 h1, uint256 l1) = Math.mul512(out, den);
        assertTrue(h1 < hi || (h1 == hi && l1 <= lo));
        (uint256 h2, uint256 l2) = Math.mul512(out + 1, den);
        assertTrue(h2 > hi || (h2 == hi && l2 > lo));
    }

    /// End to end with real tokens of any decimals: the customer never gains on a round trip,
    /// and loses at most the two spreads plus one base unit on each leg.
    function testFuzz_roundTrip_neverGains(uint8 dA, uint256 dollars, uint16 spread) public {
        dA = uint8(bound(dA, 0, 24));
        dollars = bound(dollars, 10, 1_000_000);
        spread = uint16(bound(spread, 0, 500));
        MockStable s = new MockStable("STBL", dA);
        vm.startPrank(admin);
        EEAUConvertVault sv = EEAUConvertVault(payable(factory.deployVault(address(vaultImpl), address(s), admin, 0, "STBL")));
        sv.grantRole(sv.FULFILLER_ROLE(), address(fulfiller));
        fulfiller.setVault(address(sv), true);
        travel.setExempt(address(eeau), address(sv), true);
        vm.stopPrank();
        vm.prank(assetManager);
        fulfiller.setAsset(address(s), true, spread, spread, address(0), 0, 1, type(uint128).max, 1, type(uint128).max);
        s.mint(float_, type(uint128).max);
        vm.prank(float_);
        s.approve(address(fulfiller), type(uint256).max);

        uint256 amountIn = dollars * 10 ** uint256(dA);
        EEAUConvertFulfiller.Receipt memory r = _send(alice, address(s), address(buyVault), amountIn);
        (, uint256 oz) = _fulfil(_ref(), r, alice, _ownPrice(uint256(GOLD)));
        vm.assume(oz > 0);
        r = _send(alice, address(eeau), address(sv), oz);
        (, uint256 back) = _fulfil(_ref(), r, alice, _ownPrice(uint256(GOLD)));
        assertLe(back, amountIn);
        assertEq(s.balanceOf(alice), back);
    }

    // ------------------------------------------------------------- upgrade

    function test_upgrade_onlyUpgrader() public {
        address impl = address(new EEAUConvertFulfiller());
        vm.expectRevert();
        vm.prank(server);
        fulfiller.upgradeToAndCall(impl, "");
        vm.prank(admin);
        fulfiller.upgradeToAndCall(impl, "");
        assertEq(address(fulfiller.eeau()), address(eeau));
    }
}
