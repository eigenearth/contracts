// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

import {EigenToken} from "../../src/simple/EigenToken.sol";
import {TravelRuleRegistry} from "../../src/simple/TravelRuleRegistry.sol";
import {EEAUConvertVault, EEAUConvertVaultFactory} from "../../src/exchange/EEAUConvertVault.sol";
import {EEAUConvertFulfiller} from "../../src/exchange/EEAUConvertFulfiller.sol";
import {MockAggregatorV3} from "../../script/lib/MockAggregatorV3.sol";
import {MockSanctions, MockReserve} from "../simple/SimpleBase.sol";

/// @dev A stablecoin stand-in with any decimals and any symbol.
contract MockStable is ERC20 {
    uint8 private immutable _dec;

    constructor(string memory symbol_, uint8 decimals_) ERC20(symbol_, symbol_) {
        _dec = decimals_;
    }

    function decimals() public view override returns (uint8) {
        return _dec;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/// @dev Shared set-up for the exchange tests: EEAU (EigenToken, open, reserve-checked against a
/// mock reserve), the TravelRuleRegistry with a mock sanctions oracle, USDC and USDT (6 dp), the
/// XAU/USD mock feed (8 dp), the buy vault, a USDC sell-back vault, and the fulfiller paying from
/// RCH's inventory wallet by allowance.
abstract contract ConvertFixture is Test {
    uint256 internal constant OZ = 1e18;
    int256 internal constant GOLD = 3_883_59000000; // US$3,883.59 (30 Oct 2026 close), 8 dp

    address internal admin = makeAddr("admin");
    address internal server = makeAddr("server"); // FULFILLER_ROLE
    address internal assetManager = makeAddr("assetManager");
    address internal treasury = makeAddr("rchTreasury");
    address internal inventory = makeAddr("rchInventory"); // RCH's EEAU sales inventory
    address internal float_ = makeAddr("rchFloat"); // RCH's stablecoin float for sell-backs
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal agent = makeAddr("montVallon"); // a payment agent (D26)
    uint256 internal quoteKey = 0xA11CE5;
    address internal quoteSigner;

    TravelRuleRegistry internal travel;
    MockSanctions internal sanctions;
    MockReserve internal reserve;
    EigenToken internal eeau;
    MockStable internal usdc;
    MockStable internal usdt;
    MockAggregatorV3 internal feed;
    EEAUConvertVaultFactory internal factory;
    EEAUConvertVault internal vaultImpl;
    EEAUConvertVault internal buyVault;
    EEAUConvertVault internal sellVaultUsdc;
    EEAUConvertFulfiller internal fulfiller;

    uint256 internal txNonce;

    function setUp() public virtual {
        vm.warp(1_800_000_000);
        quoteSigner = vm.addr(quoteKey);
        sanctions = new MockSanctions();
        reserve = new MockReserve();
        reserve.set(1_000_000 * OZ, uint64(block.timestamp));

        travel = TravelRuleRegistry(
            address(
                new ERC1967Proxy(
                    address(new TravelRuleRegistry()),
                    abi.encodeCall(TravelRuleRegistry.initialize, (admin, 0, address(sanctions)))
                )
            )
        );
        eeau = EigenToken(
            address(
                new ERC1967Proxy(
                    address(new EigenToken()),
                    abi.encodeCall(EigenToken.initialize, ("EigenEarth Gold", "EEAU", 18, admin, 0, address(travel), false))
                )
            )
        );
        usdc = new MockStable("USDC", 6);
        usdt = new MockStable("USDT", 6);
        feed = new MockAggregatorV3(8, "Mock XAU / USD (test only)", GOLD);

        factory = new EEAUConvertVaultFactory(admin);
        vaultImpl = new EEAUConvertVault();
        vm.startPrank(admin);
        buyVault = EEAUConvertVault(payable(factory.deployVault(address(vaultImpl), address(eeau), admin, 0, "EEAU")));
        sellVaultUsdc =
            EEAUConvertVault(payable(factory.deployVault(address(vaultImpl), address(usdc), admin, 0, "USDC")));

        fulfiller = EEAUConvertFulfiller(
            address(
                new ERC1967Proxy(
                    address(new EEAUConvertFulfiller()),
                    abi.encodeCall(
                        EEAUConvertFulfiller.initialize,
                        (admin, 0, address(eeau), treasury, inventory, float_, address(travel))
                    )
                )
            )
        );

        // EEAU: a reserve-checked token; the admin mints RCH's inventory against the (mock) reserve.
        eeau.setReserveOracle(address(reserve), 0);
        eeau.grantRole(eeau.MINTER_ROLE(), admin);
        eeau.setMintAllowance(admin, type(uint256).max);
        eeau.mintWithRef(inventory, 1_000 * OZ, "seed-inventory");

        // Travel Rule: 0.25 oz threshold (Base config); the exchange is exempt infrastructure.
        travel.grantRole(travel.POLICY_ROLE(), admin);
        travel.grantRole(travel.COMPLIANCE_OFFICER_ROLE(), admin);
        travel.setPolicy(address(eeau), true, OZ / 4);
        travel.setExempt(address(eeau), address(fulfiller), true);
        travel.setExempt(address(eeau), address(buyVault), true);
        travel.setExempt(address(eeau), address(sellVaultUsdc), true);
        travel.setExempt(address(eeau), inventory, true);

        buyVault.grantRole(buyVault.FULFILLER_ROLE(), address(fulfiller));
        sellVaultUsdc.grantRole(sellVaultUsdc.FULFILLER_ROLE(), address(fulfiller));

        fulfiller.grantRole(fulfiller.FULFILLER_ROLE(), server);
        fulfiller.grantRole(fulfiller.QUOTE_SIGNER_ROLE(), quoteSigner);
        fulfiller.grantRole(fulfiller.ASSET_MANAGER_ROLE(), assetManager);
        fulfiller.setVault(address(buyVault), true);
        fulfiller.setVault(address(sellVaultUsdc), true);
        fulfiller.setPriceFeed(address(feed), 1 days, 100); // 1% band
        fulfiller.setPaymentAgent(agent, true);
        vm.stopPrank();

        vm.startPrank(assetManager);
        // spreads 1.00% each way [ ]; buys US$10 to US$1m; sell-backs 0.01 oz to 250 oz
        fulfiller.setAsset(address(usdc), true, 100, 100, address(0), 0, 10e6, 1_000_000e6, OZ / 100, 250 * OZ);
        fulfiller.setAsset(address(usdt), true, 100, 100, address(0), 0, 10e6, 1_000_000e6, OZ / 100, 250 * OZ);
        vm.stopPrank();

        vm.prank(inventory);
        eeau.approve(address(fulfiller), type(uint256).max);
        usdc.mint(float_, 10_000_000e6);
        vm.prank(float_);
        usdc.approve(address(fulfiller), type(uint256).max);
    }

    // ---------------------------------------------------------------- helpers

    function _ref() internal returns (EEAUConvertFulfiller.ReceiptRef memory) {
        txNonce++;
        return EEAUConvertFulfiller.ReceiptRef({
            txHash: keccak256(abi.encode("tx", txNonce)),
            logIndex: uint32(txNonce % 7),
            blockNumber: uint64(block.number),
            blockTimestamp: uint64(block.timestamp)
        });
    }

    /// Customer sends `amount` of `asset` to `vault`; returns the receipt the server would read.
    function _send(address from, address asset, address vault, uint256 amount)
        internal
        returns (EEAUConvertFulfiller.Receipt memory r)
    {
        if (asset != address(eeau)) MockStable(asset).mint(from, amount);
        vm.prank(from);
        MockStable(asset).transfer(vault, amount);
        r = EEAUConvertFulfiller.Receipt({vault: vault, sender: from, asset: asset, amountIn: amount});
    }

    function _ownPrice(uint256 price) internal pure returns (EEAUConvertFulfiller.Pricing memory p) {
        p.pricePerOz = price;
    }

    function _quote(bytes32 id, EEAUConvertFulfiller.Receipt memory r, uint256 price, uint64 expiry)
        internal
        view
        returns (EEAUConvertFulfiller.Pricing memory p)
    {
        bytes32 d = fulfiller.quoteDigest(id, r.vault, r.sender, r.asset, r.amountIn, price, expiry);
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(quoteKey, d);
        p = EEAUConvertFulfiller.Pricing({
            pricePerOz: price, quoteId: id, signer: quoteSigner, expiry: expiry, signature: abi.encodePacked(rr, s, v)
        });
    }

    function _fulfil(
        EEAUConvertFulfiller.ReceiptRef memory ref,
        EEAUConvertFulfiller.Receipt memory r,
        address to,
        EEAUConvertFulfiller.Pricing memory p
    ) internal returns (bytes32 key, uint256 out) {
        vm.prank(server);
        (key, out) = fulfiller.fulfil(ref, r, to, p);
    }
}
