// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";

import {SimpleBase} from "../simple/SimpleBase.sol";
import {RegistrySuite} from "./RegistrySuite.sol";
import {EigenToken} from "../../src/simple/EigenToken.sol";
import {Registry} from "../../src/registry/Registry.sol";
import {NoteForms} from "../../src/registry/NoteForms.sol";
import {CorporateActions} from "../../src/registry/CorporateActions.sol";
import {Mode, Reason} from "../../src/registry/RegistryTypes.sol";

/// @dev Random issues in Note form, conversions out, registered transfers, and stray tokens shared
/// out by the keeper. It acts with the test contract's roles (it is the test's own delegate).
contract FormsHandler is Test {
    NoteForms internal forms;
    Registry internal nreg;
    CorporateActions internal cact;
    EigenToken internal token;
    uint64 internal sec;
    bytes32[] internal accts;
    address internal issuer;
    address[] internal wallets;
    bytes32[] internal salts;

    constructor(
        NoteForms f,
        Registry r,
        CorporateActions c,
        EigenToken t,
        uint64 s,
        bytes32[] memory a,
        address[] memory w,
        bytes32[] memory sl,
        address iss
    ) {
        (forms, nreg, cact, token, sec, accts, wallets, salts, issuer) = (f, r, c, t, s, a, w, sl, iss);
    }

    function issue(uint256 who, uint256 amount) external {
        amount = bound(amount, 1, 1_000e6);
        if (token.balanceOf(issuer) < amount) return;
        vm.prank(issuer);
        forms.issueAsNote(sec, accts[who % accts.length], amount, "h-issue");
    }

    function convert(uint256 who, uint256 amount) external {
        uint256 i = who % accts.length;
        uint256 bal = nreg.balanceOf(sec, accts[i]);
        if (bal == 0) return;
        amount = bound(amount, 1, bal);
        vm.prank(issuer); // the Registrar
        forms.convertToToken(sec, accts[i], amount, wallets[i], NoteForms.WalletProof(salts[i], 0, ""), "h-out");
    }

    function move(uint256 from, uint256 to, uint256 amount) external {
        (uint256 i, uint256 j) = (from % accts.length, to % accts.length);
        if (i == j) return;
        uint256 bal = nreg.balanceOf(sec, accts[i]);
        if (bal == 0) return;
        amount = bound(amount, 1, bal);
        vm.prank(issuer);
        nreg.transfer(sec, accts[i], accts[j], amount, Reason.Transfer, "h-move");
    }

    function stray(uint256 amount) external {
        amount = bound(amount, 1, 50e6);
        if (nreg.supplyOf(sec) == 0 || token.balanceOf(issuer) < amount) return;
        vm.prank(issuer);
        token.transfer(address(forms), amount);
        vm.prank(issuer); // the keeper shares it out at once
        uint256 id = forms.syncDistribution(sec, sec, "h-stray");
        cact.process(id, accts);
        cact.finish(id);
    }

    function accounts() external view returns (bytes32[] memory) {
        return accts;
    }
}

contract NoteFormsInvariantTest is SimpleBase, RegistrySuite {
    EigenToken internal vintage;
    uint64 internal VIN;
    FormsHandler internal handler;
    uint256 internal startSupply;

    function setUp() public override {
        super.setUp();
        _deploySuite();
        vintage = _token(DEC, address(reg), true);
        reg.setPolicy(address(vintage), true, 0);
        vintage.grantRole(vintage.MINTER_ROLE(), address(this));
        vintage.grantRole(vintage.ALLOWLIST_ROLE(), address(this));
        vintage.grantRole(vintage.ALLOWLIST_ROLE(), address(forms));
        vintage.setMintAllowance(address(this), type(uint256).max);
        VIN = nreg.createSecurity(_params("EEAU2028", Mode.TwoForm, DEC, address(forms)), "ipfs://s");
        forms.link(VIN, address(vintage));
        vintage.registerIdentity(address(forms), address(0), 0);

        bytes32[] memory a = new bytes32[](4);
        address[] memory w = new address[](4);
        bytes32[] memory sl = new bytes32[](4);
        for (uint256 i; i < 4; ++i) {
            a[i] = bytes32(uint256(i + 1));
            w[i] = makeAddr(string(abi.encodePacked("wallet-", vm.toString(i))));
            sl[i] = keccak256(abi.encode("salt", i));
            _openWithFallback(a[i], w[i], sl[i]);
        }
        handler = new FormsHandler(forms, nreg, cact, vintage, VIN, a, w, sl, address(this));
        // the handler acts as the test contract (Issuer, Registrar, keeper)
        vintage.registerIdentity(address(this), address(0), 0);
        vintage.mint(address(this), 100_000e6);
        vintage.approve(address(forms), type(uint256).max);
        startSupply = vintage.totalSupply();
        targetContract(address(handler));
    }

    /// Invariant 2: the Note form is backed exactly by the tokens at the form address.
    function invariant_FormsInLine() public view {
        assertEq(vintage.balanceOf(address(forms)), nreg.supplyOf(VIN));
    }

    /// Invariant 1: holdings add up to supply.
    function invariant_HoldingsAddUp() public view {
        bytes32[] memory a = handler.accounts();
        uint256 sum;
        for (uint256 i; i < a.length; ++i) {
            sum += nreg.balanceOf(VIN, a[i]);
        }
        assertEq(sum, nreg.supplyOf(VIN));
    }

    /// Invariant 3: conversions never mint or burn the token (one cap for both forms).
    function invariant_TokenSupplyUnchanged() public view {
        assertEq(vintage.totalSupply(), startSupply);
    }

    /// The series is never left frozen between calls.
    function invariant_NeverLeftFrozen() public view {
        assertFalse(nreg.getSecurity(VIN).frozen);
    }
}
