// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

import {Registry} from "../../src/registry/Registry.sol";
import {NoteForms} from "../../src/registry/NoteForms.sol";
import {CorporateActions} from "../../src/registry/CorporateActions.sol";
import {NoteSettlement} from "../../src/registry/NoteSettlement.sol";
import {CustodyAttestor} from "../../src/registry/CustodyAttestor.sol";
import {Rectifications} from "../../src/registry/Rectifications.sol";
import {RegisterRecords} from "../../src/registry/RegisterRecords.sol";
import {
    SecurityParams,
    SecurityKind,
    Mode,
    RecordMode,
    AccountKind,
    ControllerKind
} from "../../src/registry/RegistryTypes.sol";

/// @dev Deploys the whole Registry suite behind proxies, with the test contract holding the
/// operating roles (Issuer, Registrar, Compliance, Trustee …) and the modules wired together.
abstract contract RegistrySuite is Test {
    Registry internal nreg;
    CorporateActions internal cact;
    NoteForms internal forms;
    NoteSettlement internal dvp;
    CustodyAttestor internal custody;
    Rectifications internal rect;
    RegisterRecords internal records;

    address internal ticketSigner;
    uint256 internal ticketKey;
    address internal rectifierB = makeAddr("rectifier-b");
    address internal confirmerB = makeAddr("confirmer-b");

    function _proxy(address impl, bytes memory init) internal returns (address) {
        return address(new ERC1967Proxy(impl, init));
    }

    function _deploySuite() internal {
        nreg = Registry(_proxy(address(new Registry()), abi.encodeCall(Registry.initialize, (address(this), 0))));
        cact = CorporateActions(
            _proxy(
                address(new CorporateActions()), abi.encodeCall(CorporateActions.initialize, (address(this), 0, nreg))
            )
        );
        forms = NoteForms(
            _proxy(address(new NoteForms()), abi.encodeCall(NoteForms.initialize, (address(this), 0, nreg, cact)))
        );
        dvp = NoteSettlement(
            _proxy(
                address(new NoteSettlement()), abi.encodeCall(NoteSettlement.initialize, (address(this), 0, nreg, 2))
            )
        );
        custody = CustodyAttestor(
            _proxy(address(new CustodyAttestor()), abi.encodeCall(CustodyAttestor.initialize, (address(this), 0)))
        );
        rect = Rectifications(
            _proxy(address(new Rectifications()), abi.encodeCall(Rectifications.initialize, (address(this), 0, nreg)))
        );
        records = RegisterRecords(
            _proxy(address(new RegisterRecords()), abi.encodeCall(RegisterRecords.initialize, (address(this), 0, nreg)))
        );

        // the Registry: the Trustee is the Registrar's role admin
        nreg.grantRole(nreg.TRUSTEE_ROLE(), address(this));
        nreg.grantRole(nreg.REGISTRAR_ROLE(), address(this));
        nreg.grantRole(nreg.ISSUER_ROLE(), address(this));
        nreg.grantRole(nreg.COMPLIANCE_ROLE(), address(this));
        nreg.grantRole(nreg.LOCKER_ROLE(), address(dvp));
        nreg.grantRole(nreg.ACTIONS_ROLE(), address(cact));
        nreg.grantRole(nreg.RECTIFIER_ROLE(), address(rect));
        // modules
        cact.grantRole(cact.ANNOUNCER_ROLE(), address(forms));
        cact.grantRole(cact.ANNOUNCER_ROLE(), address(this));
        cact.grantRole(cact.PAYING_AGENT_ROLE(), address(this));
        (ticketSigner, ticketKey) = makeAddrAndKey("registrar-ticket-signer");
        forms.grantRole(forms.TICKET_SIGNER_ROLE(), ticketSigner);
        forms.grantRole(forms.SYNC_ROLE(), address(this));
        forms.grantRole(forms.ISSUER_ROLE(), address(this));
        dvp.grantRole(dvp.PAYMENT_CONFIRMER_ROLE(), address(this));
        dvp.grantRole(dvp.PAYMENT_CONFIRMER_ROLE(), confirmerB);
        rect.grantRole(rect.RECTIFIER_ROLE(), address(this));
        rect.grantRole(rect.RECTIFIER_ROLE(), rectifierB);
        records.grantRole(records.ISSUER_ROLE(), address(this));
        records.grantRole(records.REGISTRAR_ROLE(), address(this));
    }

    function _params(bytes32 code, Mode mode, uint8 decimals, address module)
        internal
        pure
        returns (SecurityParams memory p)
    {
        p = SecurityParams({
            kind: SecurityKind.Note,
            mode: mode,
            record: RecordMode.Definitive,
            decimals: decimals,
            module: module,
            code: code,
            form: mode == Mode.Native ? bytes32(0) : bytes32("N"),
            isin: bytes32(0),
            currency: "XAU",
            termsHash: keccak256(abi.encodePacked("Series Supplement ", code)),
            minHolding: 0,
            eligibilityMask: 0,
            maturity: 0
        });
    }

    /// @dev An issuer-sponsored account; its commitment stands for the off-chain record.
    function _open(bytes32 id) internal {
        nreg.openAccount(
            id, AccountKind.Individual, ControllerKind.Registrar, bytes32(0), address(0), keccak256(abi.encode(id)), 0
        );
    }

    function _openWithFallback(bytes32 id, address wallet, bytes32 salt) internal {
        nreg.openAccount(
            id,
            AccountKind.Individual,
            ControllerKind.Registrar,
            bytes32(0),
            address(0),
            keccak256(abi.encode(id)),
            keccak256(abi.encode(id, wallet, salt))
        );
    }

    function _typed(bytes32 domainSep, bytes32 structHash) internal pure returns (bytes32) {
        return MessageHashUtils.toTypedDataHash(domainSep, structHash);
    }

    function _domain(string memory name, address verifying) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256("1"),
                block.chainid,
                verifying
            )
        );
    }

    function _ticket(address wallet, bytes32 acct, uint64 sec, uint256 amount, uint256 nonce)
        internal
        view
        returns (NoteForms.DepositTicket memory t, bytes memory sig)
    {
        t = NoteForms.DepositTicket(wallet, acct, sec, amount, nonce, uint64(block.timestamp + 1 hours));
        bytes32 digest = _typed(
            _domain("EigenGold NoteForms", address(forms)),
            keccak256(abi.encode(forms.DEPOSIT_TYPEHASH(), wallet, acct, sec, amount, nonce, t.deadline))
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ticketKey, digest);
        sig = abi.encode(ticketSigner, abi.encodePacked(r, s, v));
    }

    function _noProof() internal pure returns (NoteForms.WalletProof memory) {
        return NoteForms.WalletProof(bytes32(0), 0, "");
    }
}
