// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

import {EigenToken} from "../../src/simple/EigenToken.sol";
import {TravelRuleRegistry} from "../../src/simple/TravelRuleRegistry.sol";
import {VaultLedger} from "../../src/simple/VaultLedger.sol";
import {ISanctionsOracle, IReserveOracle, ITransferCompliance} from "../../src/simple/ISimpleToken.sol";

contract MockSanctions is ISanctionsOracle {
    mapping(address => bool) public listed;
    bool public broken;

    function set(address a, bool s) external {
        listed[a] = s;
    }

    function breakIt(bool b) external {
        broken = b;
    }

    function isSanctioned(address a) external view returns (bool) {
        require(!broken, "oracle down");
        return listed[a];
    }
}

contract MockReserve is IReserveOracle {
    uint256 public amount;
    uint64 public at;
    bool public broken;

    function set(uint256 a, uint64 t) external {
        (amount, at) = (a, t);
    }

    function breakIt(bool b) external {
        broken = b;
    }

    function reserveOf(address) external view returns (uint256, uint64) {
        require(!broken, "reserve down");
        return (amount, at);
    }
}

/// @dev A compliance contract that reverts with no data (fail-closed test).
contract SilentRevertCompliance is ITransferCompliance {
    function checkTransfer(address, address, uint256) external pure {
        assembly {
            revert(0, 0)
        }
    }

    function checkRecipient(address) external pure {
        assembly {
            revert(0, 0)
        }
    }

    function canTransfer(address, address, address, uint256) external pure returns (bool) {
        return false;
    }
}

/// @dev A compliance contract that tries to re-enter the token (reentrancy test).
contract ReenteringCompliance is ITransferCompliance {
    EigenToken public token;
    address public to;

    function arm(EigenToken t, address to_) external {
        (token, to) = (t, to_);
    }

    function checkTransfer(address, address, uint256) external {
        token.transfer(to, 1);
    }

    function checkRecipient(address) external view {}

    function canTransfer(address, address, address, uint256) external pure returns (bool) {
        return true;
    }
}

/// @dev A minimal ERC-1271 wallet owned by one key (stands in for a Safe).
contract Wallet1271 is IERC1271 {
    address public immutable owner;

    constructor(address o) {
        owner = o;
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        (address rec,,) = ECDSA.tryRecover(hash, sig);
        return rec == owner ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }
}

/// @dev Stands in for RCH's issuer approver (a Safe that has approved) in the single-vault unit
/// tests: ERC-1271, it accepts the fixed bytes STUB_APPROVAL. Etched at STUB_APPROVER, the top
/// address, so it always sorts last after the vault signers. The issuer-approval rules themselves
/// are tested with real EOA and ERC-1271 approvers in VaultLedgerIssuer.t.sol.
contract StubApprover is IERC1271 {
    function isValidSignature(bytes32, bytes calldata sig) external pure returns (bytes4) {
        return keccak256(sig) == keccak256(STUB_APPROVAL) ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }
}

address constant STUB_APPROVER = address(type(uint160).max);
bytes constant STUB_APPROVAL = "RCH-APPROVED";
bytes32 constant TEST_VAULT = "vault-A";

/// @dev UUPS upgrade target with one extra function, for the storage-layout test.
contract EigenTokenV2Mock is EigenToken {
    function version() external pure returns (uint256) {
        return 2;
    }
}

abstract contract SimpleBase is Test {
    EigenToken internal tok;
    TravelRuleRegistry internal reg;
    MockSanctions internal sanctions;
    uint8 internal constant DEC = 6;
    uint256 internal one;

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal carol = makeAddr("carol");
    address internal pool = makeAddr("pool");

    function _registry() internal returns (TravelRuleRegistry r) {
        r = TravelRuleRegistry(
            address(
                new ERC1967Proxy(
                    address(new TravelRuleRegistry()),
                    abi.encodeCall(TravelRuleRegistry.initialize, (address(this), 0, address(sanctions)))
                )
            )
        );
        r.grantRole(r.POLICY_ROLE(), address(this));
        r.grantRole(r.PRECLEARER_ROLE(), address(this));
        r.grantRole(r.COMPLIANCE_OFFICER_ROLE(), address(this));
    }

    function _token(uint8 dec, address compliance_, bool gated_) internal returns (EigenToken t) {
        t = EigenToken(
            address(
                new ERC1967Proxy(
                    address(new EigenToken()),
                    abi.encodeCall(
                        EigenToken.initialize, ("EigenEarth Gold", "EEAU", dec, address(this), 0, compliance_, gated_)
                    )
                )
            )
        );
    }

    function setUp() public virtual {
        sanctions = new MockSanctions();
        reg = _registry();
        tok = _token(DEC, address(reg), false);
        reg.setPolicy(address(tok), true, 0);
        one = 10 ** tok.decimals();
        tok.grantRole(tok.MINTER_ROLE(), address(this));
        tok.grantRole(tok.BURNER_ROLE(), address(this));
        tok.grantRole(tok.PAUSER_ROLE(), address(this));
        tok.grantRole(tok.ENFORCER_ROLE(), address(this));
        tok.grantRole(tok.ALLOWLIST_ROLE(), address(this));
        tok.setMintAllowance(address(this), type(uint256).max);
    }
}
