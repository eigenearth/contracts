// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {IERC3643Token, IERC3643IdentityRegistry} from "../interfaces/IERC3643.sol";

/// @dev The parts of the D27 {EigenToken} a facility or bridge needs. Probed with a static
/// call, so the same code works against a T-REX token (which lacks them).
interface IHolderBurnToken {
    function isBlocked(address account) external view returns (bool);
    function compliance() external view returns (address);
    function holderBurn(address holder, uint256 amount, bytes32 ref) external;
}

interface IRecipientCheck {
    function checkRecipient(address to) external view;
}

/// @title HolderBurn
/// @notice Burns a holder's OWN tokens on the holder's request, applying the transfer rules
/// first, for both token stacks (audit finding 1, 18 Nov 2026: a frozen or blocked holder
/// could exit through `swapOut`, `redeemForPhysical` or a bridge `send`, because issuer burns
/// may take frozen tokens).
/// - Both stacks: the token is not paused; the holder is not frozen; the amount is within the
///   free balance (balance less frozen tokens).
/// - D27 EigenToken: the holder is not blocked, then the token's own `holderBurn` re-applies
///   every rule including the compliance contract's sanctions check.
/// - T-REX: the holder must still be a verified identity (an enforcement `deleteIdentity` is
///   T-REX's block), then the agent burn.
library HolderBurn {
    error HolderFrozen(address holder);
    error HolderBlocked(address holder);
    error HolderTokenPaused();
    error ExceedsFreeBalance(address holder, uint256 free, uint256 needed);
    error PayeeBlocked(address payee);

    function burnOwn(IERC3643Token t, address holder, uint256 amount, bytes32 ref) internal {
        if (t.paused()) revert HolderTokenPaused();
        if (t.isFrozen(holder)) revert HolderFrozen(holder);
        uint256 bal = t.balanceOf(holder);
        uint256 fr = t.getFrozenTokens(holder);
        uint256 free = bal > fr ? bal - fr : 0;
        if (amount > free) revert ExceedsFreeBalance(holder, free, amount);
        (bool simple, bool blocked) = _isBlocked(t, holder);
        if (simple) {
            if (blocked) revert HolderBlocked(holder);
            IHolderBurnToken(address(t)).holderBurn(holder, amount, ref);
            return;
        }
        address ir = t.identityRegistry();
        if (ir != address(0) && !IERC3643IdentityRegistry(ir).isVerified(holder)) revert HolderBlocked(holder);
        t.burn(holder, amount);
    }

    /// @notice Refuse a payee (the `to` of a swap out) that the D27 token blocks or its compliance
    /// contract refuses (sanctions). No check on T-REX: a payee of an outside gold token need
    /// not hold an EEAU identity.
    function checkPayee(IERC3643Token t, address payee) internal view {
        (bool simple, bool blocked) = _isBlocked(t, payee);
        if (!simple) return;
        if (blocked) revert PayeeBlocked(payee);
        address c = IHolderBurnToken(address(t)).compliance();
        if (c != address(0)) IRecipientCheck(c).checkRecipient(payee);
    }

    function _isBlocked(IERC3643Token t, address a) private view returns (bool simple, bool blocked) {
        (bool ok, bytes memory r) = address(t).staticcall(abi.encodeCall(IHolderBurnToken.isBlocked, (a)));
        if (!ok || r.length != 32) return (false, false);
        return (true, abi.decode(r, (bool)));
    }
}
