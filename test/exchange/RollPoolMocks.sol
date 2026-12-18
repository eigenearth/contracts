// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {IUniswapV3SwapCallback} from "../../src/exchange/uniswap/IUniswapV3.sol";

/// A vintage stand-in with the token's `paused()` (emergency or a roll round).
contract PausableToken is ERC20 {
    bool public paused;

    constructor(string memory s) ERC20(s, s) {}

    function mint(address to, uint256 a) external {
        _mint(to, a);
    }

    function setPaused(bool p) external {
        paused = p;
    }

    function _update(address from, address to, uint256 v) internal override {
        require(!paused, "paused");
        super._update(from, to, v);
    }
}

/// A Uniswap v3 pool with ONE constant liquidity over all prices (a full-range position), the real v3 swap maths at
/// that liquidity (exact input, the price limit, transfer out then the callback then the balance check), the fee
/// taken from the input, and an observation written whenever the price moves (as v3 writes one when the tick moves).
/// Rule 10: the mock for every pool the keeper and the desk talk to in the unit tests; the fork tests use Uniswap's.
contract MockV3Pool {
    uint256 internal constant Q96 = 2 ** 96;
    address public token0;
    address public token1;
    uint24 public fee;
    uint128 public liquidity;
    uint160 internal _sqrtP;
    uint32 internal _obsTs;
    bool internal _locked;

    constructor(address a, address b, uint24 fee_, uint160 sqrtP, uint128 l) {
        (token0, token1) = a < b ? (a, b) : (b, a);
        fee = fee_;
        _sqrtP = sqrtP;
        liquidity = l;
        _obsTs = uint32(block.timestamp);
    }

    function slot0() external view returns (uint160, int24, uint16, uint16, uint16, uint8, bool) {
        return (_sqrtP, 0, 0, 1, 1, 0, !_locked);
    }

    function observations(uint256) external view returns (uint32, int56, uint160, bool) {
        return (_obsTs, 0, 0, true);
    }

    function setLiquidity(uint128 l) external {
        liquidity = l;
    }

    function swap(address recipient, bool zeroForOne, int256 amountSpecified, uint160 limit, bytes calldata data)
        external
        returns (int256 amount0, int256 amount1)
    {
        require(!_locked, "LOK");
        require(amountSpecified > 0, "exact in only");
        uint256 p = _sqrtP;
        require(zeroForOne ? limit < p : limit > p, "SPL");
        _locked = true;
        uint256 L = liquidity;
        uint256 inAfterFee = uint256(amountSpecified) * (1e6 - fee) / 1e6;
        uint256 next;
        uint256 inUsed;
        uint256 out;
        if (zeroForOne) {
            // sqrt' = L·Q96·sqrt / (L·Q96 + x·sqrt)
            next = Math.mulDiv(L * Q96, p, L * Q96 + Math.mulDiv(inAfterFee, p, 1));
            if (next < limit) next = limit;
            inUsed = Math.mulDiv(L * Q96, p - next, p * next, Math.Rounding.Ceil);
            out = Math.mulDiv(L, p - next, Q96);
        } else {
            next = p + Math.mulDiv(inAfterFee, Q96, L);
            if (next > limit) next = limit;
            inUsed = Math.mulDiv(L, next - p, Q96, Math.Rounding.Ceil);
            out = Math.mulDiv(L * Q96, next - p, p * next);
        }
        uint256 paid = inUsed * 1e6 / (1e6 - fee); // gross up the fee
        if (paid > uint256(amountSpecified)) paid = uint256(amountSpecified);
        _sqrtP = uint160(next);
        if (next != p) _obsTs = uint32(block.timestamp);
        (address tin, address tout) = zeroForOne ? (token0, token1) : (token1, token0);
        if (out > 0) IERC20(tout).transfer(recipient, out);
        uint256 before = IERC20(tin).balanceOf(address(this));
        (amount0, amount1) = zeroForOne ? (int256(paid), -int256(out)) : (-int256(out), int256(paid));
        IUniswapV3SwapCallback(msg.sender).uniswapV3SwapCallback(amount0, amount1, data);
        require(IERC20(tin).balanceOf(address(this)) >= before + paid, "IIA");
        _locked = false;
    }
}

/// A trader's router for the mock: swaps from its caller's balance (the customer's or the arbitrageur's flow).
contract MockTrader is IUniswapV3SwapCallback {
    function swap(MockV3Pool pool, bool zeroForOne, uint256 amountIn, uint160 limit) external returns (int256, int256) {
        return pool.swap(msg.sender, zeroForOne, int256(amountIn), limit, abi.encode(msg.sender));
    }

    function uniswapV3SwapCallback(int256 a0, int256 a1, bytes calldata data) external {
        address payer = abi.decode(data, (address));
        MockV3Pool p = MockV3Pool(msg.sender);
        if (a0 > 0) IERC20(p.token0()).transferFrom(payer, msg.sender, uint256(a0));
        if (a1 > 0) IERC20(p.token1()).transferFrom(payer, msg.sender, uint256(a1));
    }
}
