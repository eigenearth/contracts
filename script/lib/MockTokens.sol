// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @notice TEST NETWORKS ONLY. Stand-ins for the stablecoins and gold token the
/// investor flow (docs/INVEST_FLOW.md) uses, with an open `mint` so anyone can
/// fund a test wallet (a faucet). Each name says "Mock" so they can never be
/// mistaken for the real tokens. Decimals match the real tokens: USDC 6,
/// USDT 6, XAUT 6 (Tether Gold, one token = one troy fine ounce).
abstract contract MockFaucetToken is ERC20 {
    uint8 private immutable _dec;

    constructor(string memory name_, string memory symbol_, uint8 decimals_) ERC20(name_, symbol_) {
        _dec = decimals_;
    }

    function decimals() public view override returns (uint8) {
        return _dec;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

contract MockUSDC is MockFaucetToken {
    constructor() MockFaucetToken("Mock USD Coin (test only)", "mUSDC", 6) {}
}

contract MockUSDT is MockFaucetToken {
    constructor() MockFaucetToken("Mock Tether USD (test only)", "mUSDT", 6) {}
}

/// @notice One whole token = one troy fine ounce, like XAUT.
contract MockGoldXAUT is MockFaucetToken {
    constructor() MockFaucetToken("Mock Tether Gold (test only)", "mXAUT", 6) {}
}

/// @notice A vintage token's stand-in (EEAU2027 …: gold due by 30 June of the year), 18 decimals as the real
/// EigenToken. LOCAL ONLY: the investor app shows a holding of it; it is not the real vintage contract.
contract MockVintage is MockFaucetToken {
    constructor(string memory series) MockFaucetToken(string.concat("Mock ", series, " (test only)"), string.concat("m", series), 18) {}
}
