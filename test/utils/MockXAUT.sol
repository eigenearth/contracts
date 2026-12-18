// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @notice Stand-in for Tether Gold (XAUT): 6 decimals, one token = one troy fine ounce.
contract MockXAUT is ERC20 {
    constructor() ERC20("Mock Tether Gold", "XAUT") {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/// @notice Charges 1% on transfer, to prove the facility rejects such tokens.
contract FeeOnTransferXAUT is MockXAUT {
    function _update(address from, address to, uint256 value) internal override {
        if (from != address(0) && to != address(0)) {
            uint256 fee = value / 100;
            super._update(from, address(0xdead), fee);
            value -= fee;
        }
        super._update(from, to, value);
    }
}

/// @notice Stand-in for Paxos Gold (PAXG): 18 decimals, one token = one troy fine ounce.
contract MockPAXG is ERC20 {
    constructor() ERC20("Mock Paxos Gold", "PAXG") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/// @notice Stand-in for a 6-decimal US$ stablecoin (USDT/USDC).
contract MockStable is ERC20 {
    constructor() ERC20("Mock USD Stablecoin", "USDT") {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/// @notice Chainlink-style feed with a settable answer and timestamp (8 decimals).
contract MockPriceFeed {
    int256 public answer;
    uint256 public updatedAt;

    function set(int256 answer_) external {
        answer = answer_;
        updatedAt = block.timestamp;
    }

    function decimals() external pure returns (uint8) {
        return 8;
    }

    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80) {
        return (1, answer, updatedAt, updatedAt, 1);
    }
}
