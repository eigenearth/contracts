// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {ModuleBase} from "./ModuleBase.sol";
import {SanctionsGate} from "./SanctionsGate.sol";

/// @title SanctionsModule
/// @notice T-REX compliance module: refuses any mint or transfer where the
/// sender or recipient is sanctioned according to the SanctionsGate. Providers
/// change in the gate; the gate itself can be swapped here by the admin.
contract SanctionsModule is ModuleBase {
    SanctionsGate public gate;

    event GateSet(address indexed gate);

    constructor(address admin, address gate_) ModuleBase(admin) {
        gate = SanctionsGate(gate_);
        emit GateSet(gate_);
    }

    function setGate(address gate_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        gate = SanctionsGate(gate_);
        emit GateSet(gate_);
    }

    function moduleCheck(address from, address to, uint256, address) external view returns (bool) {
        if (from != address(0) && gate.isSanctioned(from)) return false;
        if (gate.isSanctioned(to)) return false;
        return true;
    }

    function moduleTransferAction(address, address, uint256) external onlyBoundCompliance {}

    function name() external pure returns (string memory) {
        return "EigenGoldSanctionsModule";
    }
}
