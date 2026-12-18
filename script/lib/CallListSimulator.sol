// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

/// @title CallListSimulator: runs a list of calls in order, for an eth_call simulation only
/// @notice scripts/safe_exec.sh call-list puts this runtime code at the Safe's address in an eth_call state override
/// (never on chain), so each call runs with msg.sender = the Safe and sees the effects of the calls before it, as the
/// one-by-one Safe transactions will. It never reverts: it returns how many calls succeeded and, if one failed, its
/// revert data. Its runtime bytecode is embedded in scripts/safe_exec.sh (SIM_CODE); scripts/safe_exec_fork_test.sh
/// checks the two are the same.
contract CallListSimulator {
    function simulate(address[] calldata targets, bytes[] calldata payloads)
        external
        returns (uint256 succeeded, bytes memory reason)
    {
        for (uint256 i; i < targets.length; ++i) {
            (bool ok, bytes memory r) = targets[i].call(payloads[i]);
            if (!ok) return (i, r);
        }
        return (targets.length, "");
    }
}
