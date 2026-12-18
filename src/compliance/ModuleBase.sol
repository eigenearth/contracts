// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

/// @notice Read the token a T-REX ModularCompliance is bound to.
interface IModularComplianceView {
    function getTokenBound() external view returns (address);
}

/// @title ModuleBase
/// @notice Shared plumbing for EigenGold's T-REX (ERC-3643) compliance modules,
/// matching T-REX 4.1.6's IModule ABI so they plug into any token's
/// ModularCompliance with `addModule` and come out with `removeModule`.
abstract contract ModuleBase is AccessControl {
    mapping(address compliance => bool) private _bound;

    event ComplianceBound(address indexed compliance);
    event ComplianceUnbound(address indexed compliance);

    error OnlyCompliance();
    error AlreadyBound(address compliance);
    error NotBound(address compliance);

    constructor(address admin) {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
    }

    modifier onlyBoundCompliance() {
        if (!_bound[msg.sender]) revert NotBound(msg.sender);
        _;
    }

    /// @dev Called by the compliance contract itself from `addModule`.
    function bindCompliance(address compliance) external {
        if (msg.sender != compliance) revert OnlyCompliance();
        if (_bound[compliance]) revert AlreadyBound(compliance);
        _bound[compliance] = true;
        emit ComplianceBound(compliance);
    }

    /// @dev Called by the compliance contract itself from `removeModule`.
    function unbindCompliance(address compliance) external {
        if (msg.sender != compliance) revert OnlyCompliance();
        if (!_bound[compliance]) revert NotBound(compliance);
        _bound[compliance] = false;
        emit ComplianceUnbound(compliance);
    }

    function isComplianceBound(address compliance) external view returns (bool) {
        return _bound[compliance];
    }

    function canComplianceBind(address) external pure returns (bool) {
        return true;
    }

    function isPlugAndPlay() external pure returns (bool) {
        return true;
    }

    function moduleMintAction(address, uint256) external virtual onlyBoundCompliance {}

    function moduleBurnAction(address, uint256) external virtual onlyBoundCompliance {}
}
