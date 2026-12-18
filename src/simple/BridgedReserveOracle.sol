// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {IReserveOracle} from "./ISimpleToken.sol";

/// @dev The parts of TokenBridge this oracle reads.
interface IBridgeFlows {
    struct Asset {
        address token;
        bool enabled;
        uint256 dailyMintLimit;
        uint256 largeTransferThreshold;
        uint256 mintedDay;
        uint256 mintedToday;
        uint256 sentOut;
        uint256 receivedIn;
    }

    function assetOf(address token) external view returns (bytes32);
    function getAsset(bytes32 assetId) external view returns (Asset memory);
}

/// @title BridgedReserveOracle
/// @notice EEAU's reserve on one chain, counting the bridge (D12, D24; 3 December 2026).
///
/// EEAU may be minted only within the vault-signed reserve (`EigenToken.reserveOracle`). With the
/// burn-and-mint bridge, EEAU moves between Base and Arbitrum without metal moving: a mint on the
/// destination raised supply with no new metal there, so the plain VaultLedger check refused every
/// bridged EEAU (the relay would refund each one). This oracle sits between the token and the
/// VaultLedger and reports, for this chain,
///
///     reserve = local vault reserve + bridge.receivedIn - bridge.sentOut     (never below zero)
///
/// so the token's rule `supply <= reserve` becomes `local supply - net bridged in <= local metal`:
/// the metal on a chain backs the tokens it issued, wherever they now are. Across both chains the
/// sum is unchanged (total EEAU <= total vault metal), issuance mints (the facility, the vault
/// ledger, rolls) stay fully checked on every chain, and a bridge mint passes exactly when it is
/// matched by the bridge's own record. TokenBridge is unchanged: it already updates `receivedIn`
/// before it mints and `sentOut` before it burns.
///
/// Trust: a bridge mint is still the operator's claim that a burn happened on the other chain.
/// This oracle does not (cannot) see the other chain; the controls on that claim stay where they
/// are (KMS custody, the daily limit, the large-transfer approver, and the reconciliation of
/// Σ sentOut against Σ receivedIn across chains).
///
/// Freshness: the local attestation's `updatedAt` is passed through, so a stale vault attestation
/// still stops issuance. On a chain with no local metal (the local reserve is zero, e.g. Arbitrum),
/// the figure is the bridge's own state, which is current by construction, so `updatedAt` is now.
contract BridgedReserveOracle is IReserveOracle {
    /// @notice The local reserve (the VaultLedger), or address(0) on a chain with no vault.
    IReserveOracle public immutable local;
    /// @notice The bridge whose flows count.
    IBridgeFlows public immutable bridge;

    error ZeroAddress();

    constructor(IReserveOracle local_, IBridgeFlows bridge_) {
        if (address(bridge_) == address(0)) revert ZeroAddress();
        local = local_;
        bridge = bridge_;
    }

    /// @inheritdoc IReserveOracle
    function reserveOf(address token) external view returns (uint256 amount, uint64 updatedAt) {
        uint256 localAmount;
        if (address(local) != address(0)) (localAmount, updatedAt) = local.reserveOf(token);
        if (localAmount == 0) updatedAt = uint64(block.timestamp);
        uint256 inFlow;
        uint256 outFlow;
        bytes32 id = bridge.assetOf(token);
        if (id != bytes32(0)) {
            IBridgeFlows.Asset memory a = bridge.getAsset(id);
            (inFlow, outFlow) = (a.receivedIn, a.sentOut);
        }
        uint256 plus = localAmount + inFlow;
        amount = plus > outFlow ? plus - outFlow : 0;
    }
}
