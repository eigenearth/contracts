// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

/// @title ITransferCompliance
/// @notice The one external contract an {EigenToken} consults on every transfer, mint and
/// forced transfer. It answers sanctions, the compliance blocklist and the Travel Rule.
/// @dev Every function reverts with the compliance contract's own custom error when the
/// movement is not allowed; the token bubbles that error up unchanged. A call that reverts
/// with no data (out of gas, missing code) is treated by the token as a failure and the
/// movement is refused ("fail closed").
interface ITransferCompliance {
    /// @notice Check a holder-initiated transfer and consume any Travel Rule record it needs.
    /// @dev Called by the token itself (`msg.sender` is the token), after the token's own
    /// checks and balance updates, inside the token's reentrancy lock. Reverts if refused.
    /// @param from The sender.
    /// @param to The recipient.
    /// @param amount The amount, in token units.
    function checkTransfer(address from, address to, uint256 amount) external;

    /// @notice Check the recipient of a mint or a forced transfer (sanctions and blocklist only).
    /// @dev View-only. Reverts if refused. The Travel Rule does not apply: the issuer is the
    /// originator of a mint, and a forced transfer is an enforcement action with its own case file.
    /// @param to The recipient.
    function checkRecipient(address to) external view;

    /// @notice Non-reverting preview for wallets and user interfaces.
    /// @param token The token asking.
    /// @param from The sender.
    /// @param to The recipient.
    /// @param amount The amount, in token units.
    /// @return allowed True if `checkTransfer` would pass right now.
    function canTransfer(address token, address from, address to, uint256 amount)
        external
        view
        returns (bool allowed);
}

/// @title IReserveOracle
/// @notice Attested backing for a fully backed token (EEAU: fine ounces of allocated gold in
/// the vault, from the vault's bar list), expressed in the token's own units.
/// @dev Pattern: crypto-deposit ReserveOracleUpgradeable / BackingRegistryUpgradeable
///. The attestation process (vault statement, bar-list hash, signer) lives in
/// the oracle; the token only reads the latest figure and its time.
interface IReserveOracle {
    /// @notice The attested reserve backing `token`.
    /// @param token The token whose backing is asked for.
    /// @return amount The attested holdings, in `token` units.
    /// @return updatedAt When the attestation was made (unix seconds).
    function reserveOf(address token) external view returns (uint256 amount, uint64 updatedAt);
}

/// @title ISanctionsOracle
/// @notice The Chainalysis on-chain sanctions oracle interface. EigenGold's own SanctionsGate
/// exposes the same function, so either can be plugged in.
interface ISanctionsOracle {
    /// @notice True if `addr` is sanctioned.
    /// @param addr The address checked.
    /// @return True if sanctioned.
    function isSanctioned(address addr) external view returns (bool);
}
