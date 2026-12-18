# The Registry suite

### DRAFT FOR DISCUSSION ONLY

**Version:** 0.1 · 21 November 2026. The contracts behind EigenGold Notes (D28), the [plan](../../../docs/GOLD_NOTES_PLAN.md) §7, and the [Note Trust Deed](../../../NOTES_DEED_POLL.md) (Schedule 3 maps its clauses to these functions). **Sepolia and the local test network only**, until the owner has reviewed the contracts.

## What each contract does

| Contract | Role |
|---|---|
| `Registry` | The register: series (from Series Supplements), accounts (commitments, not personal data), holdings with record-block checkpoints, locks, registered transfers, reconciliation of external subregisters, and a per-series `tradingUnit` (D30: 1/1000 oz for Vault Notes) so CHESS and CDS positions move only in whole units. Conclusive under the Note Trust Deed |
| `NoteForms` | The **form address**: holds the token form's backing for every TwoForm series; token ⇄ Note conversions 1:1 with no fee; wind-down self-conversion; `syncRoll` and `syncDistribution` after a D24 roll or a settlement |
| `CorporateActions` | Conversions (the roll), distributions in kind, splits, consolidations, redemptions, with cumulative rounding so totals are exact; cash entitlements by Merkle root and paying-agent confirmations |
| `NoteSettlement` | Delivery against payment: fiat confirmed by k distinct confirmers (default 2), or stablecoin atomically; locks expire |
| `CustodyAttestor` | For receipts over assets held off-chain: k-of-m signed custody statements cap supply; stale means zero |
| `Rectifications` | Corrections: one rectifier proposes, a different one approves within 7 days |
| `RegisterRecords` | The programme record: the Note Trust Deed, supplemental deeds, notices and quarterly reconciliations (hash + IPFS CID); daily snapshot roots |
| `RegistryTypes` | Shared types |

## Three kinds of series

- **Native** (shares, Conventional Notes, units): the Registry entry is the security. Issued and cancelled by the Issuer.
- **TwoForm** (Vault Notes; vintage Notes withdrawn by the owner on 29 November 2026, though the code still supports them): the same series also exists as a token. Issued and cancelled only by `NoteForms`, which takes in or releases the tokens in the same transaction.
- **Custodied** (receipts over shares in a CHESS HIN, bonds in an ICSD): capped by the custodian's signed statements.

## Invariants (tested)

1. For each series, holdings add up to supply (invariant test, 128,000 random calls).
2. For each TwoForm series, tokens at the form address equal the Notes on the Registry after every conversion (invariant test). When something else moves them (a roll, recovery tokens, stray tokens), conversions stop until the matching corporate action restores it exactly.
3. Conversions never mint or burn the token: one cap covers both forms (invariant test).
4. After a D24 roll, each Note holder holds what a token holder of the same size holds, within one base unit (`NoteRoll.t.sol`, on the real CommodityDeliveryService and VaultLedger).
5. No movement without an authorised actor and a reason code; locked ≤ balance.
6. The only strings in the Registry's ABI are Series Supplement CIDs, the opt-in legal name and two standard constants (`RegistryCore.t.sol` reads the compiled ABI).
7. With the Registrar removed (wind-down), a holder with a fallback wallet can still convert, and no one else can.

## Size

The Registry is compiled with one optimizer run (`compilation_restrictions` in `foundry.toml`) to stay under the 24,576-byte limit; it is 23,947 bytes. Rectification, documents and snapshots were moved to their own modules for the same reason. Holder counts and stored legal names were removed: the indexer counts holders, and a chosen name is published in the `Named` event.

## Tests

```bash
forge test --match-path "test/registry/*"
```

- `RegistryCore.t.sol`: accounts and privacy; the Registrar, participant and self-signed controllers; the minimum holding (D28); eligibility; transmission; record dates; fiat and stablecoin DvP; rectification; CHESS-style reconciliation breaks; whole trading units into and out of CHESS and CDS (D30); the Trustee replacing the Registrar; programme records.
- `NoteForms.t.sol`: Gold Notes 2028 and Vault Notes against EigenToken. Covers primary issue in Note form, deposit tickets, the fallback wallet and wallet consent, blocked wallets, stray and recovery tokens, wind-down, rectification limits, and a 1:1 fuzz test.
- `NoteRoll.t.sol`: Gold Notes rolling with the tokens under the real D24 roll.
- `UseCases.t.sol`:
  - U4: shares in a fictional company (split, consolidation, dividend by record block, buy-back);
  - U5: receipts over custodied shares (2-of-3 statements, stale fails closed);
  - U6: a 3-year US$ Conventional Note (coupons, redemption at maturity).
- `NoteForms.invariant.t.sol`.

## Deploy (local fork or Sepolia only)

```bash
PRIVATE_KEY=... forge script script/DeployRegistry.s.sol --rpc-url http://127.0.0.1:8546 --broadcast
```

The script refuses mainnet chain IDs. It writes `deployments/<chainid>-registry.json`.

## Not built yet

- The ERC-20 wallet facade for Native series (D28 item 8, to discuss).
- CHESS messaging.
- The Registrar service off-chain (eigengold_server): the registration vault, statements and the verifier, ISO 20022.
- An external audit.
