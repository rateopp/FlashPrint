# FlashPrint

FlashPrint is a Clarity smart contract deployed on the Stacks blockchain that analyzes flash-loan usage legitimacy, execution patterns, and protocol-interaction intent signals. It provides a composable on-chain framework for registering lending protocols, tracking borrower behavior across a sliding analysis window, computing a weighted intent score for every loan, and surfacing risk classifications that downstream contracts or off-chain systems can consume.

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
  - [Risk Scoring Model](#risk-scoring-model)
  - [Analysis Window](#analysis-window)
  - [Roles](#roles)
- [Constants and Thresholds](#constants-and-thresholds)
- [Contract Functions](#contract-functions)
  - [Admin Functions](#admin-functions)
  - [Protocol Management](#protocol-management)
  - [Borrower Management](#borrower-management)
  - [Flash Loan Lifecycle](#flash-loan-lifecycle)
  - [Flagging System](#flagging-system)
  - [Read-Only and Analysis Functions](#read-only-and-analysis-functions)
- [Error Codes](#error-codes)
- [Data Structures](#data-structures)
- [Installation](#installation)
- [Testing](#testing)
- [Deployment](#deployment)
- [Security Considerations](#security-considerations)
- [License](#license)

---

## Overview

Flash loans are uncollateralized, single-transaction borrows that must be repaid before the transaction concludes. While legitimate uses exist (arbitrage, collateral swaps, self-liquidation), they are also a common attack vector. FlashPrint records and scores every loan against five observable behavioral signals:

1. Repayment speed relative to the block the loan was initiated.
2. Number of distinct protocols touched during the loan.
3. Frequency of loans within a rolling time window.
4. Loan amount as a percentage of the lending pool.
5. Borrower's cumulative repayment violations and prior flags.

The resulting intent score (0 to 100) is stored permanently with the loan record and used to classify outcomes as `repaid`, `review`, or `suspicious`.

---

## Features

- **Protocol Registry** — Whitelist lending protocols with a pool-size and a risk tier (low / medium / high).
- **Borrower Profiles** — Automatically created on first interaction; track volume, violations, flag counts, and composite risk score.
- **Rolling Analysis Window** — Loan frequency is measured over a configurable block window (~1 day at 10-minute Stacks block times).
- **Weighted Intent Scoring** — Five independently tunable signal weights combine into a single 0-100 score.
- **Loan Lifecycle Management** — Initiate, interact, repay, or default; each transition updates on-chain state atomically.
- **Protocol Interaction Logging** — Every distinct protocol touched during a loan is recorded with block-level timestamps.
- **Flagging System** — Analysts and the owner can flag completed loan records and decrement trust without blacklisting.
- **Blacklisting** — Borrowers confirmed as bad actors can be barred from initiating new loans.
- **Simulation Endpoint** — Query an estimated intent score for a hypothetical borrower/protocol/amount combination without creating a loan.
- **Pause Circuit Breaker** — Owner can halt all state-mutating operations instantly.
- **Analyst Role** — Delegated accounts can register protocols, flag loans, record defaults, and blacklist borrowers without full owner privileges.

---

## Architecture

### Risk Scoring Model

Each of the five signal components contributes an equal maximum weight of 20 points, for a combined ceiling of 100. Scores are computed at repayment time using the state accumulated during the loan's lifetime.

| Signal | Weight | Description |
|---|---|---|
| Repayment Speed | 20 | Penalty grows linearly with blocks elapsed since initiation. Flash loans ideally repay in the same or next block. |
| Protocol Spread | 20 | Scaled by how many of the maximum allowed protocols were touched. More hops indicate greater manipulation surface. |
| Loan Frequency | 20 | Number of loans taken within the current analysis window compared to the per-window cap. |
| Amount Ratio | 20 | Loan amount as a fraction of the pool. Amounts at or above 80% of the pool receive full weight. |
| Caller History | 20 | Weighted sum of past repayment violations (8 points each) and prior flag events (4 points each), clamped at 100 before weighting. |

**Outcome labels:**

| Score Range | Label |
|---|---|
| 0 - 24 | `benign` (returned by `classify-score`) |
| 25 - 49 | `low-risk` |
| 50 - 74 | `medium-risk` / loan outcome `review` |
| 75 - 100 | `high-risk` / loan outcome `suspicious` |

Defaulted loans always receive the maximum score of 100 and the outcome `defaulted`.

### Analysis Window

The window is `ANALYSIS-WINDOW-BLOCKS` (144 blocks, approximately 24 hours). When a borrower initiates a loan, the contract checks whether the window has expired since its start block. If it has, the frequency counter resets to zero before incrementing. This prevents stale historical volume from permanently penalizing legitimate high-frequency borrowers while still catching burst abuse patterns.

### Roles

| Role | Capabilities |
|---|---|
| Contract Owner | All operations including pause/unpause, analyst management, unblacklist, unflag |
| Analyst | Register/update protocols, flag loans, record defaults, blacklist borrowers |
| Borrower | Initiate loans, record protocol interactions, repay loans |

---

## Constants and Thresholds

| Constant | Value | Meaning |
|---|---|---|
| `SCORE-LOW-RISK` | 25 | Lower boundary of the low-risk tier |
| `SCORE-MED-RISK` | 50 | Lower boundary of the medium-risk tier |
| `SCORE-HIGH-RISK` | 75 | Lower boundary of the high-risk tier |
| `SCORE-MAX` | 100 | Absolute ceiling for any intent score |
| `MAX-LOANS-PER-WINDOW` | 10 | Maximum loans per borrower within one analysis window |
| `ANALYSIS-WINDOW-BLOCKS` | 144 | Number of blocks constituting one analysis window |
| `MAX-PROTOCOLS-PER-LOAN` | 8 | Maximum distinct protocol interactions tracked per loan |
| `MAX-REPAY-DELAY-BLOCKS` | 1 | Blocks after initiation before maximum repayment-speed penalty applies |
| `SUSPICIOUS-AMOUNT-RATIO` | 80 | Percentage of pool size at which the amount-ratio score is maximized |

---

## Contract Functions

### Admin Functions

#### `set-paused`

```
(set-paused (state bool)) -> (response bool uint)
```

Pauses or unpauses all state-mutating public functions. When paused, any call to `initiate-flash-loan`, `record-protocol-interaction`, `repay-flash-loan`, `register-protocol`, or related functions returns `ERR-UNAUTHORIZED`.

- **Caller:** Contract owner only.
- **Parameters:**
  - `state` — `true` to pause, `false` to unpause.

---

#### `add-analyst`

```
(add-analyst (analyst principal)) -> (response bool uint)
```

Grants the analyst role to a principal. Analysts can register protocols, update pool sizes, deactivate protocols, blacklist borrowers, record defaults, and flag loans.

- **Caller:** Contract owner only.
- **Parameters:**
  - `analyst` — Principal to promote.

---

#### `remove-analyst`

```
(remove-analyst (analyst principal)) -> (response bool uint)
```

Revokes the analyst role from a principal.

- **Caller:** Contract owner only.
- **Parameters:**
  - `analyst` — Principal to demote.

---

### Protocol Management

#### `register-protocol`

```
(register-protocol
  (protocol-id principal)
  (name        (string-ascii 64))
  (pool-size   uint)
  (risk-tier   uint)) -> (response bool uint)
```

Adds a new lending protocol to the registry. The protocol must not already be registered. `pool-size` is used as the denominator when computing the amount-ratio score component.

- **Caller:** Owner or analyst.
- **Parameters:**
  - `protocol-id` — The principal address identifying the protocol.
  - `name` — Human-readable label (up to 64 ASCII characters).
  - `pool-size` — Current liquidity available for flash loans (in micro-units).
  - `risk-tier` — `u1` (low), `u2` (medium), or `u3` (high).
- **Errors:** `ERR-ALREADY-REGISTERED`, `ERR-INVALID-PROTOCOL` (bad tier or zero pool size), `ERR-INVALID-AMOUNT`.

---

#### `update-protocol-pool-size`

```
(update-protocol-pool-size
  (protocol-id  principal)
  (new-pool-size uint)) -> (response bool uint)
```

Updates the pool size of a registered protocol. Should be called whenever liquidity changes to keep amount-ratio scoring accurate.

- **Caller:** Owner or analyst.
- **Parameters:**
  - `protocol-id` — Registered protocol principal.
  - `new-pool-size` — Replacement pool size (must be greater than zero).
- **Errors:** `ERR-NOT-REGISTERED`, `ERR-INVALID-AMOUNT`.

---

#### `deactivate-protocol`

```
(deactivate-protocol (protocol-id principal)) -> (response bool uint)
```

Marks a registered protocol as inactive, preventing new loans from being initiated against it. Historical records are preserved.

- **Caller:** Owner or analyst.
- **Parameters:**
  - `protocol-id` — Registered protocol principal.
- **Errors:** `ERR-NOT-REGISTERED`.

---

### Borrower Management

#### `blacklist-borrower`

```
(blacklist-borrower (borrower principal)) -> (response bool uint)
```

Permanently bars a borrower from initiating new flash loans. The borrower profile must already exist (i.e., the borrower must have previously interacted with the contract).

- **Caller:** Owner or analyst.
- **Parameters:**
  - `borrower` — Principal to blacklist.
- **Errors:** `ERR-NOT-REGISTERED`, `ERR-UNAUTHORIZED`.

---

#### `unblacklist-borrower`

```
(unblacklist-borrower (borrower principal)) -> (response bool uint)
```

Removes the blacklist flag from a borrower, restoring their ability to initiate loans.

- **Caller:** Contract owner only.
- **Parameters:**
  - `borrower` — Principal to unblacklist.
- **Errors:** `ERR-NOT-REGISTERED`, `ERR-NOT-OWNER`.

---

### Flash Loan Lifecycle

#### `initiate-flash-loan`

```
(initiate-flash-loan
  (protocol-id principal)
  (amount      uint)) -> (response uint uint)
```

Opens a new flash loan against a registered, active protocol. Returns the assigned `loan-id` on success.

Preconditions checked in order:
1. Contract is not paused.
2. Protocol is registered and active.
3. Amount is greater than zero and does not exceed the protocol's pool size.
4. Borrower is not blacklisted.
5. Borrower has no currently active loan.
6. Borrower has not exceeded `MAX-LOANS-PER-WINDOW` within the current analysis window.

Side effects:
- Creates or verifies the borrower's profile.
- Writes an `active-loans` entry for the borrower.
- Increments the protocol's `total-loans` and `total-volume`.
- Increments global loan and volume counters.
- Updates the borrower's rolling window statistics.

- **Caller:** Any principal (the caller becomes the borrower).
- **Parameters:**
  - `protocol-id` — The lending protocol to borrow from.
  - `amount` — Amount to borrow (in micro-units).
- **Errors:** `ERR-NOT-REGISTERED`, `ERR-INVALID-PROTOCOL`, `ERR-INVALID-AMOUNT`, `ERR-BLACKLISTED`, `ERR-LOAN-ACTIVE`, `ERR-PATTERN-THRESHOLD`.

---

#### `record-protocol-interaction`

```
(record-protocol-interaction (interacted-protocol principal)) -> (response bool uint)
```

Records that the active borrower touched a specific protocol during their open loan. Must be called while a loan is active and before repayment. Each unique protocol is counted once toward `protocols-touched` (capped at `MAX-PROTOCOLS-PER-LOAN`). Repeated interactions with the same protocol update the interaction count and timestamp only.

- **Caller:** The borrower (tx-sender must have an active loan).
- **Parameters:**
  - `interacted-protocol` — The principal of the protocol that was touched.
- **Errors:** `ERR-NO-ACTIVE-LOAN`.

---

#### `repay-flash-loan`

```
(repay-flash-loan) -> (response {loan-id: uint, intent-score: uint, outcome: (string-ascii 16)} uint)
```

Closes the caller's active loan, computes the final intent score, writes the loan record, and updates the borrower's risk profile. Returns the `loan-id`, the computed `intent-score`, and a string `outcome` (`"repaid"`, `"review"`, or `"suspicious"`).

Intent score inputs collected at call time:
- `initiated-block` and current block height (repayment speed).
- `protocols-touched` accumulated via `record-protocol-interaction`.
- Current window loan count for the borrower.
- Loan `amount` and protocol `pool-size` (amount ratio).
- Borrower's `repay-violations` and `flagged-count` (caller history).

- **Caller:** The borrower (tx-sender must have an active loan).
- **Errors:** `ERR-NO-ACTIVE-LOAN`, `ERR-NOT-REGISTERED`.

---

#### `record-default`

```
(record-default (borrower principal)) -> (response uint uint)
```

Administratively closes an overdue loan as a default. The loan is archived with `intent-score` set to `SCORE-MAX` (100) and `outcome` set to `"defaulted"`. The borrower's `repay-violations` counter is incremented by one and their `risk-score` is set to 100.

- **Caller:** Owner or analyst.
- **Parameters:**
  - `borrower` — The principal whose active loan should be defaulted.
- **Errors:** `ERR-NO-ACTIVE-LOAN`, `ERR-NOT-REGISTERED`, `ERR-LOAN-NOT-REPAID`, `ERR-UNAUTHORIZED`.

---

### Flagging System

#### `flag-loan`

```
(flag-loan (loan-id uint) (reason (string-ascii 128))) -> (response bool uint)
```

Attaches a flag to a completed loan record. The flag stores the caller's identity, the current block, and a free-text reason. The borrower's `flagged-count` is incremented, which will increase their `score-caller-history` component on future loans.

- **Caller:** Owner or analyst.
- **Parameters:**
  - `loan-id` — ID of a finalized loan record (must exist in `loan-records`).
  - `reason` — Up to 128 ASCII characters describing the basis for the flag.
- **Errors:** `ERR-NO-ACTIVE-LOAN` (loan record not found), `ERR-ALREADY-FLAGGED`, `ERR-UNAUTHORIZED`.

---

#### `unflag-loan`

```
(unflag-loan (loan-id uint)) -> (response bool uint)
```

Removes the flag from a previously flagged loan record. Does not decrement the borrower's `flagged-count`.

- **Caller:** Contract owner only.
- **Parameters:**
  - `loan-id` — ID of a flagged loan.
- **Errors:** `ERR-NOT-FLAGGED`, `ERR-NOT-OWNER`.

---

### Read-Only and Analysis Functions

#### `get-borrower-profile`

```
(get-borrower-profile (borrower principal))
  -> (optional {total-loans, total-volume, repay-violations, flagged-count,
                risk-score, first-seen-block, last-seen-block, is-blacklisted})
```

Returns the full borrower profile, or `none` if the borrower has never interacted with the contract.

---

#### `get-active-loan`

```
(get-active-loan (borrower principal))
  -> (optional {loan-id, protocol-id, amount, initiated-block,
                repaid, protocols-touched, intent-score})
```

Returns the current in-flight loan for a borrower, or `none` if no loan is active.

---

#### `get-loan-record`

```
(get-loan-record (loan-id uint))
  -> (optional {borrower, protocol-id, amount, initiated-block, repaid-block,
                protocols-touched, intent-score, outcome})
```

Returns the archived record for a finalized loan.

---

#### `get-protocol`

```
(get-protocol (protocol-id principal))
  -> (optional {name, pool-size, total-loans, total-volume,
                registered-at, is-active, risk-tier})
```

Returns the registration record for a lending protocol.

---

#### `get-borrower-window-stats`

```
(get-borrower-window-stats (borrower principal))
  -> (optional {window-start, loan-count, volume})
```

Returns raw rolling-window statistics for a borrower. Note that `loan-count` may reflect a stale window; use `simulate-intent-score` for a window-corrected frequency estimate.

---

#### `get-flagged-loan`

```
(get-flagged-loan (loan-id uint))
  -> (optional {flagged-by, flagged-block, reason})
```

Returns flag metadata for a loan, or `none` if not flagged.

---

#### `is-loan-flagged`

```
(is-loan-flagged (loan-id uint)) -> bool
```

Returns `true` if the specified loan has been flagged.

---

#### `get-interaction`

```
(get-interaction (loan-id uint) (protocol-id principal))
  -> (optional {interaction-count, first-block, last-block})
```

Returns interaction detail for a specific protocol touched during a specific loan.

---

#### `get-global-stats`

```
(get-global-stats)
  -> {total-loans, total-volume, next-loan-id, paused, current-block}
```

Returns aggregate counters across all loans and protocols, the next loan ID that will be assigned, the current pause state, and the current block height.

---

#### `simulate-intent-score`

```
(simulate-intent-score
  (borrower    principal)
  (protocol-id principal)
  (amount      uint))
  -> {estimated-score: uint, borrower-known: bool, protocol-known: bool, is-blacklisted: bool}
```

Computes a hypothetical intent score for a borrower/protocol/amount combination without writing any state. Useful for pre-flight risk checks or off-chain dashboard integrations. The repayment-speed component is zeroed (assumed instant repay) and `protocols-touched` is set to zero, so the result represents a lower-bound score under ideal execution conditions.

---

#### `classify-score`

```
(classify-score (score uint)) -> (string-ascii 11)
```

Converts a numeric intent score to a human-readable tier label:

| Input Range | Return Value |
|---|---|
| > 100 | `"invalid"` |
| 75 - 100 | `"high-risk"` |
| 50 - 74 | `"medium-risk"` |
| 25 - 49 | `"low-risk"` |
| 0 - 24 | `"benign"` |

---

#### `is-blacklisted`

```
(is-blacklisted (borrower principal)) -> bool
```

Returns `true` if the borrower has been blacklisted. Returns `false` if the borrower is not blacklisted or has no profile.

---

#### `is-approved-analyst`

```
(is-approved-analyst (who principal)) -> bool
```

Returns `true` if the given principal holds the analyst role.

---

## Error Codes

| Constant | Code | Trigger Condition |
|---|---|---|
| `ERR-NOT-OWNER` | u100 | Caller is not the contract owner |
| `ERR-ALREADY-REGISTERED` | u101 | Protocol already exists in the registry |
| `ERR-NOT-REGISTERED` | u102 | Protocol or borrower not found |
| `ERR-INVALID-AMOUNT` | u103 | Amount is zero or exceeds pool size |
| `ERR-LOAN-ACTIVE` | u104 | Borrower already has an open loan |
| `ERR-NO-ACTIVE-LOAN` | u105 | No open loan found for the borrower |
| `ERR-LOAN-NOT-REPAID` | u106 | Loan is already marked repaid |
| `ERR-BLACKLISTED` | u107 | Borrower is blacklisted |
| `ERR-PATTERN-THRESHOLD` | u108 | Borrower exceeded the per-window loan limit |
| `ERR-INVALID-PROTOCOL` | u109 | Protocol is inactive or risk-tier is out of range |
| `ERR-UNAUTHORIZED` | u110 | Contract is paused or caller lacks required role |
| `ERR-INVALID-SCORE` | u111 | Reserved for future score validation use |
| `ERR-WINDOW-TOO-SHORT` | u112 | Reserved for future window configuration use |
| `ERR-ALREADY-FLAGGED` | u113 | Loan has already been flagged |
| `ERR-NOT-FLAGGED` | u114 | Loan is not currently flagged |

---

## Data Structures

### `registered-protocols`

Key: `{ protocol-id: principal }`

| Field | Type | Description |
|---|---|---|
| `name` | `(string-ascii 64)` | Protocol display name |
| `pool-size` | `uint` | Available liquidity for scoring purposes |
| `total-loans` | `uint` | All-time loan count through this protocol |
| `total-volume` | `uint` | All-time volume through this protocol |
| `registered-at` | `uint` | Block height of registration |
| `is-active` | `bool` | Whether new loans can be initiated |
| `risk-tier` | `uint` | 1=low, 2=medium, 3=high |

### `borrower-profiles`

Key: `{ borrower: principal }`

| Field | Type | Description |
|---|---|---|
| `total-loans` | `uint` | Lifetime loan count |
| `total-volume` | `uint` | Lifetime borrow volume |
| `repay-violations` | `uint` | Number of defaults |
| `flagged-count` | `uint` | Number of times loans were flagged |
| `risk-score` | `uint` | Most recent computed intent score |
| `first-seen-block` | `uint` | Block of first interaction |
| `last-seen-block` | `uint` | Block of most recent interaction |
| `is-blacklisted` | `bool` | Whether the borrower is barred |

### `active-loans`

Key: `{ borrower: principal }`

| Field | Type | Description |
|---|---|---|
| `loan-id` | `uint` | Assigned loan identifier |
| `protocol-id` | `principal` | Lending protocol |
| `amount` | `uint` | Borrowed amount |
| `initiated-block` | `uint` | Block when the loan was opened |
| `repaid` | `bool` | Always `false` while active |
| `protocols-touched` | `uint` | Distinct protocol interactions so far |
| `intent-score` | `uint` | Placeholder; final score written at repayment |

### `loan-records`

Key: `{ loan-id: uint }`

| Field | Type | Description |
|---|---|---|
| `borrower` | `principal` | Borrower address |
| `protocol-id` | `principal` | Source protocol |
| `amount` | `uint` | Borrowed amount |
| `initiated-block` | `uint` | Block at initiation |
| `repaid-block` | `uint` | Block at repayment (0 if defaulted) |
| `protocols-touched` | `uint` | Final protocol interaction count |
| `intent-score` | `uint` | Final computed score |
| `outcome` | `(string-ascii 16)` | `"repaid"`, `"review"`, `"suspicious"`, or `"defaulted"` |

### `loan-protocol-interactions`

Key: `{ loan-id: uint, protocol-id: principal }`

| Field | Type | Description |
|---|---|---|
| `interaction-count` | `uint` | Number of calls to this protocol |
| `first-block` | `uint` | Block of first interaction |
| `last-block` | `uint` | Block of most recent interaction |

### `flagged-loans`

Key: `{ loan-id: uint }`

| Field | Type | Description |
|---|---|---|
| `flagged-by` | `principal` | Analyst or owner who flagged |
| `flagged-block` | `uint` | Block at flagging |
| `reason` | `(string-ascii 128)` | Free-text reason |

---

## Installation

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) v2.0 or later
- Node.js 18 or later (for Clarinet's JavaScript test runner, optional)
- [Stacks CLI](https://docs.hiro.so/stacks-cli) (for mainnet/testnet deployment)

### Setup

1. Install Clarinet:

```
brew install clarinet
```

Or using Cargo:

```
cargo install clarinet-cli
```

2. Create a new Clarinet project:

```
clarinet new flashprint
cd flashprint
```

3. Place the contract file:

```
cp path/to/flash-print.clar contracts/flash-print.clar
```

4. Register the contract in `Clarinet.toml`:

```toml
[contracts.flash-print]
path = "contracts/flash-print.clar"
```

5. Verify the contract compiles:

```
clarinet check
```

---

## Testing

### Interactive Console

Launch the Clarinet REPL to call functions interactively:

```
clarinet console
```

Example session:

```
;; Register a protocol
(contract-call? .flash-print register-protocol
  'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM
  "test-protocol"
  u1000000
  u1)

;; Simulate an intent score before borrowing
(contract-call? .flash-print simulate-intent-score
  tx-sender
  'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM
  u500000)

;; Initiate a flash loan
(contract-call? .flash-print initiate-flash-loan
  'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM
  u500000)

;; Record a protocol interaction
(contract-call? .flash-print record-protocol-interaction
  'ST2CY5V39NHDPWSXMW9QDT3HC3GD6Q6XX4CFRK9AG)

;; Repay the loan
(contract-call? .flash-print repay-flash-loan)
```

### Automated Tests

Write tests in the `tests/` directory using Clarinet's Vitest integration:

```
clarinet test
```

Recommended test scenarios:

- Register a protocol and verify `get-protocol` returns correct data.
- Initiate, interact, and repay a loan; verify `intent-score` is within the expected range.
- Exceed `MAX-LOANS-PER-WINDOW` and confirm `ERR-PATTERN-THRESHOLD` is returned.
- Attempt to borrow more than `pool-size` and confirm `ERR-INVALID-AMOUNT`.
- Blacklist a borrower and confirm `ERR-BLACKLISTED` on next initiation.
- Record a default and verify `repay-violations` increments and `risk-score` becomes 100.
- Flag a loan twice and confirm `ERR-ALREADY-FLAGGED` on the second attempt.
- Call `simulate-intent-score` for an unknown borrower and verify `borrower-known: false`.

---

## Deployment

### Testnet Deployment

1. Configure your testnet account in `settings/Testnet.toml`:

```toml
[network]
name = "testnet"

[accounts.deployer]
mnemonic = "your testnet mnemonic phrase here"
```

2. Fund the deployer address using the [Stacks Testnet Faucet](https://explorer.hiro.so/sandbox/faucet?chain=testnet).

3. Deploy with Clarinet:

```
clarinet deployments generate --testnet
clarinet deployments apply --testnet
```

4. Confirm deployment in the [Stacks Testnet Explorer](https://explorer.hiro.so/?chain=testnet).

### Mainnet Deployment

1. Configure your mainnet account:

```toml
[network]
name = "mainnet"

[accounts.deployer]
mnemonic = "your mainnet mnemonic phrase here"
```

2. Ensure the deployer address holds enough STX to cover deployment fees (estimate with `clarinet deployments generate --mainnet`).

3. Deploy:

```
clarinet deployments generate --mainnet
clarinet deployments apply --mainnet
```

4. After deployment, perform the following initialization steps in order:

   a. Register all trusted lending protocols via `register-protocol`.
   b. Add analyst addresses via `add-analyst` if delegated monitoring is needed.
   c. Verify deployment by calling `get-global-stats` and confirming `paused: false`.

---

## Security Considerations

- **Single active loan per borrower:** The contract enforces that a borrower can only have one open loan at a time, preventing re-entrancy-style accumulation of unliquidated positions.
- **Pool size accuracy:** The `score-amount-ratio` component depends on the accuracy of registered pool sizes. Stale values reduce scoring fidelity. Call `update-protocol-pool-size` whenever a protocol's liquidity changes materially.
- **Default recording:** Flash loans that are never repaid will retain an open `active-loans` entry indefinitely until an owner or analyst calls `record-default`. Monitor for loans that exceed `MAX-REPAY-DELAY-BLOCKS` and record defaults promptly to penalize borrower profiles accurately.
- **Flagging does not decrement:** `unflag-loan` removes the flag record but does not decrement the borrower's `flagged-count`. This is intentional: the behavioral event occurred regardless of whether the flag is later removed.
- **Window reset exploitation:** The analysis window resets when `ANALYSIS-WINDOW-BLOCKS` blocks have passed since `window-start`. A sophisticated actor could time loans to straddle window boundaries. Consider reducing `ANALYSIS-WINDOW-BLOCKS` or combining off-chain monitoring for high-value protocols.
- **Read-only simulation:** `simulate-intent-score` assumes instant repayment and zero protocol touches. The actual score at repayment time will always be greater than or equal to the simulated estimate under normal conditions.
- **Pause authority:** Only the contract owner can pause and unpause. There is no time-lock on the pause function. Ensure the deployer key is secured with a hardware wallet or multi-sig scheme appropriate for your threat model.

---

## License

This project is released under the MIT License. See `LICENSE` for details.