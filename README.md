# IntegrityWindowGrant

A recurring grant that pays for independently reviewed monthly evidence, one fixed
claim window at a time. Useful for node operations reporting, monthly grant reviews
and other recurring deliverables where a semantic evidence judgment controls money.

## Deployment and verification

Studionet (chain `61999`) [`0xAC4871F190B280Af72C9b6a269b2Ef64c2B04438`](https://explorer-studio.genlayer.com/address/0xAC4871F190B280Af72C9b6a269b2Ef64c2B04438).

Deployment transaction `0x163a862f878f16dc6e038e3cb004ae221e7d7a870fdef1deaf3dafae56c9e7cd`.

Source SHA-256 `2a741ed80fa16d6cf2ea8fd5ec2b272230a0521a5a1f031945efe125ed07719c` (verified against `gen_getContractCode`).

Lint and **22 local tests** passed. **42 on-chain checks** passed across 21 transactions.

| AI verdict | Transaction | Validator votes |
|---|---|---|
| intact | `0x2533500ca7b3b805a400823b254acd3c72d9792d54073e44f884ab409e44bc1d` | 3 agree, 2 idle, 0 disagree |
| repaired | `0x443b8cd03aee411cd2f6d142a9c090952a8a29c55bece9cdf446a49eb7ed6aaf` | 3 agree, 2 idle, 0 disagree |

[Transaction results, stored settlements, votes and transfer messages](evidence/verification.json).
The harness requires at least three votes in agreement, a majority of all listed votes and an accepted network outcome for each consensus claim.
Checks confirm a 100-wei tranche is emitted to the fixed payee, the wrong month emits no payment, and unused balances return to the original requester.

## Flow

1. Requester calls payable `create_mandate`, fixing payee, criteria, tranche and
   interval duration. Funding must cover 1 to 100 tranches. Intervals last 1 hour to 180 days.
2. Payee calls `activate_mandate` before doing or delivering work. Activation locks
   requester cancellation. Before activation, requester may cancel and refund.
3. Only payee may `claim_interval` with a public evidence URL and SHA-256 of the
   exact response bytes. Validators fetch the evidence and independently judge it.
4. `intact` emits exactly one tranche to the fixed payee. `repaired` pays nothing
   and permits correction in the same window. `unresolved` consumes a funded
   interval without payment. The next window follows the original schedule;
   repeated calls cannot accelerate it.
5. Anyone may `close_mandate` after a missed window or terminal state, returning
   all unspent funds to the requester. Payee may voluntarily `forfeit_mandate`;
   requester may only forfeit before activation. Refunds and payee payments have
   separate counters.

`released_intervals` counts consumed windows, including unresolved reports. It is
not a count of successful payments. `released_quantity` counts payee allocations;
`refunded_quantity` counts requester refunds. These plus `remaining` equal funding.
Any sponsor may top up a still-live mandate within the 100-interval cap.

## Consensus and evidence boundary

GenLayer owns the verdict, evidence/report identity and resulting state transition.
A UI or backend may prepare reports, calculate hashes and index results; it cannot
supply the authoritative verdict, amount or recipient. Sources own the report
contents. A committed hash proves byte integrity, not that a publisher told the truth.

Each validator fetches the evidence, checks the committed SHA-256 and independently
judges the report. It compares its entire decision with the leader's result.
Only `verdict`, `report_key` and `evidence_sha256` are accepted. Extra fields cause
that validator to disagree. Report keys must follow `entity:YYYY-MM`. Only an
`unresolved` report may use `unknown`. Criteria should specify the entity explicitly.

The contract builds `findings` from these three fields and selects a fixed
`reasoning` message for each verdict. Neither field enters subsequent prompts.
Each prior interval contributes only its on-chain number and the three checked
fields. The contract also rejects reused evidence hashes from consumed windows
and previously paid report identities within a mandate.

The claim window is when a report may be reviewed. It is separate from the month
the report describes. Criteria must specify the reporting period or schedule.
The public demo explicitly reviews archival April 2025 fixtures, not current uptime.
Fixture URLs are pinned to Git commit `523814c33d15f3cc84046c3e1308b209de4a8f1a`.

An invalid decision or failure to reach consensus cannot release funds. Evidence
must fit the byte/text bounds and come from a URL passing deterministic public-host
checks. These checks do not authenticate a publisher or replace the network's
redirect/DNS restrictions. Model-based identity extraction still depends on clear
criteria and validator judgment; this is not a cryptographic proof of work performed.

Transfers are emitted using GenLayer external messages. Contract accounting records
the scheduled transfer; receipt acceptance is distinct from final delivery on the
settlement chain. See the network's [message semantics](https://docs.genlayer.com/developers/intelligent-contracts/features/messages).

## Reproduce

Python 3.12 with the pinned runner header. Install `requirements.txt`, then run:

```text
genvm-lint check contracts/integrity_window_grant.py --json
python -m pytest tests/ -q
python -u scripts/verify_onchain.py
```

The last command creates a fresh studionet deployment and checks its source bytes,
authorization, bad inputs, actual AI verdicts and state accounting. Use `--address`
only with a fresh unused instance. Set `STUDIONET_PRIVATE_KEY` privately or use
`.wallets/studionet.json` (ignored by Git). Live fee deposits are quoted by the SDK.

Local tests use real SDK storage with a Windows/pinned-SDK bridge in `conftest.py`.
Web/LLM I/O and transfers are mocked; selected tests invoke the captured validator
callback with independent answers. A two-interval regression injects fictitious
prior approval and checks both the leader and validator prompts for its absence.
Other tests cover timing, semantic replay, unauthorized
claims, activation/cancellation and refunds. Full VM execution and AI agreement are
verified separately in `evidence/verification.json`. Long-duration expiry and
cross-window replay are tested with local clock warps, not a shortened live contract.
