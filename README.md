# IntegrityWindowGrant

A recurring grant that pays for independently reviewed monthly evidence, one fixed
claim window at a time. Useful for node operations reporting, monthly grant reviews
and other recurring deliverables where a semantic evidence judgment controls money.

## Deployment and verification

Studionet (chain `61999`): [`0xB93e47d8751b966AeA599B9966Bdba06f74dcc7a`](https://explorer-studio.genlayer.com/address/0xB93e47d8751b966AeA599B9966Bdba06f74dcc7a).

Deploy transaction: `0x97cf45c4067510e819b81397b1326084446d24152ae5c4325cb23b01382fc16d`.

Source SHA-256: `f687f61d209a0439c4af66c93e64db33dcb3326dae23335196fd2b3006e91529` (verified against `gen_getContractCode`).

Validation: lint passed; **19 local tests** and **35 on-chain checks** passed over 21 transactions.

| AI verdict | Transaction | Validator votes |
|---|---|---|
| intact | `0x3a3a2893a8de6c876b0a88f9ab617b80df6a244a561bccc3f7de3197434b7af3` | 3 agree, 2 idle, 0 disagree |
| repaired | `0xb6822085f43d68a628e4c27e609c77b1586a356b3f9512d064cf4efee3c939c8` | 3 agree, 2 idle, 0 disagree |

[Full receipts, verdicts, transfer messages and outcomes](evidence/verification.json).
Checks confirm a 100-wei tranche is emitted to the fixed payee, the wrong month emits no payment, and unused balances return to the original requester.

## Flow

1. Requester calls payable `create_mandate`, fixing payee, criteria, tranche and
   interval duration. Funding must cover 1â€“100 tranches; duration is 1 hourâ€“180 days.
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

Leader and validators independently fetch and analyze the same bytes. They must
agree exactly on verdict and `report_key` (canonical `entity:YYYY-MM`). The contract
also rejects reused hashes and paid report identities within a mandate. The prompt
includes prior report identities and findings to disambiguate recurring work.
Entity identifiers should be specified explicitly in the immutable criteria.
Reasoning and findings explain the decision; they never determine payment size.

The claim window is when a report may be reviewed. It is separate from the month
the report describes. Criteria must specify the reporting period or schedule.
The public demo explicitly reviews archival April 2025 fixtures, not current uptime.
Fixture URLs are pinned to Git commit `523814c33d15f3cc84046c3e1308b209de4a8f1a`.

Malformed model results and inconsistent validators do not settle funds. Evidence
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
callback with independent answers. They cover timing, semantic replay, unauthorized
claims, activation/cancellation and refunds. Full VM execution and AI agreement are
verified separately in `evidence/verification.json`. Long-duration expiry and
cross-window replay are tested with local clock warps, not a shortened live contract.
