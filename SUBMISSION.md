# Portal submission

IntegrityWindowGrant pays one fixed tranche per monthly report only after GenLayer
validators independently fetch hash-bound evidence and agree on both verdict and a
canonical entity/month identity. Fixed claim windows prevent acceleration; persistent
report identities block byte-edited replay. Payee activation locks requester
cancellation before delivery. Only payee may consume a report window. Missed windows
and unpaid terminal allocations refund the requester without AI; refunds are tracked
separately from payments.

Repository: https://github.com/dhozil/integrity-window-grant
Live studionet address: `0xAC4871F190B280Af72C9b6a269b2Ef64c2B04438`
Source: `contracts/integrity_window_grant.py`
Deployment transaction: `0x163a862f878f16dc6e038e3cb004ae221e7d7a870fdef1deaf3dafae56c9e7cd`

## What did you change?

I removed leader-written findings and reasoning from claim history. Each validator independently fetches the evidence, verifies its SHA-256 and reruns the review. The full decision must match on verdict, canonical report key and evidence hash. The contract builds the displayed findings and explanation deterministically. Later prompts receive only those three verified fields and the on-chain interval number.

A local two-interval regression injects fabricated approval and confirms it never reaches storage or the next leader or validator prompt. Lint and 22 local tests passed. On Studionet, 42 checks confirmed matching source bytes, stored findings, a 100-wei payment message for April and no payment for March. Both claims finalized with 3 agree, 2 idle and 0 disagree. See evidence/verification.json.
