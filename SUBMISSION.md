# Portal submission

IntegrityWindowGrant pays one fixed tranche per monthly report only after GenLayer
validators independently fetch hash-bound evidence and agree on both verdict and a
canonical entity/month identity. Fixed claim windows prevent acceleration; persistent
report identities block byte-edited replay. Payee activation locks requester
cancellation before delivery. Only payee may consume a report window. Missed windows
and unpaid terminal allocations refund the requester without AI; refunds are tracked
separately from payments.

Repository: https://github.com/dhozil/integrity-window-grant
Live studionet address: `0xB93e47d8751b966AeA599B9966Bdba06f74dcc7a`
Source: `contracts/integrity_window_grant.py`
Deployment transaction: `0x97cf45c4067510e819b81397b1326084446d24152ae5c4325cb23b01382fc16d`

Lint passed; 19 local tests and 35 on-chain checks passed. Real consensus
verified a paid archival April report and an unpaid wrong-month report. Source bytes
match the deployment. `evidence/verification.json` preserves every transaction,
validator vote, verdict and emitted transfer. README explains the flow, evidence
boundary, reproduction and which timing cases were tested with local clock warps.

Demo reports are archival fixtures, not claims about live node uptime.
