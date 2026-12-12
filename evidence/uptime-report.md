# Uptime report, the interval that was actually reviewed

interval: the grant interval opened by the last release, reported as block window
month: 2025-04
node: node-eu-1
endpoint: https://rpc.example.org
uptime: 99.95%
downtime_minutes: 21
incidents: 1

## What happened in the reviewed interval

The node served the public RPC endpoint for the whole interval under review. One
incident on 2025-04-11 between 03:12 and 03:33 UTC followed a kernel upgrade; the
node was restarted and caught up with the chain in under four minutes.

## Checks performed in the reviewed interval

- Prometheus recorded 99.95 percent successful `eth_blockNumber` probes.
- The failover endpoint was never used.
- No slashing events were reported for the validator key.

## Scope

This report covers the reviewed interval only. Earlier intervals were reported
separately and are not part of this document.
