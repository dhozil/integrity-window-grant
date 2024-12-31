# Uptime report, interval covered

month: 2025-04
node: node-eu-1
endpoint: https://rpc.example.org
uptime: 99.95%
downtime_minutes: 21
incidents: 1

## What happened this interval

The node served the public RPC endpoint all month. One incident on 2025-04-11
between 03:12 and 03:33 UTC followed a kernel upgrade; the node was restarted and
caught up with the chain in under four minutes.

## Checks performed this interval

- Prometheus recorded 99.95 percent successful `eth_blockNumber` probes.
- The failover endpoint was never used.
- No slashing events were reported for the validator key.
