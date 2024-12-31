# Grant mandate: node operations, interval by interval

## What the mandate buys

One interval of running the public RPC node `node-eu-1`. The payee is a small
operations cooperative; the requester is the foundation that funds the endpoint.

## What one interval is

One interval is 100 units. It is released only for the interval that is open at
the moment of the claim, and only against a document that describes the work done
in that interval.

## What counts as evidence

The evidence document must name the month it covers, the node id, the measured
uptime percentage and the number of incidents. A document that repeats an earlier
interval is stale and is not paid.

## Why the contract decides

The contract cannot ask the operator whether the interval was carried out; it
reads the document and asks validators whether that document is evidence for this
interval. The validators only answer one question, and the payout follows from
their answer in deterministic code.
