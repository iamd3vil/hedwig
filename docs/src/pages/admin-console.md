---
layout: ../layouts/DocLayout.astro
title: Admin console
description: Read-only web console for the live mail queue.
---

# Admin console

Hedwig can serve a small web console that shows what the queue is doing right now: ready, in-flight, deferred and rate-limited messages, which destinations they are waiting on, recent throughput, and log-queue storage. You can open any message to see its envelope, which recipients are still pending, the last remote SMTP reply, and where it sits in the spool.

The console is read-only. It never retries, edits or removes mail.

```toml
[server.admin]
bind = "127.0.0.1:9091"
```

Open `http://127.0.0.1:9091/` in a browser. The page and its assets are built into the binary, and it loads nothing from other hosts.

## Authentication

The console shows senders, recipients and remote SMTP replies, so binding to anything other than a loopback address requires HTTP basic auth. Hedwig refuses to start otherwise.

```toml
[server.admin]
bind = "0.0.0.0:9091"

[server.admin.auth]
username = "ops"
password = "change-me"
```

Basic auth sends the credentials with every request. On a non-loopback bind, put the console behind a TLS-terminating reverse proxy, or reach a loopback bind through an SSH tunnel:

```bash
ssh -L 9091:127.0.0.1:9091 mail-host
```

## What it shows

| Section | Source |
|---|---|
| Ready, In flight, Deferred, Throttled | Live dispatcher state. *Throttled* is mail the dispatcher is holding back for a [rate limit](/rate-limiting). *Deferred* is mail waiting for its next retry. |
| Throughput | Per-minute rates computed in the browser from the same counters as [metrics](/metrics). Counters reset when Hedwig restarts. |
| Destinations | Pending recipients per domain, for the busiest domains. |
| Storage | Live and reclaimable bytes in the log queue, per-shard discovery lag, and free disk space. |
| Messages | Every queued message, oldest first, with search by message ID, sender or recipient. |

Queue details need `storage_type = "log"`. On the legacy `fs` backend the console shows only the throughput counters.

## JSON API

The page polls these endpoints, which you can also use directly. All of them accept `GET` only.

| Endpoint | Returns |
|---|---|
| `/api/overview` | Server info, counters, queue counts, top destinations and storage |
| `/api/messages?state=&q=&limit=&offset=` | One page of queued messages. `state` is `ready`, `inflight`, `deferred` or `throttled`; `limit` defaults to 50 and is capped at 500. |
| `/api/messages/{id}` | One queued message, or `404` once it has been delivered or bounced |

Each request takes a snapshot of the dispatcher's in-memory state, so it does not read the spool or take its lock. For a message that has not been dispatched since a restart, Hedwig reads its envelope from the payload header. Until that happens, search does not match the message's sender or recipients.

From a shell, [`hedwig queue list|show|stats`](/storage) reads the same queue straight from the spool.
