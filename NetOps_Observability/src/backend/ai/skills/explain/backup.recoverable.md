---
topic: backup.recoverable
question: How do I read "What is protected"?
keywords: recoverable, can we recover, what is protected, protection status, last test restore
---
Three rows: the **appliance backup** (it carries the settings, flows, metrics
and secrets, shown as chips), the **log & event search copies**, and **device
configurations**. Each row says when its last good copy was taken, how old that
is against its target, how its last test restore went, where the copy is kept,
and the one next step. The words are fixed: **Never run** (grey), **Passed …
ago** (green), **Failed** (red — the only red), **Couldn't run** and **Not
comparable** (amber — a test that never got as far as comparing, or had nothing
fair to compare with; neither is a failure), **Stale** (amber — older than its
target) and **Off by choice** (grey — turned off deliberately, with a reason).
