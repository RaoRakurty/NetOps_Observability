---
topic: policy.pagerduty
question: How does PagerDuty paging work?
keywords: pagerduty policy, page per root cause, deduplicated, resolve, auto resolve
---
One page per correlated root cause, deduplicated: the same root cause updates
its page rather than paging again. The rule's urgency maps to page severity,
with 1 meaning critical. Raw alerts never page directly; only a root cause
that passes the rule does. When the root cause has stayed closed for 15
minutes, Correlix resolves the page on the same deduplication key, once. A
cause that comes back inside that window keeps its page open. Connect the
routing key under Administration → Integrations.
