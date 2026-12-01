---
topic: policy.pagerduty
question: How does PagerDuty paging work?
keywords: pagerduty policy, page per root cause, deduplicated, resolve
---
One page per correlated root cause, deduplicated: the same root cause updates
its page rather than paging again. The rule's urgency maps to page severity,
with 1 meaning critical. Raw alerts never page directly; only a root cause
that passes the rule does. Correlix does not resolve the page when the fault
clears: resolve it in PagerDuty. Connect the routing key under Administration
→ Integrations.
