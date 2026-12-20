---
topic: policy.defaults
question: What happens with no policy?
keywords: default policy, no policy, safe default, opt in destinations
---
With no ServiceNow rule, a built-in rule applies: confirmed causes, or
suspected ones that are critical, open a ServiceNow incident when it names an
affected device, path or application. Every other destination is opt-in: no PagerDuty,
Slack, Teams or Jira rule means nothing is sent there. Only one rule can be on
per destination; if two are on, that destination is held until you turn one
off.
