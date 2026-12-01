---
topic: policy.slack
question: What gets posted to Slack?
keywords: slack policy, message per root cause, lifecycle transition, cleared follow-up
---
One rich message when a root cause opens and one when it materially changes,
in this tenant's own channel. Never one per raw alert: a storm of correlated
alerts is still one problem. When the root cause has stayed closed for 15
minutes, one "Cleared" follow-up names the original by its Problem ID and
links the evidence; a webhook cannot reply in a thread, so it is a follow-up,
not a new alert. Connect the incoming webhook in the Slack channel connection
above; without it a Slack policy has nowhere to deliver.
