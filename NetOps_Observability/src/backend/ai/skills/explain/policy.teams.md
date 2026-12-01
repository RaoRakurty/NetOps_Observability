---
topic: policy.teams
question: What gets posted to Microsoft Teams?
keywords: teams policy, card per root cause, lifecycle transition, microsoft teams, cleared follow-up
---
One card when a root cause opens and one when it materially changes, in this
tenant's own Teams channel. Never one per raw alert: a storm of correlated
alerts is still a single problem. Each card leads with the Problem ID, the
verdict and its confidence, the scope and the recommended action, with a link
to the RCA. When the root cause has stayed closed for 15 minutes, one
"Cleared" card names the original problem and links the evidence. Connect the
webhook in the Teams channel connection under Integrations.
