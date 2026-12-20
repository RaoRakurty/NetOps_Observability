---
topic: admin.rca-ticketing
question: When does a root cause open a ticket?
keywords: auto ticketing, incident policy, ticket rule, one ticket per root cause, rca tickets, close note, cleared
---
A ticket rule decides, per destination (Administration → RCA Tickets). It
looks at the root cause's verdict, worst severity, whether anything
customer-facing is affected and how long the fault has lasted, then opens one
ticket for that root cause or holds it — never one per raw alert. When the
root cause has stayed closed for 15 minutes, ServiceNow and Jira tickets get
one note saying the case is no longer observed and recovery was not verified
(with an evidence link), and Slack and Teams one such follow-up; a person
closes the ticket. A quiet root cause never resolves a PagerDuty page: the
on-call engineer resolves it. The Status table says, per destination,
whether tickets will open and, if not, why.
