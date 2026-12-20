---
topic: admin.rca-ticketing
question: When does a root cause open a ticket?
keywords: auto ticketing, incident policy, ticket rule, one ticket per root cause, rca tickets, close note, cleared
---
A ticket rule decides, per destination (Administration → RCA Tickets). It
looks at the root cause's verdict, worst severity, whether it names
an affected device, path or application and how long the fault has lasted, then opens one
ticket for that root cause or holds it — never one per raw alert. When the
root cause has stayed closed for 15 minutes, ServiceNow and Jira tickets get
one note saying it is no longer observed and recovery was not verified, and
Slack and Teams one such follow-up; a person closes the ticket. A PagerDuty
page resolves only once the RCA report says Recovered and monitoring ended
with no recurrence; otherwise the on-call engineer resolves it.
