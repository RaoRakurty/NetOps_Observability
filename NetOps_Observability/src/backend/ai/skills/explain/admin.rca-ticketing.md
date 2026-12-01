---
topic: admin.rca-ticketing
question: When does a root cause open a ticket?
keywords: auto ticketing, incident policy, ticket rule, one ticket per root cause, rca tickets
---
A ticket rule decides, per destination (Administration → RCA Tickets). It
looks at the root cause's verdict, worst severity, whether anything
customer-facing is affected and how long the fault has lasted, then opens one
ticket for that root cause or holds it. The unit is the root cause, never the
raw alert: a hundred correlated alerts still produce one ticket, updated in
place as the cause changes. Correlix does not close the ticket when the fault
clears; resolve it in your ticketing system. The Status table at the top of
the page says, for each destination, whether tickets will open and, if not,
why.
