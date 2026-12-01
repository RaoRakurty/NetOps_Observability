---
topic: ticketing.outbox
question: What is the ticket delivery outbox?
keywords: ticket outbox, queued failed delivered, last error, audit trail
---
Every delivery auto-ticketing has made to an external system, failed ones
first, with the provider's own refusal on the row that failed (Administration
→ RCA Tickets → Deliveries). Tickets filed lists each root cause with its
ticket number and state ("Cause cleared" once the close note went out);
History records every ticket action, including "Add close note" and "Resolve
page". Retry is offered where it works: a failed ServiceNow ticket can be asked
for again; other destinations are sent again on the next sweep once fixed. A
close is sent once and never retried.
