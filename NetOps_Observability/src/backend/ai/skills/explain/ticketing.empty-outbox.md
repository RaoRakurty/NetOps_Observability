---
topic: ticketing.empty-outbox
question: Does an empty outbox mean nothing was ticketed?
keywords: empty outbox, nothing in flight, proof a ticket was filed
---
Delivered rows stay in the list, so an empty list means nothing has ever been
sent for this workspace. If you expected tickets, check the Status table at
the top of RCA Tickets: it says for each destination whether tickets will open
and, if not, why (not connected, no rule, rule off, two rules on, or
ticketing off for the platform). Tickets filed shows the tickets that exist.
