---
topic: admin.rca-ticketing.rules
question: How do I set up a ticket rule?
keywords: ticket rule, new rule, test a rule, one rule per destination, held, built-in rule
---
In Administration → RCA Tickets → Ticket rules, choose New rule. The pop-up
asks Where (the destination and a name), When (confirmed only, or suspected
too; only faults that name an affected entity; how long to wait) and, for ServiceNow, Priority
(assignment group, impact, urgency). Only one rule can be on per destination:
two on means that destination is held and opens nothing. With no ServiceNow
rule the built-in rule applies; add a ServiceNow rule and turn it off to stop
ServiceNow tickets. Test a rule describes a root cause and shows whether the
rule would open a ticket. It creates nothing. Example: "Confirmed causes,
affected entity named, after 5 min" keeps short blips out of the queue.
