---
topic: policy.priority-mapping
question: How is ticket priority decided?
keywords: ticket priority, impact urgency, automatic mapping
---
The ticketing system derives Priority from Impact multiplied by Urgency, so
the platform sets those two rather than a priority directly. Zero means
automatic: a confirmed fault raises Urgency to High, but Impact stays at the
policy default, because customer impact is not measured when the ticket is
filed — the platform never files the highest priority on its own. A suspected
fault uses the default impact and urgency. Set a non-zero value to override any
of those, for example impact 1 for confirmed critical faults. After creation
the platform never changes a ticket's impact again.
