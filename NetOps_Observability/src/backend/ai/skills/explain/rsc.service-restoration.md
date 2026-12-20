---
topic: rsc.service-restoration
question: How is the median service restoration time measured?
keywords: service restoration, mttr, verified recovery, ttr service, recovery coverage, not measured
---
The median time from an incident's first qualifying anomaly until an
end-to-end check that had failed was seen to succeed again. It is measured from
telemetry once the incident is final, about a day after its window, by reading
the incident's own evidence as the RCA report does. The line below the number
says on how many incidents it was measured and why the rest were not. Links or
devices coming back without an end-to-end check do not count; nor does an
incident that only went quiet, or one whose evidence expired. A closed case or
resolved ticket is never a restoration.
