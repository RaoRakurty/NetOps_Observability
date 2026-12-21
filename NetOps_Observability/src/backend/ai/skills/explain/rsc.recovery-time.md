---
topic: rsc.recovery-time
question: How is the median operator-reported recovery time measured?
keywords: recovery time, operator recovery, operator-reported recovery, engine inferred recovery, ttr recovery
---
The median operator-reported recovery time: from the onset to the recovery an
operator confirmed, either entered with their name on the case or recorded in
the ITSM restoration field. Recovery times measured by another monitoring system
are reported separately, and Correlix's own measurement is "Median service
restoration time"; the three are never mixed. A recovery time with no named
operator or verifiable source, a case that only went quiet, and a closed or
resolved ticket are never counted. When none remain the card reads "Not
measured" and says how many were left out.
