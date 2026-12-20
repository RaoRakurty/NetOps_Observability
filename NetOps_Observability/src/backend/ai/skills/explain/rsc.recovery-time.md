---
topic: rsc.recovery-time
question: How is the median recovery time measured?
keywords: recovery time, service recovered, engine inferred recovery, ttr recovery
---
The median time until service health recovered, counted only where the
recovery was MEASURED: a linked ITSM recovery, an operator-entered recovery, or
another observed recovery signal. A case that only went quiet (the engine closed
its window with no further symptoms) is never a recovery time, because that is
when the faults stopped being seen, not when service came back. Those cases are
left out and counted: the card reads "Not measured" with "N cases only went
quiet — not counted" when no measured recovery remains in the window. That is
deliberate on the NOC Recovery Scorecard. A fabricated MTTR is worse than an
honest blank, because a number nobody can trace becomes a target somebody is
held to.
