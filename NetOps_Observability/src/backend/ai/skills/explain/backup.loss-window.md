---
topic: backup.loss-window
question: What does "you would lose" mean?
keywords: would lose, loss window, how much data lost, recovery point reality, never copied
---
How much work losing this host right now would destroy: the time between the
last good copy and this moment, taken from the WORST store. It is measured, not
a target. A store that has never been copied is named outright — "Everything in
Metrics history — never copied" — because skipping it would report hours of
loss for an appliance that would in fact lose everything in that store. It
reads "up to" when every copied store reported the age of its last copy, and
"at least" when one did not: a floor is not a maximum.
