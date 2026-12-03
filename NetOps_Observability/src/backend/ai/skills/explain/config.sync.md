---
topic: config.sync
question: What does the Sync column mean?
keywords: config sync, in sync, drifted, no baseline, golden config, sync now, running config check
---
Sync answers one question: is the device's running configuration its golden
baseline? Correlix logs in on a schedule (every 30 minutes by default), reads
the configuration and compares it with golden. Nothing is stored. In sync means
a full comparison matched. Drifted means it differs; View drift shows how.
No baseline means no golden is set, so nothing was compared. Unknown means the
comparison could not be made, and says why. A device restored to its golden
reads In sync. Sync now runs one check immediately.
