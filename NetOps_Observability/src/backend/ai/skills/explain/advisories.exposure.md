---
topic: advisories.exposure
question: How does Correlix check whether a device is exposed to an advisory?
keywords: exposed, feature not configured, not checked, exposure check, advisory predicate, show command, configuration not checked
---
On Advisories & Exposures, a matched version is only the first step. For
curated advisories Correlix reads the device's latest configuration backup and
checks whether the vulnerable feature is on. Exposed means it is configured,
with the deciding line shown masked. Feature not configured means the backup
shows it off. When the backup cannot settle it, the check may run any read-only
show command that passes fixed rules (show or display, no chaining or
redirection, one read-only filter) and is not denied, like show tech-support.
Commands come only from reviewed checks, never advisory text; nothing is
changed on a device. Not checked means no check exists or no backup could be
read, and is never treated as safe.
