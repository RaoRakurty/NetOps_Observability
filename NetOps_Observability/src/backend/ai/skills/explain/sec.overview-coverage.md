---
topic: sec.overview-coverage
question: What does What was not checked on the Security Overview mean?
keywords: what was not checked, coverage gaps, not checked, no backup login, os version unknown, no rules for this platform, advisory sources unreachable
---
On Security Overview, What was not checked lists what Correlix could not
assess, as counts with the reason, so a gap is never read as clean. No backup
login or no configuration backup means configurations could not be read for
drift or exposure checks. OS version unknown means advisories could not be
matched. No rules for this platform means no hardening rule covers that
device. Advisory sources unreachable names the vendor feeds that failed to
sync. A dash means the source itself could not be read. Fix the cause and the
row disappears on the next check.
