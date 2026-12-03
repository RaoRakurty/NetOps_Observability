---
topic: advisories.sync
question: Where do the advisories come from and how current are they?
keywords: advisory sync, psirt feed, vendor advisories, csaf, synced, feeds unreachable, not synced yet, sync off
---
Correlix downloads each vendor's public security advisories itself — Cisco,
Fortinet, Palo Alto Networks, Arista and HPE Aruba publish them as CSAF — plus
new CVE records and the CISA list of exploited vulnerabilities. No account or
credential is used. Every source is checked every 4 hours, asking first whether
anything changed. "Some feeds unreachable" means a vendor refused or could not
be reached: what was downloaded before stays, and no match is cleared because
of it. A platform administrator turns the download off with Vendor advisory sync
on the Features page.
