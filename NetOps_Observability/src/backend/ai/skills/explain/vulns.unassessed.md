---
topic: vulns.unassessed
question: Why can a device not be assessed?
keywords: unassessed device, version unknown, cannot be assessed, coverage gap
---
Advisory matching needs a known vendor and the device's software product and
version — read from SNMP, or over the read-only backup login with the
platform's own show version. A device missing either is invisible to matching,
so the absence of advisories on it means unknown, not safe. Fix reachability,
the SNMP credentials or the backup login so the version can be read, and it
joins the assessed fleet on the next poll.
