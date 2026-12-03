---
topic: advisories.states
question: What do the advisory match states mean?
keywords: affected, unassessed, resolved, advisory match, version unknown, critical advisory, kev
---
Exposed, Feature not configured and Not checked all mean the device's software
version is one the vendor lists as affected; they differ in whether a check read
the device and found the vulnerable feature on, off, or could not check.
Unassessed means the version is unknown, or the advisory names the product
without listing versions — compare the version with the fixed releases in the
advisory. Resolved means the device was affected and its current version no
longer is. A device without a known version is never shown as safe. Critical
means the vendor rates it Critical, its CVSS score is 9.0 or higher, or it is
being exploited (CISA KEV); a critical advisory affecting your device's version
alerts your administrators on every channel.
