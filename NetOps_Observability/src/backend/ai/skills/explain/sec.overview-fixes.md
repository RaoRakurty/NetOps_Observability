---
topic: sec.overview-fixes
question: How is the Top fixes list on the Security Overview ranked?
keywords: top fixes, fix ranking, what to fix first, ranked fixes
---
On Security Overview, Top fixes merges up to ten fixes from three places:
advisories open on your devices, failing hardening rules rated critical or
high, and devices drifted from golden. Critical items that are confirmed
exposed come first, then known exploited advisories, then critical advisories
whose exposure is not checked yet, then high, then drift. Within a rank, more
devices come first. The fix line is the vendor's fixed release or workaround,
or the rule's configuration for that platform. When a source could not be read
the list says so, because it may be missing items.
