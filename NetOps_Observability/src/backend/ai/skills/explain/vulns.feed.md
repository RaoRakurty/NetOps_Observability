---
topic: vulns.feed
question: How do I load an advisory feed?
keywords: advisory feed, vulnerability feed, nvd feed, load a feed, kev catalog, offline feed, air-gapped
---
Correlix downloads vendor advisories itself (Vendor advisory sync on the
Features page). For an air-gapped site, or to add NVD data, you can still supply
an offline feed: download NVD yearly feeds (nvdcve-2.0-YEAR.json.gz from
nvd.nist.gov/feeds/json/cve/2.0/), optionally the CISA KEV catalog, and run
scripts/vuln-feed-prepare.py over them. The feed hot-reloads and is matched
beside the synced advisories. Without any advisory data the platform reports
"cannot assess", never a clean fleet.
