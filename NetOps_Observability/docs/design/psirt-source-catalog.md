# PSIRT source catalog for the Correlix advisory sync (probed 2026-12-02 from this host)

Research output, checked in by PR A1 (`feat/advisory-csaf-corpus`) as the source of the `advisory_sources` blocks in `src/backend/internal/vendorprofile/profiles/*.json`. Line references in §1 and §10 are to the tree as it was probed; A1 has since removed `internal/advisory/cisco.go` (replaced by the `cisco-csaf` corpus provider) and added `advisory_sources` to the loader. Probes used only `curl/8` and `Go-http-client/1.1`; no browser UA and no product-named UA was sent. VL = verified-live, DC = doc-claimed.

## 1. Corrections to the brief

1. **Huawei CSAF is not usable without credentials.** `provider-metadata.json` is 200, but all 158 product directories and `/vex` return 401. The only public directory (`/clear`) returns 204 empty for `index.txt` and `changes.csv` (Last-Modified 2024-09-21). Huawei falls back to RSS plus CVE records.
2. **Arista is bot-walled only on `.well-known/.../provider-metadata.json`.** The real index is an RSS feed, `https://www.arista.com/en/support/advisories-notices/security-advisory-csaf`, 200 for both UAs. Each item links a per-advisory CSAF 2.0 JSON, also 200 for both UAs. Only recent advisories exist (0185–0227 in the feed; #100 returns 400).
3. **Juniper has a public RSS**: `https://supportportal.juniper.net/knowledgerss?type=Security` (200, 40 most recent, titles carry CVE ids). It is a trigger only; version data comes from CVE records.
4. **Palo Alto `changes.csv` is useless as a delta.** All 557 rows are re-stamped daily, and `tracking.current_release_date` is re-stamped too. Documents are CSAF **2.1** (`csaf_vex`, `vers:` ranges). `robots.txt` disallows `/json`, so do not use the JSON API.
5. **HPE Aruba publishes public CSAF** at `https://csaf.arubanetworking.hpe.com/` (the host `csaf.arubanetworks.com` has no DNS). It is a bare directory with `changes.csv` and `index.txt` (ETag + Last-Modified), 118 docs 2022–2026, and no provider-metadata. Sampled docs cover AOS-CX and ClearPass; EdgeConnect coverage is from search results only (DC). The 2026 docs use publisher "HPE Networking".
6. **Ruckus is now a Vistance Networks business** (the renamed CommScope), not Vertiv (DC, from 2026 press coverage).
7. **VeloCloud advisories are now Arista's** (advisories 0128 onward; CVE vendor `Arista Networks`). Broadcom VMSA is legacy only.
8. **Cisco specifics.** The listing returns JSON with `Content-Type: text/html`. CSAF covers 2017–2026 (2,898 docs) against 5,414 advisories in the listing. Cisco CSAF enumerates exact affected releases (180 in the sampled IOS XE doc).
9. **Fortinet RSS holds 50 items, which spanned only 8 days.** A large patch day can overflow it, so poll at least every 4 h and backstop with CVE records.
10. **Repo constraints that shape the design:**
    - The profile loader is strict (`DisallowUnknownFields`, `src/backend/internal/vendorprofile/load.go:107`), so `advisory_sources` must be added to `vendorDoc` (`load.go:33-51`) before any JSON carries it.
    - A per-platform `advisory` binding already exists (`profile.go:455-460`), and every binding today is `offline-feed`.
    - The current feed is declared "offline-first, no phoning home" (`internal/vuln/feed.go:8-16`), so the sync has to be an opt-in feature.
    - `CiscoOpenVulnProvider` assumes OAuth credentials (`internal/advisory/cisco.go:18-27`); the public CSAF directory removes that need.
    - Vendors with no platform profile resolve to `ErrNotFound` (`registry.go:875-884`), so they are unassessed and a source entry alone cannot produce findings.

## 2. Catalog — vendors in profiles

| Vendor (profile) | Human PSIRT page | Best no-credential machine source | Quirks | Matching fields | Cadence / delta | Conf. |
|---|---|---|---|---|---|---|
| **Cisco** (`cisco`: ios, ios_xe, ios_xr, nx-os, asa; also FTD, SD-WAN, Meraki, WLC) | https://sec.cloudapps.cisco.com/security/center/publicationListing.x | (1) CSAF dir `https://www.cisco.com/.well-known/csaf/` with `changes.csv` (178 KB, newest first). (2) Listing JSON `…/publicationService.x`. (3) CVE CNA `cisco`. | Browser UA 403 (your finding); curl/Go 200. `changes.csv` has ETag, `no-cache`, no Range. `mirror_on_CSAF_aggregators=false`. Legal note says copies "may lack important information". | Exact versions per product; CVSS v3; listing adds SIR, workarounds Yes/No, version, lastPublished; notes "Vulnerable Products" (feature conditions), "Workarounds", "Fixed Software". CVE records: exact versions, no solutions. | 6 h; ETag on `changes.csv`, row timestamp above watermark; listing by `lastPublished`. | VL |
| **Arista** (`arista`: eos; also CloudVision, Wi-Fi, VeloCloud) | https://www.arista.com/en/support/advisories-notices/security-advisory | RSS index `…/security-advisory-csaf` → `https://www.arista.com/assets/data/SecurityAdvisories/CSAF/arista_networks_security_advisory_<N>_CSAF.json`. CNA `Arista`. | `robots.txt` `Crawl-delay: 7`. Human page: curl UA gets a 3 KB challenge, Go UA 200. No ETag on the feed. 40-item window (about 5 weeks). TLP:WHITE. | CSAF: product_version, first_affected, remediations (mitigation / none_available), CVSS v3, note "Required Config for Exploitation". CVE records: ranges, solutions 145/172, workarounds 159/172, configurations 171/172. | 6–12 h; RSS guid plus `tracking.version`; body hash. History only via CVE records. | VL |
| **Aruba** (`aruba`, detection-only) and **HP/HPE** (`hp`, detection-only) | https://networkingsupport.hpe.com/notifications/security ; https://support.hpe.com/connect/s/securitybulletinlibrary | CSAF dir `https://csaf.arubanetworking.hpe.com/` (`changes.csv` 8 KB, `index.txt`). CNA `hpe`. | No provider-metadata (404), so configure the directory directly. `www.arubanetworks.com` 403, `www.hpe.com` times out. TLP:WHITE; legal note permits redistribution "complete and unmodified". | `vers:semver` ranges plus fixed versions, `model_numbers` helper, vendor_fix + workaround text, CVSS v3, aggregate severity, "Affected Products" notes. CVE records: semver ranges, no solutions. | 6–12 h; ETag/Last-Modified on `changes.csv`. | VL |
| **Check Point** (`checkpoint`, detection-only) | https://support.checkpoint.com/security-advisories | None from the vendor (SPA; no RSS or CSAF). CNA `checkpoint`, 46 records since 2022. | Guessed Atom URL 404. | CVE records: exact versions, CVSS, no solutions or workarounds. | CVE delta hourly. | VL (page) / DC (no feed) |
| **Dell** (`dell`, detection-only) | https://www.dell.com/support/security/en-us | None without terms or account. "Dell Security Vulnerability API" (developer.dell.com) and a CSAF pilot under `dl.dell.com/csaf/` that requires terms acceptance. CNA `dell`. | `www.dell.com` and `dl.dell.com/csaf/*` 403 for both UAs. API auth not documented on the public page. | CVE records: semver ranges, CVSS; product `SmartFabric OS10 Software` (33). | CVE delta hourly. | VL (403s) / DC (API) |
| **Extreme** (`extreme`, detection-only) | https://extreme-networks.my.site.com/ExtrSearch#q=cve&t=Knowledge&sort=relevancy&f:@sfrecordtypename=[Security_Advisory] | None from the vendor (Salesforce SPA). CNA `ExtremeNetworks`, only 9 records since 2022. | Thin corpus. | CVE records: custom ranges, solutions 8/9. Products `Switch Engine (EXOS)`, `Fabric Engine (VOSS)`. | CVE delta hourly. | VL |
| **F5** (`f5`, detection-only) | https://my.f5.com/manage/s/new-updated-articles#f-f5_document_type=Security%20Advisory | None from the vendor. `my.f5.com/.well-known/csaf/…` redirects to login; the old `api-u.f5.com` RSS is 404. CNA `f5`. | F5 community says the K9957 RSS was lost in a platform change (DC). | CVE records: custom/semver ranges, CVSS, workarounds on 76/569. Products `BIG-IP`, `F5OS - Appliance`, `BIG-IQ`. | CVE delta hourly. | VL |
| **Fortinet** (`fortinet`: fortios) | https://www.fortiguard.com/psirt | RSS `https://filestore.fortinet.com/fortiguard/rss/ir.xml` with `<csaf:link>` and `<cvrf:link>` per item. CNA `fortinet`. | ETag + Last-Modified. `www.fortiguard.com` returns 500 to the curl UA and 200 to Go. No well-known CSAF. No TLP in docs. | CSAF: non-`vers:` range strings (`FortiOS/>=7.6.0|<=7.6.7`, `7.0 all versions`), known_affected / known_not_affected, vendor_fix text per branch, mitigation, CVSS v3. CVE records: semver ranges, solutions 1254/1308, CPEs. | 4 h; ETag, guid, `tracking.current_release_date`. | VL |
| **Huawei** (`huawei`: vrp) | https://www.huawei.com/en/psirt/all-bulletins | RSS `https://www.huawei.com/en/rss-feeds/psirt/rss` (20 items, newest 2026-03-25, about a PC product). CNA `huawei`. | CSAF content needs an account (correction 1). | CVE records are almost all HarmonyOS/EMUI; no VRP or CloudEngine product in the top 30. | Daily; RSS link set. | VL |
| **Juniper** (`juniper`: junos) | https://supportportal.juniper.net/s/global-search/%40uri?language=en_US | RSS trigger (correction 3) plus CNA `juniper`. | No ETag seen. Juniper docs now redirect to `networkingdocs.hpe.com`. Whether JSAs will move into the HPE CSAF directory is unverified. | CVE records: custom/semver ranges (e.g. `21.4R3-S5`), solutions 931/931, workarounds 931/931, configurations 577/931 (feature conditions), CVSS. Products `Junos OS`, `Junos OS Evolved`. | 6 h RSS (guid); CVE delta hourly. Scheduled bulletins are quarterly. | VL |
| **Linux** (`linux`) and **Net-SNMP** (`net-snmp`): linux_kernel | https://lore.kernel.org/linux-cve-announce/ ; https://github.com/net-snmp/net-snmp/security/advisories ; https://www.openssh.com/security.html | OSV: `POST https://api.osv.dev/v1/query` with `{"package":{"name":"Kernel","ecosystem":"Linux"},"version":…}` (2,240 hits for 6.1.50, paged); bulk `https://osv-vulnerabilities.storage.googleapis.com/Linux/all.zip` (62 MB, ETag). net-snmp: repo advisory API (1 advisory) plus OSV `Debian:<rel>`. OpenSSH: OSV Debian or CVE records. | lore Atom: curl UA 403, Go UA 200. GitHub unauthenticated limit 60/h; a conditional GET returned 304. OSV version lookup by upstream OpenSSH tag returned 0. | Kernel: git and semver ranges with fix commits (about 38.5 k affected entries since 2022); CVSS on about a third. Kernel version alone over-reports on vendor-patched kernels. | Daily (ETag). | VL |
| **MikroTik** (`mikrotik`: routeros) | https://mikrotik.com/supportsec | RSS `https://cdn.mikrotik.com/web-assets/supportsec/rss.xml` (33 items since 2018). **Not a CNA.** | ETag + Last-Modified. The old blog RSS redirects to HTML. | RSS is prose only. CVE records come from third parties with mixed quality. | Daily. | VL |
| **Nokia** (`nokia`: sros, srlinux) | https://www.nokia.com/about-us/security-and-privacy/product-security-advisory/ | None from the vendor. CNA `Nokia`, 39 records since 2022. | `www.nokia.com` 403 for both UAs. | CVE records: exact versions, **no CVSS metrics, no solutions**. Products `SR Linux`, `Nokia SR Linux`, `SR OS (7250 IXR, 7450 ESS, 7750 SR, 7950 IXR, VSR), 7705 SAR OS, 7210 SAS OS`. | CVE delta hourly. | VL |
| **Palo Alto** (`paloalto`: pan-os) | https://security.paloaltonetworks.com/ | CSAF dir `https://security.paloaltonetworks.com/.well-known/csaf/` (`index.txt`, 557 docs); RSS `https://security.paloaltonetworks.com/rss.xml` (25 items). CNA `palo_alto`. | Correction 4. Role `csaf_publisher`. TLP:CLEAR with "All rights reserved" text. | CSAF 2.1 VEX: fixed / known_affected / known_not_affected, `vers:generic/PAN-OS<10.2.0-h3` (hotfix ordering), CVSS v4. CVE records: solutions 591/592, workarounds 514, configurations 466. | RSS 6 h (ETag) to fetch the named doc; weekly sweep of `index.txt` with a hash that ignores `current_release_date`. | VL |
| **Ruckus** (`ruckus`, detection-only) | https://support.ruckuswireless.com/security_bulletins | None. **Not a CNA.** `…/security_bulletins.json` returns `[]`; `.rss` and `.atom` return 406. | HTML list is public. | Third-party CVE records only. | CVE delta hourly. | VL |
| **SONiC** (`sonic`, detection-only) | https://github.com/sonic-net/sonic-buildimage/security/advisories | `https://api.github.com/repos/sonic-net/sonic-buildimage/security-advisories` (2 advisories). | The org-level endpoint is 401; `sonic-swss` returns `[]`. No OSV ecosystem. | Free-text branch ranges (`< 202605`). | Daily (ETag, 304). | VL |
| **Sophos** (`sophos`, detection-only) | https://www.sophos.com/en-us/security-advisories | RSS `https://www.sophos.com/en-us/security-advisories/feed` (10 items, about 5 weeks). CNA `Sophos`. | No ETag seen. `robots.txt` has per-bot sections that were not read in full. | RSS: severity, CVE, publication id, article version. CVE records: custom/semver ranges, product `Sophos Firewall`. | 6–12 h; guid plus article version. | VL |
| **Ubiquiti** (`ubiquiti`, detection-only) | https://community.ui.com/releases?security-updates | None from the vendor (SPA). CNA `Ubiquiti` (156 records) and older `hackerone` (429). | — | CVE records: semver ranges, CVSS, no solutions. | CVE delta hourly. | VL |

## 3. Catalog — extras (not in profiles)

| Vendor | Human page | Machine source (no credentials) | Notes | Conf. |
|---|---|---|---|---|
| Juniper Mist | https://www.mist.com/documentation/category/security-alerts/ (200) | Juniper RSS + CNA `juniper` | No Mist-specific CVE vendor string; mostly cloud-side. | VL |
| VeloCloud | Arista advisory page | `arista-csaf-rss` + CNA `Arista` (products `VeloCloud Edge`, `VeloCloud Orchestrator On-Prem`, `VeloCloud Gateway`) | Legacy records: assigner `vmware`, vendor `N/A`, products `VMware SD-WAN Edge` / `Orchestrator`. | VL |
| Versa | https://security-portal.versa-networks.com/ | None; the PSIRT list needs a login (OAuth config visible in `/assets/env.json`). Not a CNA. | Third-party CVE records only. | VL (login wall) / DC (list contents) |
| Silver Peak / EdgeConnect | HPE Networking page | `hpe-networking-csaf` + CNA `hpe` | CNA `Silver_Peak` shows no records since 2022. | DC (CSAF coverage) / VL (CVE products) |
| Riverbed | https://supportkb.riverbed.com/support/index?page=content&cat=SECURITY | None. Not a CNA. | 3 third-party records. | VL |
| Citrix / NetScaler | https://support.citrix.com/securitybulletins | None; every path (including the old RSS path) returns the same 8.4 KB SPA shell. CNAs `NetScaler` and `Citrix`. | `versionType: patch`; vendor strings are inconsistent (see JSON). | VL |
| Zscaler | https://trust.zscaler.com/security-advisories | CNA `Zscaler` | Skip: 41 of 45 records are Client Connector (an endpoint agent). | VL |
| Ciena | https://www.ciena.com/product-security (403 both UAs) | CNA `Ciena` | Only 10 records. | VL |
| Infoblox | https://support.infoblox.com/s/article/2899 | CNA `Infoblox` | 2 records (`NIOS`). | VL |
| Allied Telesis | Exact URL unverified; the site answers 202 empty to both UAs | None. Not a CNA. | 4 JPCERT records. | VL (wall) |
| Netgear | https://www.netgear.com/security/product-security/ | CNA `NETGEAR` (461 records) | curl UA gets a 24-byte block; Go UA 200. | VL |
| TP-Link Omada | https://www.tp-link.com/us/product-security/ ; https://support.omadanetworks.com/us/security-advisory/ | CNA `TPLink` | Five spellings of the vendor string. | VL |
| Cambium | https://www.cambiumnetworks.com/support/security/ | None. Not a CNA. | 8 ICS-CERT records. | VL |
| NVIDIA Cumulus | https://www.nvidia.com/en-us/security/ | CSAF in `https://github.com/NVIDIA/product-security` (`<year>/<id>/<id>.json` with `.sha256`); CNA `nvidia` | README says GitHub is the only bulletin channel from 2026-10-01. Networking coverage inside the repo was not inspected. | VL (repo) / DC (networking coverage) |
| Edgecore | None found (`/security-advisory/` 404; support site 403) | None. Not a CNA. No records since 2022. | Community SONiC applies. | VL |

## 4. Cross-vendor sources

| id | URL | Delta | Notes |
|---|---|---|---|
| `cve5` | `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json` (2 KB); hourly release zip (about 1.1 MB); per-record raw URL; `https://cveawg.mitre.org/api/cve/<id>` (ETag) | `fetchTime` + `dateUpdated` | Bootstrap is a 681 MB zip (753 MB inner). `deltaLog.json` is 24.9 MB, so do not poll it. |
| `kev` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (1.9 MB, 1,810 entries) | ETag / Last-Modified / `catalogVersion` | Join by CVE id, not vendor string. |
| `osv` | `https://api.osv.dev/v1/query`; bucket zips | ETag on zips | Ecosystems `Linux`, `Debian:<rel>`. |
| `epss` (optional) | `https://api.first.org/data/v1/epss?cve=…` | daily | 200 JSON. |
| `nvd` (optional) | `https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=…` | `lastModStartDate` | 200 without a key (rate limit DC). Supplies CPE ranges for non-CNA vendors; already the origin of the offline feed. |

National-CERT CSAF (NCSC-NL, CERT-Bund; both provider-metadata 200) could backstop F5, Juniper and Check Point; I did not evaluate their content.

## 5. Profile family → source ids

| Correlix vendor / platform | Primary | Enrich or backstop |
|---|---|---|
| cisco / ios, ios_xe, ios_xr, nx-os, asa | `cisco-csaf` | `cisco-listing`, `cve5`, `kev` |
| arista / eos | `arista-csaf-rss` | `cve5`, `kev` |
| fortinet / fortios | `fortinet-rss-csaf` | `cve5`, `kev` |
| paloalto / pan-os | `paloalto-csaf` (triggered by `paloalto-rss`) | `cve5`, `kev` |
| juniper / junos | `cve5` (triggered by `juniper-rss`) | `kev` |
| huawei / vrp | none adequate: `huawei-rss` + `cve5` + manual | `nvd`, `kev` |
| nokia / sros, srlinux | `cve5` (thin) + manual | `kev` |
| mikrotik / routeros | `mikrotik-rss` + `cve5` third-party | `nvd`, `kev` |
| linux, net-snmp / linux_kernel | `osv-linux` | `cve5`, `netsnmp-ghsa`, `osv-debian`, `kev` |
| aruba, hp (no platform) | `hpe-networking-csaf` | `cve5`, `kev` |
| sophos (no platform) | `cve5` (triggered by `sophos-rss`) | `kev` |
| sonic (no platform) | `sonic-ghsa` | `osv-debian`, `cve5` |
| checkpoint, dell, extreme, f5, ubiquiti (no platform) | `cve5` | `kev`, manual |
| ruckus (no platform) | manual + third-party `cve5` | `kev` |

## 6. Coverage gaps

- **No vendor machine source and not a CNA:** Ruckus, MikroTik (prose RSS only), Versa, Riverbed, Cambium, Allied Telesis, Edgecore. Use third-party CVE records plus KEV and a manual-review link; state "unassessed" when version data is missing.
- **CNA but thin or poor records:**
  - Huawei VRP: enterprise products are absent from recent CNA records and CSAF is credential-gated.
  - Nokia: no CVSS and no fix data.
  - Extreme, Infoblox, Ciena: under 20 records each.
  - Check Point: no solutions.
- **CNA records only, adequate:** F5, Dell, Ubiquiti, Netgear, TP-Link, NetScaler, Juniper (rich, with RSS as trigger).
- **Community SONiC:** two repo advisories. Real exposure is in the Debian base and kernel, which needs a package inventory Correlix does not collect today.
- **History gaps:** Arista CSAF covers only recent advisories; Cisco CSAF starts in 2017; RSS windows are 10–50 items.
- **Unverified:** an honest product UA against any source; Dell Enterprise SONiC and Cisco Meraki product strings (outside the top 30 per vendor in my scan); Microsoft-assigned SONiC records; whether `vuln.CompareVersions` orders Junos `R/S`, PAN `-hN`, or NetScaler build strings correctly.

## 7. Proposed `advisory_sources` schema

The six requested kinds do not cover what exists, so I added `rss` (trigger only, never version data), `ghsa` and `manual`. `match` holds the selector for global sources.

```json
{
  "id": "string, unique repo-wide, [a-z0-9-]+",
  "kind": "csaf | cisco_listing | rss_csaf | rss | ghsa | cve5 | osv | kev | manual",
  "role": "primary | enrich | trigger | backstop | manual",
  "url": "https only; index or directory URL",
  "fetch_prefixes": ["https://host/path/ — any URL found inside a feed must match one of these before it is fetched"],
  "human_url": "what the admin opens",
  "index": "changes_csv | index_txt | rss | github_contents | delta_json | none",
  "ua": "product | go_default",
  "cadence": "duration, e.g. 6h",
  "delta": ["etag", "last_modified", "changes_csv_ts", "rss_guid", "tracking_version", "content_hash", "delta_json"],
  "auth": "none",
  "redistribution": "tlp_white | tlp_clear | vendor_terms | public | unknown",
  "platforms": ["Correlix platform tokens; empty means vendor-level"],
  "product_hints": {"<platform>": ["exact product strings in the source"]},
  "match": {"cve5_assigners": [], "cve5_vendors": [], "cve5_products": [], "osv_ecosystem": "", "osv_package": ""},
  "confidence": "verified_live | doc_claimed",
  "verified_at": "YYYY-MM-DD",
  "notes": ""
}
```

## 8. Filled entries

`ua: "go_default"` means only the Go default UA was confirmed. Product hints marked `?` are unverified.

```json
{
 "global": [
  {"id":"cve5","kind":"cve5","role":"backstop","url":"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json","fetch_prefixes":["https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/","https://github.com/CVEProject/cvelistV5/releases/download/"],"human_url":"https://www.cve.org/","index":"delta_json","ua":"go_default","cadence":"1h","delta":["delta_json"],"auth":"none","redistribution":"public","confidence":"verified_live","verified_at":"2026-12-02","notes":"bootstrap zip 681 MB; never poll deltaLog.json (24.9 MB)"},
  {"id":"kev","kind":"kev","role":"enrich","url":"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json","human_url":"https://www.cisa.gov/known-exploited-vulnerabilities-catalog","index":"none","ua":"go_default","cadence":"6h","delta":["etag","last_modified"],"auth":"none","redistribution":"public","confidence":"verified_live","verified_at":"2026-12-02","notes":"join by CVE id"},
  {"id":"osv-linux","kind":"osv","role":"primary","url":"https://osv-vulnerabilities.storage.googleapis.com/Linux/all.zip","fetch_prefixes":["https://osv-vulnerabilities.storage.googleapis.com/","https://api.osv.dev/v1/"],"human_url":"https://osv.dev/list?ecosystem=Linux","index":"none","ua":"go_default","cadence":"24h","delta":["etag","last_modified"],"auth":"none","redistribution":"public","match":{"osv_ecosystem":"Linux","osv_package":"Kernel"},"confidence":"verified_live","verified_at":"2026-12-02","notes":"62 MB zip"},
  {"id":"osv-debian","kind":"osv","role":"enrich","url":"https://api.osv.dev/v1/query","human_url":"https://osv.dev/","index":"none","ua":"go_default","cadence":"24h","delta":["content_hash"],"auth":"none","redistribution":"public","match":{"osv_ecosystem":"Debian:<release>","osv_package":"net-snmp | openssh"},"confidence":"verified_live","verified_at":"2026-12-02","notes":"needs distro package versions"}
 ],
 "profiles": {
  "cisco": [
   {"id":"cisco-csaf","kind":"csaf","role":"primary","url":"https://www.cisco.com/.well-known/csaf/","fetch_prefixes":["https://www.cisco.com/.well-known/csaf/"],"human_url":"https://sec.cloudapps.cisco.com/security/center/publicationListing.x","index":"changes_csv","ua":"go_default","cadence":"6h","delta":["etag","changes_csv_ts","tracking_version"],"auth":"none","redistribution":"vendor_terms","platforms":["ios","ios_xe","ios_xr","nx-os","asa"],"product_hints":{"ios":["IOS","Cisco IOS Software?"],"ios_xe":["Cisco IOS XE Software"],"ios_xr":["Cisco IOS XR Software"],"nx-os":["Cisco NX-OS Software"],"asa":["Cisco Adaptive Security Appliance (ASA) Software","Cisco Secure Firewall Adaptive Security Appliance (ASA) Software"],"_ftd":["Cisco Firepower Threat Defense Software","Cisco Secure Firewall Threat Defense (FTD) Software"],"_sdwan":["Cisco Catalyst SD-WAN Manager","Cisco IOS XE Catalyst SD-WAN Software?"],"_meraki":["Cisco Meraki MX Firmware?"],"_wireless":["Cisco Wireless LAN Controller (WLC)?"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"browser UA 403; exact versions; 2017+ only; mirror_on_CSAF_aggregators=false"},
   {"id":"cisco-listing","kind":"cisco_listing","role":"enrich","url":"https://sec.cloudapps.cisco.com/security/center/publicationService.x?criteria=exact&limit=100&offset=0&publicationTypeIDs=1&sort=-day_sir","fetch_prefixes":["https://sec.cloudapps.cisco.com/security/center/publicationService.x"],"human_url":"https://sec.cloudapps.cisco.com/security/center/publicationListing.x","index":"none","ua":"go_default","cadence":"6h","delta":["content_hash"],"auth":"none","redistribution":"vendor_terms","confidence":"verified_live","verified_at":"2026-12-02","notes":"undocumented endpoint; JSON served as text/html; supplies SIR and workarounds flag"},
   {"id":"cisco-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["cisco"],"cve5_vendors":["Cisco"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"assigner cisco also publishes vendor Splunk — exclude"}
  ],
  "arista": [
   {"id":"arista-csaf-rss","kind":"rss_csaf","role":"primary","url":"https://www.arista.com/en/support/advisories-notices/security-advisory-csaf","fetch_prefixes":["https://www.arista.com/assets/data/SecurityAdvisories/CSAF/"],"human_url":"https://www.arista.com/en/support/advisories-notices/security-advisory","index":"rss","ua":"go_default","cadence":"12h","delta":["rss_guid","tracking_version","content_hash"],"auth":"none","redistribution":"tlp_white","platforms":["eos"],"product_hints":{"eos":["EOS","Arista EOS"],"_velocloud":["VeloCloud Edge","VeloCloud Orchestrator On-Prem","VeloCloud Gateway"],"_other":["CloudVision Portal","Wi-Fi Access Points"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"Crawl-delay 7; never use the .well-known path (403 / challenge); 40-item window"},
   {"id":"arista-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["Arista"],"cve5_vendors":["Arista Networks"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"rich: solutions, workarounds, configurations"}
  ],
  "aruba": [
   {"id":"hpe-networking-csaf","kind":"csaf","role":"primary","url":"https://csaf.arubanetworking.hpe.com/","fetch_prefixes":["https://csaf.arubanetworking.hpe.com/"],"human_url":"https://networkingsupport.hpe.com/notifications/security","index":"changes_csv","ua":"go_default","cadence":"12h","delta":["etag","last_modified","changes_csv_ts","tracking_version"],"auth":"none","redistribution":"tlp_white","platforms":[],"product_hints":{"_aoscx":["AOS-CX","ArubaOS-CX 8000","HPE Aruba Networking AOS-CX"],"_aos":["ArubaOS (AOS)","HPE Aruba Networking Wireless Operating System (AOS)","AOS-8 Instant and AOS-10 AP"],"_aos_s":["AOS-Switch (AOS-S)","ArubaOS-Switch"],"_edgeconnect":["EdgeConnect SD-WAN Gateways","EdgeConnect SD-WAN Orchestrator"],"_clearpass":["ClearPass Policy Manager (CPPM)"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"no provider-metadata; 118 docs 2022–2026; redistribution allowed complete and unmodified"},
   {"id":"hpe-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["hpe"],"cve5_vendors":["Hewlett Packard Enterprise (HPE)","Hewlett Packard Enterprise","HPE","n/a"]},"confidence":"verified_live","verified_at":"2026-12-02"}
  ],
  "hp": [
   {"id":"hpe-networking-csaf","kind":"csaf","role":"primary","url":"ref:aruba/hpe-networking-csaf","auth":"none","notes":"AOS-CX and AOS-S only; Comware coverage not seen"},
   {"id":"hpe-cve5","kind":"cve5","role":"backstop","url":"ref:aruba/hpe-cve5","auth":"none"},
   {"id":"hpe-manual","kind":"manual","role":"manual","url":"https://support.hpe.com/connect/s/securitybulletinlibrary","auth":"none","confidence":"verified_live","verified_at":"2026-12-02","notes":"ProCurve / Comware bulletins"}
  ],
  "checkpoint": [
   {"id":"checkpoint-cve5","kind":"cve5","role":"primary","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["checkpoint"],"cve5_vendors":["checkpoint","n/a"],"cve5_products":["Quantum Security Gateway","Quantum Security Management","Spark Firewalls"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"exact versions, no fix data"},
   {"id":"checkpoint-manual","kind":"manual","role":"manual","url":"https://support.checkpoint.com/security-advisories","auth":"none","confidence":"verified_live","verified_at":"2026-12-02"}
  ],
  "dell": [
   {"id":"dell-cve5","kind":"cve5","role":"primary","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["dell"],"cve5_vendors":["Dell","Dell EMC"],"cve5_products":["SmartFabric OS10 Software","Enterprise SONiC?"]},"confidence":"verified_live","verified_at":"2026-12-02"},
   {"id":"dell-manual","kind":"manual","role":"manual","url":"https://www.dell.com/support/security/en-us","auth":"none","confidence":"doc_claimed","verified_at":"2026-12-02","notes":"403 to non-browser clients; API and CSAF pilot need terms or account — not used"}
  ],
  "extreme": [
   {"id":"extreme-cve5","kind":"cve5","role":"primary","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["ExtremeNetworks"],"cve5_vendors":["Extreme Networks"],"cve5_products":["Switch Engine (EXOS)","Fabric Engine (VOSS)"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"9 records since 2022"},
   {"id":"extreme-manual","kind":"manual","role":"manual","url":"https://extreme-networks.my.site.com/ExtrSearch#q=cve&t=Knowledge&sort=relevancy&f:@sfrecordtypename=[Security_Advisory]","auth":"none","confidence":"verified_live","verified_at":"2026-12-02"}
  ],
  "f5": [
   {"id":"f5-cve5","kind":"cve5","role":"primary","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["f5"],"cve5_vendors":["F5"],"cve5_products":["BIG-IP","F5OS - Appliance","BIG-IQ"]},"confidence":"verified_live","verified_at":"2026-12-02"},
   {"id":"f5-manual","kind":"manual","role":"manual","url":"https://my.f5.com/manage/s/new-updated-articles#f-f5_document_type=Security%20Advisory","auth":"none","confidence":"verified_live","verified_at":"2026-12-02"}
  ],
  "fortinet": [
   {"id":"fortinet-rss-csaf","kind":"rss_csaf","role":"primary","url":"https://filestore.fortinet.com/fortiguard/rss/ir.xml","fetch_prefixes":["https://filestore.fortinet.com/fortiguard/psirt/"],"human_url":"https://www.fortiguard.com/psirt","index":"rss","ua":"go_default","cadence":"4h","delta":["etag","last_modified","rss_guid","tracking_version"],"auth":"none","redistribution":"unknown","platforms":["fortios"],"product_hints":{"fortios":["FortiOS"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"50-item window (8 days observed); range strings are not vers: URIs"},
   {"id":"fortinet-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["fortinet"],"cve5_vendors":["Fortinet"],"cve5_products":["FortiOS"]},"confidence":"verified_live","verified_at":"2026-12-02"}
  ],
  "huawei": [
   {"id":"huawei-rss","kind":"rss","role":"trigger","url":"https://www.huawei.com/en/rss-feeds/psirt/rss","human_url":"https://www.huawei.com/en/psirt/all-bulletins","index":"rss","ua":"go_default","cadence":"24h","delta":["rss_guid","content_hash"],"auth":"none","redistribution":"unknown","platforms":["vrp"],"confidence":"verified_live","verified_at":"2026-12-02","notes":"20 items; no version data"},
   {"id":"huawei-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["huawei"],"cve5_vendors":["Huawei","n/a"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"dominated by HarmonyOS/EMUI; VRP effectively absent — coverage gap"},
   {"id":"huawei-manual","kind":"manual","role":"manual","url":"https://www.huawei.com/en/psirt/all-bulletins","auth":"none","confidence":"doc_claimed","verified_at":"2026-12-02","notes":"CSAF needs an account (401) — not used"}
  ],
  "juniper": [
   {"id":"juniper-rss","kind":"rss","role":"trigger","url":"https://supportportal.juniper.net/knowledgerss?type=Security","human_url":"https://supportportal.juniper.net/s/global-search/%40uri?language=en_US","index":"rss","ua":"go_default","cadence":"6h","delta":["rss_guid","content_hash"],"auth":"none","redistribution":"unknown","platforms":["junos"],"confidence":"verified_live","verified_at":"2026-12-02","notes":"40 most recent; CVE id is in the title"},
   {"id":"juniper-cve5","kind":"cve5","role":"primary","url":"ref:cve5","auth":"none","platforms":["junos"],"match":{"cve5_assigners":["juniper"],"cve5_vendors":["Juniper Networks","Juniper Networks, Inc."],"cve5_products":["Junos OS","Junos OS Evolved"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"needs a Junos-aware version comparator"}
  ],
  "linux": [
   {"id":"osv-linux","kind":"osv","role":"primary","url":"ref:global/osv-linux","auth":"none","platforms":["linux_kernel"]},
   {"id":"linux-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["Linux"],"cve5_vendors":["Linux"],"cve5_products":["Linux"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"kernel version alone over-reports on vendor-patched kernels"},
   {"id":"openssh-cve5","kind":"cve5","role":"enrich","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["mitre"],"cve5_vendors":["OpenBSD"],"cve5_products":["OpenSSH"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"human page https://www.openssh.com/security.html"}
  ],
  "net-snmp": [
   {"id":"netsnmp-ghsa","kind":"ghsa","role":"primary","url":"https://api.github.com/repos/net-snmp/net-snmp/security-advisories","human_url":"https://github.com/net-snmp/net-snmp/security/advisories","index":"none","ua":"go_default","cadence":"24h","delta":["etag"],"auth":"none","redistribution":"public","confidence":"verified_live","verified_at":"2026-12-02","notes":"60 requests/h unauthenticated; conditional GET returned 304"},
   {"id":"netsnmp-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["GitHub_M","VulnCheck"],"cve5_vendors":["net-snmp"],"cve5_products":["net-snmp","Net-SNMP"]},"confidence":"verified_live","verified_at":"2026-12-02"},
   {"id":"osv-linux","kind":"osv","role":"enrich","url":"ref:global/osv-linux","auth":"none","platforms":["linux_kernel"]}
  ],
  "mikrotik": [
   {"id":"mikrotik-rss","kind":"rss","role":"trigger","url":"https://cdn.mikrotik.com/web-assets/supportsec/rss.xml","human_url":"https://mikrotik.com/supportsec","index":"rss","ua":"go_default","cadence":"24h","delta":["etag","last_modified","rss_guid"],"auth":"none","redistribution":"unknown","platforms":["routeros"],"confidence":"verified_live","verified_at":"2026-12-02","notes":"prose only"},
   {"id":"mikrotik-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":[],"cve5_vendors":["MikroTik","Mikrotik"],"cve5_products":["RouterOS"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"not a CNA; third-party records of mixed quality"}
  ],
  "nokia": [
   {"id":"nokia-cve5","kind":"cve5","role":"primary","url":"ref:cve5","auth":"none","platforms":["sros","srlinux"],"product_hints":{"srlinux":["SR Linux","Nokia SR Linux"],"sros":["SR OS (7250 IXR, 7450 ESS, 7750 SR, 7950 IXR, VSR), 7705 SAR OS, 7210 SAS OS"]},"match":{"cve5_assigners":["Nokia"],"cve5_vendors":["Nokia"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"no CVSS, no fix data, about 10 relevant records"},
   {"id":"nokia-manual","kind":"manual","role":"manual","url":"https://www.nokia.com/about-us/security-and-privacy/product-security-advisory/","auth":"none","confidence":"doc_claimed","verified_at":"2026-12-02","notes":"403 to non-browser clients"}
  ],
  "paloalto": [
   {"id":"paloalto-rss","kind":"rss","role":"trigger","url":"https://security.paloaltonetworks.com/rss.xml","human_url":"https://security.paloaltonetworks.com/","index":"rss","ua":"go_default","cadence":"6h","delta":["etag","rss_guid"],"auth":"none","redistribution":"tlp_clear","platforms":["pan-os"],"confidence":"verified_live","verified_at":"2026-12-02","notes":"25 items"},
   {"id":"paloalto-csaf","kind":"csaf","role":"primary","url":"https://security.paloaltonetworks.com/.well-known/csaf/","fetch_prefixes":["https://security.paloaltonetworks.com/.well-known/csaf/"],"human_url":"https://security.paloaltonetworks.com/","index":"index_txt","ua":"go_default","cadence":"168h","delta":["content_hash","tracking_version"],"auth":"none","redistribution":"tlp_clear","platforms":["pan-os"],"product_hints":{"pan-os":["PAN-OS"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"CSAF 2.1; changes.csv and current_release_date are re-stamped daily — ignore both; robots.txt disallows /json"},
   {"id":"paloalto-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["palo_alto"],"cve5_vendors":["Palo Alto Networks"],"cve5_products":["PAN-OS"]},"confidence":"verified_live","verified_at":"2026-12-02"}
  ],
  "ruckus": [
   {"id":"ruckus-manual","kind":"manual","role":"manual","url":"https://support.ruckuswireless.com/security_bulletins","auth":"none","confidence":"verified_live","verified_at":"2026-12-02","notes":"owner is Vistance Networks (ex-CommScope)"},
   {"id":"ruckus-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":[],"cve5_vendors":["CommScope, Inc.","Ruckus Networks","RUCKUS Networks","RUCKUS"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"not a CNA"}
  ],
  "sonic": [
   {"id":"sonic-ghsa","kind":"ghsa","role":"primary","url":"https://api.github.com/repos/sonic-net/sonic-buildimage/security-advisories","human_url":"https://github.com/sonic-net/sonic-buildimage/security/advisories","index":"none","ua":"go_default","cadence":"24h","delta":["etag"],"auth":"none","redistribution":"public","confidence":"verified_live","verified_at":"2026-12-02","notes":"2 advisories; free-text branch ranges"},
   {"id":"sonic-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":[],"cve5_vendors":["Linux Foundation"],"cve5_products":["Software for Open Networking in the Cloud (SONiC)"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"1 record found"}
  ],
  "sophos": [
   {"id":"sophos-rss","kind":"rss","role":"trigger","url":"https://www.sophos.com/en-us/security-advisories/feed","human_url":"https://www.sophos.com/en-us/security-advisories","index":"rss","ua":"go_default","cadence":"12h","delta":["rss_guid","content_hash"],"auth":"none","redistribution":"unknown","confidence":"verified_live","verified_at":"2026-12-02","notes":"10-item window"},
   {"id":"sophos-cve5","kind":"cve5","role":"primary","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["Sophos"],"cve5_vendors":["Sophos"],"cve5_products":["Sophos Firewall","Sophos UTM"]},"confidence":"verified_live","verified_at":"2026-12-02"}
  ],
  "ubiquiti": [
   {"id":"ubiquiti-cve5","kind":"cve5","role":"primary","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["Ubiquiti","hackerone"],"cve5_vendors":["Ubiquiti Inc","Ubiquiti Inc.","Ubiquiti"]},"confidence":"verified_live","verified_at":"2026-12-02"},
   {"id":"ubiquiti-manual","kind":"manual","role":"manual","url":"https://community.ui.com/releases?security-updates","auth":"none","confidence":"verified_live","verified_at":"2026-12-02"}
  ]
 },
 "extras": {
  "juniper-mist": [{"id":"mist-manual","kind":"manual","role":"manual","url":"https://www.mist.com/documentation/category/security-alerts/","auth":"none","confidence":"verified_live","verified_at":"2026-12-02","notes":"plus juniper-rss and juniper-cve5"}],
  "velocloud": [{"id":"arista-csaf-rss","kind":"rss_csaf","role":"primary","url":"ref:arista/arista-csaf-rss","auth":"none"},{"id":"velocloud-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["Arista","vmware"],"cve5_vendors":["Arista Networks","N/A"],"cve5_products":["VeloCloud Edge","VeloCloud Orchestrator On-Prem","VeloCloud Gateway","VMware SD-WAN Edge","VMware SD-WAN Orchestrator"]},"confidence":"verified_live","verified_at":"2026-12-02"}],
  "versa": [{"id":"versa-manual","kind":"manual","role":"manual","url":"https://security-portal.versa-networks.com/","auth":"none","confidence":"verified_live","verified_at":"2026-12-02","notes":"PSIRT list needs login"},{"id":"versa-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":[],"cve5_vendors":["Versa","Versa Networks"],"cve5_products":["Director","VOS","Concerto"]},"confidence":"verified_live","verified_at":"2026-12-02"}],
  "edgeconnect": [{"id":"hpe-networking-csaf","kind":"csaf","role":"primary","url":"ref:aruba/hpe-networking-csaf","auth":"none"},{"id":"hpe-cve5","kind":"cve5","role":"backstop","url":"ref:aruba/hpe-cve5","auth":"none"}],
  "riverbed": [{"id":"riverbed-manual","kind":"manual","role":"manual","url":"https://supportkb.riverbed.com/support/index?page=content&cat=SECURITY","auth":"none","confidence":"verified_live","verified_at":"2026-12-02"},{"id":"riverbed-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":[],"cve5_vendors":["Riverbed Technology"]},"confidence":"verified_live","verified_at":"2026-12-02"}],
  "netscaler": [{"id":"netscaler-cve5","kind":"cve5","role":"primary","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["NetScaler","Citrix"],"cve5_vendors":["Citrix","Citrix NetScaler","NetScaler","Cloud Software Group","Citirx","NetSclaer"],"cve5_products":["NetScaler ADC","NetScaler Gateway","ADC","Gateway"]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"versionType patch"},{"id":"netscaler-manual","kind":"manual","role":"manual","url":"https://support.citrix.com/securitybulletins","auth":"none","confidence":"verified_live","verified_at":"2026-12-02"}],
  "zscaler": [{"id":"zscaler-manual","kind":"manual","role":"manual","url":"https://trust.zscaler.com/security-advisories","auth":"none","confidence":"verified_live","verified_at":"2026-12-02","notes":"skip: not device-based"}],
  "ciena": [{"id":"ciena-cve5","kind":"cve5","role":"primary","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["Ciena"],"cve5_vendors":["CIENA","Blue Planet"]},"confidence":"verified_live","verified_at":"2026-12-02"},{"id":"ciena-manual","kind":"manual","role":"manual","url":"https://www.ciena.com/product-security","auth":"none","confidence":"doc_claimed","verified_at":"2026-12-02","notes":"403 to non-browser clients"}],
  "infoblox": [{"id":"infoblox-cve5","kind":"cve5","role":"primary","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["Infoblox"],"cve5_vendors":["Infoblox"],"cve5_products":["NIOS"]},"confidence":"verified_live","verified_at":"2026-12-02"},{"id":"infoblox-manual","kind":"manual","role":"manual","url":"https://support.infoblox.com/s/article/2899","auth":"none","confidence":"verified_live","verified_at":"2026-12-02"}],
  "allied-telesis": [{"id":"allied-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":[],"cve5_vendors":["Allied Telesis K.K."]},"confidence":"verified_live","verified_at":"2026-12-02","notes":"no verified human URL (202 bot challenge)"}],
  "netgear": [{"id":"netgear-cve5","kind":"cve5","role":"primary","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["NETGEAR"],"cve5_vendors":["NETGEAR","Netgear"]},"confidence":"verified_live","verified_at":"2026-12-02"},{"id":"netgear-manual","kind":"manual","role":"manual","url":"https://www.netgear.com/security/product-security/","auth":"none","confidence":"verified_live","verified_at":"2026-12-02"}],
  "tp-link-omada": [{"id":"tplink-cve5","kind":"cve5","role":"primary","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["TPLink"],"cve5_vendors":["TP-Link Systems Inc.","TP Link Systems Inc.","TP-Link Systems Inc","TP-Link System Inc.","TP-Link Systems INC."],"cve5_products":["Omada Gateways","Omada Switches","Omada Access Points","Omada Controllers"]},"confidence":"verified_live","verified_at":"2026-12-02"},{"id":"omada-manual","kind":"manual","role":"manual","url":"https://support.omadanetworks.com/us/security-advisory/","auth":"none","confidence":"verified_live","verified_at":"2026-12-02"}],
  "cambium": [{"id":"cambium-manual","kind":"manual","role":"manual","url":"https://www.cambiumnetworks.com/support/security/","auth":"none","confidence":"verified_live","verified_at":"2026-12-02"},{"id":"cambium-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":[],"cve5_vendors":["Cambium Networks","Cambium "]},"confidence":"verified_live","verified_at":"2026-12-02"}],
  "nvidia-cumulus": [{"id":"nvidia-github-csaf","kind":"csaf","role":"primary","url":"https://api.github.com/repos/NVIDIA/product-security/contents","fetch_prefixes":["https://api.github.com/repos/NVIDIA/product-security/","https://raw.githubusercontent.com/NVIDIA/product-security/"],"human_url":"https://github.com/NVIDIA/product-security","index":"github_contents","ua":"go_default","cadence":"24h","delta":["etag","content_hash"],"auth":"none","redistribution":"unknown","confidence":"verified_live","verified_at":"2026-12-02","notes":"each bulletin ships a .sha256; networking coverage not inspected"},{"id":"nvidia-cve5","kind":"cve5","role":"backstop","url":"ref:cve5","auth":"none","match":{"cve5_assigners":["nvidia"],"cve5_vendors":["NVIDIA"],"cve5_products":["Cumulus Linux LTS"]},"confidence":"verified_live","verified_at":"2026-12-02"}],
  "edgecore": [{"id":"edgecore-none","kind":"manual","role":"manual","url":"https://www.edge-core.com/","auth":"none","confidence":"verified_live","verified_at":"2026-12-02","notes":"no PSIRT page found; use sonic sources"}]
 }
}
```

## 9. Design risks

- **Egress is new behaviour.** The sync contradicts the documented "no phoning home" stance, so it should be an opt-in Features switch, with the offline CSV remaining the air-gap path.
- **UA string is an owner decision.** A product-named UA discloses Correlix to every vendor and is untested here. The Go default UA is the only proven non-browser string; Netgear, the Arista HTML page, lore.kernel.org and fortiguard.com treat the curl and Go UAs differently.
- **Fetch safety (§3).** Links found inside Fortinet and Arista feeds are attacker-influenceable, so pin them to `fetch_prefixes` and refuse cross-host redirects. The Huawei metadata fetch redirected (per your earlier check), and its directories sit on `securitybulletin.huawei.com`. Cap body sizes and validate schema.
- **Dependencies (§6).** Everything parses with the standard library. CSAF OpenPGP signatures cannot be verified without a non-allowlisted module; SHA-256/512 sidecars can.
- **Tenant isolation (§3a).** The advisory corpus is platform-global reference data, so sync configuration belongs behind `requirePlatformAdmin`. Matched findings are per-tenant and need the usual isolation test.
- **LLM boundary (§15).** Workaround and summary text is untrusted third-party prose. Render it escaped, and treat it as data if it ever reaches Iris.
- **Honesty rule.** A source of kind `rss` or `manual` must never produce "clear"; vendors with only those stay unassessed with a review link.
- **Redistribution.** HPE explicitly permits unmodified redistribution, and Arista and HPE mark TLP:WHITE. Cisco, Fortinet and Palo Alto carry copyright or "as is" wording, so store and match locally and link to the vendor page rather than re-publishing text until legal has looked.

## 10. Plan if this is built

1. **`internal/vendorprofile`:** add an `AdvisorySource` type and an `advisory_sources` field to `vendorDoc` (`load.go:33-51`) and `VendorRecord` (`profile.go:742-760`). Validate: unique id, kind and role enums, https only, `auth == "none"`, parseable cadence, every `fetch_prefixes` entry on the same host as `url` or explicitly listed. Tests go in `load_guards_test.go` and `load_test.go`: unknown kind rejected, non-https rejected, duplicate id rejected.
2. **`internal/advisory`:**
   - an injected fetcher interface with timeouts, backoff and jitter, size caps;
   - parsers for CSAF 2.0 and 2.1, RSS, `changes.csv`, CVE records, KEV and OSV;
   - a range translator into `VersionConstraint` (`advisory.go:59-65`);
   - a synced-store provider implementing `VendorAdvisoryProvider` (`advisory.go:127-137`);
   - retire or re-point the OAuth stub in `cisco.go`.
3. **Tests:**
   - golden fixtures captured from the live sources;
   - hostile-input and prefix-escape (SSRF) tests;
   - "feed unreachable gives unassessed, never clear";
   - per-vendor version-ordering tables;
   - a §3a isolation test on any findings surface, plus the `pgintegration` leg if state lands in Postgres;
   - an opt-in nightly contract test that each catalog URL still answers as recorded.

## Evidence and sources

The CVE vendor strings come from one scan of the cvelistV5 midnight snapshot of 2026-12-02 (245,573 records with ids 2022–2026); the aggregate kept only the top 30 products per vendor. The working files of that scan were not kept.

Sources:
- CNA list: https://raw.githubusercontent.com/CVEProject/cve-website/dev/src/assets/data/CNAsList.json
- BSI CSAF aggregator: https://wid.cert-bund.de/.well-known/csaf-aggregator/aggregator.json
- cvelistV5 releases: https://github.com/CVEProject/cvelistV5/releases
- Cisco: https://www.cisco.com/.well-known/csaf/provider-metadata.json ; https://www.cisco.com/.well-known/csaf/changes.csv
- Arista: https://www.arista.com/en/support/advisories-notices/security-advisory-csaf ; https://www.arista.com/robots.txt
- HPE Aruba: https://csaf.arubanetworking.hpe.com/ ; https://csaf.arubanetworking.hpe.com/2025/hpe_aruba_networking_-_hpesbnw04888.json
- Fortinet: https://filestore.fortinet.com/fortiguard/rss/ir.xml
- Palo Alto: https://security.paloaltonetworks.com/.well-known/csaf/provider-metadata.json ; https://security.paloaltonetworks.com/robots.txt
- Huawei: https://www.huawei.com/.well-known/csaf/provider-metadata.json ; https://www.huawei.com/en/rss-feeds/psirt/rss
- Juniper: https://supportportal.juniper.net/knowledgerss?type=Security ; https://www.juniper.net/documentation/us/en/software/juniper-routing-director2.10.0/user-guide/topics/concept/sirt-advisories-overview.html
- MikroTik: https://cdn.mikrotik.com/web-assets/supportsec/rss.xml
- Sophos: https://www.sophos.com/en-us/security-advisories/feed
- NVIDIA: https://github.com/NVIDIA/product-security
- GitHub advisory APIs: https://api.github.com/repos/sonic-net/sonic-buildimage/security-advisories ; https://api.github.com/repos/net-snmp/net-snmp/security-advisories
- OSV: https://api.osv.dev/v1/query ; https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt
- CISA KEV: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- Dell: https://www.dell.com/support/security/en-us ; https://developer.dell.com/apis/2f1c0783-f764-474f-8247-0f3b832007d0/versions/1.0.0/docs/Introduction-to-the-Open-Vuln-Api.md
- F5 RSS status: https://community.f5.com/kb/technicalarticles/cve-who-what-where-and-when/312657
- Check Point page and feed status: https://community.checkpoint.com/t5/General-Topics/New-Security-Advisories-Page/td-p/241140
- Ruckus ownership and bulletins: https://support.ruckuswireless.com/security_bulletins/333 ; https://www.ruckusnetworks.com/blog/2024/ruckus-security-how-to-keep-your-network-up-to-date/
- VeloCloud under Arista: https://www.arista.com/en/support/advisories-notices/security-advisory/24853-security-advisory-0202 ; https://cyber.gc.ca/en/alerts-advisories/arista-networks-security-advisory-av26-751
- Versa: https://versa-networks.com/versa-security-and-trust-center ; https://versa-networks.com/blog/tag/security-bulletin
- Mist: https://www.mist.com/documentation/category/security-alerts/
- NetScaler bulletin example: https://support.citrix.com/external/article/CTX696939
