# Vendor PSIRT advisory fixtures

Real, public advisory documents captured on 2026-12-02 for the parser and
corpus tests in `internal/advisory/{csaf,cverecord,kev,ciscolisting,corpus}`.
They were fetched with `curl -A "curl/8"` (Cisco returns 403 to browser user
agents). No credentials were used: every source is public. Huawei has no
fixture: its CSAF product directories return 401 without an account, so it is
not a CSAF source (see `docs/design/psirt-source-catalog.md`).

The files are third-party content. The tests read them as untrusted input and
never execute or render them.

"Trimmed" means the product tree was cut down to a few release trains and
hardware platforms, with every cross-reference (relationships, product_status,
scores, remediations) filtered to match. The trimmed files are still valid CSAF.
A trimmed file no longer matches the vendor's published `.sha512`, so only
untrimmed files have a sidecar.

| File | Source URL | Notes |
|---|---|---|
| `cisco-sa-iosxe-tls-dos-tvgldezl.json` (+ `.sha512`) | https://www.cisco.com/.well-known/csaf/2026/cisco-sa-iosxe-tls-dos-tvgldezl.json | Untrimmed. The real sidecar is upper-case hex. IOS-XE releases are `service_pack` leaves with no relationships. |
| `cisco-sa-phpaftershell-nov-2026-kt9pl4xe.json` (+ `.sha512`) | https://www.cisco.com/.well-known/csaf/2026/cisco-sa-phpaftershell-nov-2026-kt9pl4xe.json | Untrimmed. Has no CVSS score and is affected at product-family level with no versions. The listing rates it SIR Critical. |
| `cisco-csaf-asaftd-tunnel-dos-trimmed.json` | https://www.cisco.com/.well-known/csaf/2026/cisco-sa-asaftd-tunnel-dos-s6mgkb75.json | Kept ASA 9.16 and FTD 7.0 with 2 hardware platforms. Affected ids are `installed_on` relationships. CVE-2026-76418 is in KEV. |
| `cisco-csaf-nxos-mppe-trimmed.json` | https://www.cisco.com/.well-known/csaf/2026/cisco-sa-nxos-mppe-dhkzafgb.json | Kept 7.3(0)D1 and 9.3 with 4 hardware platforms. Shows NX-OS `9.3(7a)` spellings. |
| `cisco-csaf-iosxr-privesc-trimmed.json` | https://www.cisco.com/.well-known/csaf/2026/cisco-sa-iosxr-privesc-bf8d5u4w.json | Kept 6.5 and 7.1. Two CVEs with different affected sets. |
| `cisco-csaf-sdwan-webauth-trimmed.json` | https://www.cisco.com/.well-known/csaf/2026/cisco-sa-sdwan-webauth-xr8beuuu.json | Kept 17.2 and 20.6 (SD-WAN Manager / Viptela 20.6.1). |
| `cisco-csaf-sdwan-rpa-trimmed.json` | https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/cisco-sa-sdwan-rpa-EHchtZk/csaf/cisco-sa-sdwan-rpa-EHchtZk.json (fetched 2026-12-05) | CVE-2026-20127 (KEV). Kept 20.6 and 20.18. The text names the SD-WAN Controller, Manager and Validator; the product tree lists the Manager only. |
| `cisco-csaf-sdwan-rpa2-trimmed.json` | https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/cisco-sa-sdwan-rpa2-v69WY2SW/csaf/cisco-sa-sdwan-rpa2-v69WY2SW.json (fetched 2026-12-05) | CVE-2026-20182 (KEV). Kept 20.6 and 20.18. The tree lists the Manager and the Controller (`Cisco Catalyst SD-WAN Controller`); the text also names the Validator, which no Cisco tree lists. |
| `cisco-provider-metadata.json` | https://www.cisco.com/.well-known/csaf/provider-metadata.json | Sets `mirror_on_CSAF_aggregators: false`. |
| `cisco-publication-listing.json` | https://sec.cloudapps.cisco.com/security/center/publicationService.x?criteria=exact&cves=&keyword=&last_published_date=&limit=5&offset=0&publicationTypeIDs=1,3&securityImpactRatings=&sort=-day_sir&title= | First 2 rows of that query, plus the rows the same endpoint returned for `cves=CVE-2026-20004`, `cves=CVE-2026-76418` and `cves=CVE-2026-20040`. The endpoint is public but undocumented. |
| `paloalto-csaf-cve-2024-3400.json` | https://security.paloaltonetworks.com/.well-known/csaf/2024/cve-2024-3400.json | Untrimmed CSAF 2.1 `csaf_vex`. One product id is reused for an affected range and its fixed counterpart, and fixes follow a hotfix ladder. KEV-listed. |
| `paloalto-provider-metadata.json` | https://security.paloaltonetworks.com/.well-known/csaf/provider-metadata.json | |
| `fortinet-csaf-fg-ir-26-273.json` | https://filestore.fortinet.com/fortiguard/psirt/csaf_unauthenticated-adjacent-command-execution-via-ha_fg-ir-26-273.json | Untrimmed. Linked from the `<csaf:link>` of the FortiGuard RSS (https://filestore.fortinet.com/fortiguard/rss/ir.xml). Uses a non-standard `product` category, `FortiOS/>=a\|<=b` ranges and fixed releases in `vendor_fix` text. |
| `fortinet-csaf-fg-ir-26-193.json` | https://filestore.fortinet.com/fortiguard/psirt/csaf_sslvpn-improper-certificate-validation_fg-ir-26-193.json | Untrimmed. `FortiOS/ 8.0 all versions` is listed as known_not_affected. |
| `arista-csaf-advisory-223.json` | https://www.arista.com/assets/data/SecurityAdvisories/CSAF/arista_networks_security_advisory_223_CSAF.json | Untrimmed. Linked from the Arista CSAF RSS (https://www.arista.com/en/support/advisories-notices/security-advisory-csaf). Fetched with an 8 s gap to respect `Crawl-delay: 7`. Two CVEs, each with one `first_affected` lower bound and a fix per train. The tracking id is a phrase ("Arista Networks Security Advisory 223"). |
| `arista-csaf-advisory-225.json` | https://www.arista.com/assets/data/SecurityAdvisories/CSAF/arista_networks_security_advisory_225_CSAF.json | Untrimmed. Two fixes inside one train (4.34.7.1 and 4.34.8). |
| `hpe-networking-csaf-hpesbnw04888.json` | https://csaf.arubanetworking.hpe.com/2025/hpe_aruba_networking_-_hpesbnw04888.json | Untrimmed HPE Aruba Networking AOS-CX advisory: `vers:semver` ranges, exact fixed releases, `model_numbers`, `aggregate_severity`, 13 CVEs. HPE publishes no `.sha512` (404). |
| `cverecord-CVE-2024-21591.json` | https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/21xxx/CVE-2024-21591.json | Untrimmed Juniper CNA record with a CISA ADP SSVC container. One `lessThan` holds two bounds (`"22.4R2-S2, 22.4R3"`). |
| `cisa-kev-trimmed.json` | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | Catalog 2026.11.30, trimmed to CVE-2024-3400, CVE-2026-76418 and CVE-2026-125160. |
