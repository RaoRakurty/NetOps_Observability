---
title: Outbound network, proxies & TLS inspection
sidebar_label: Outbound network
description: Make every outbound feature work behind an HTTPS proxy or a TLS-inspection gateway — set the proxy, trust your inspection CA, test a destination and trust its CA by fingerprint — from Platform → Configuration → Outbound network.
page_type: task
sidebar_position: 24
---

# Outbound network, proxies & TLS inspection

**Platform → Configuration → Outbound network** sets how Correlix reaches the
internet and your integrations. Every feature that connects out uses it: vendor
advisory sources, Iris AI models, cloud connectors, ticketing, notifications, NMS
controllers and the BGP registry lookups. A change applies at once, with no
restart.

Two things commonly stop those features on a corporate network:

- **An HTTPS proxy.** The firewall allows the internet only through a proxy.
  Without it, connections time out or are refused.
- **TLS inspection.** A gateway (Zscaler, Netskope, Palo Alto, Fortinet, Versa,
  Blue Coat and similar) decrypts outbound HTTPS and re-signs every certificate
  with its own certificate authority (CA). Correlix does not know that CA, so
  every connection fails with *certificate signed by unknown authority*.

Only the platform administrator sees this page. Organisation and tenant
administrators do not.

## What Correlix connects to

Every destination is HTTPS on TCP 443, and each is used only when its feature is
on.

| Feature | Destinations | Why |
| --- | --- | --- |
| Advisories & exposures | `www.cisco.com`, `sec.cloudapps.cisco.com`, `filestore.fortinet.com`, `security.paloaltonetworks.com`, `www.arista.com`, `csaf.arubanetworking.hpe.com`, `raw.githubusercontent.com` (CVE records), `www.cisa.gov` (KEV) | Vendor security advisories matched to your devices. On unless **Vendor advisory sync** is turned off on the Features page. |
| Iris AI models | `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com` | Model-backed Iris, when the add-on is licensed and **Iris AI models** is on. |
| Notifications | `hooks.slack.com`, `events.pagerduty.com`, `api.twilio.com`, `ntfy.sh` (or your server), your Teams webhook host, AWS SNS | The channels you configure. |
| Ticketing / ITSM | Your ServiceNow instance (`*.service-now.com`), Jira (`*.atlassian.net`), vendor TAC case portals | The connectors you configure. |
| Cloud connectors | `login.microsoftonline.com`, `management.azure.com`, `sts.amazonaws.com` and regional AWS endpoints, `oauth2.googleapis.com` | Cloud account trust checks and credential exchange. |
| NMS controllers | Your controller's address (on-premises or cloud-hosted) | Controller polling. |
| BGP registry lookups | `stat.ripe.net`, `rdap.arin.net`, geofeed hosts named in registry records | The BGP views. |

Email uses your SMTP relay directly (SMTP does not go through an HTTPS proxy),
but a relay whose certificate your gateway re-signs is verified against the
inspection CAs too.

## Before you begin

- The proxy address, for example `http://proxy.example.com:3128`, and a user name
  and password if it asks for one.
- Your inspection gateway's CA certificate as PEM text (it starts with
  `-----BEGIN CERTIFICATE-----`). Your security team has it. You can also export
  it from a browser on the same network: open any https site, view the
  certificate, select the top certificate of the chain, and export it as
  Base-64 / PEM.

## Steps

### Step 1 - Set the proxy

1. Go to **Platform → Configuration → Outbound network**.
2. Read the line under **1. Proxy**. It says which proxy is in use now: the
   installation's, the one saved here, or none.
3. Choose one:
   - **Use the installation's settings** — the proxy given to the installer, if
     any. This is the default.
   - **Connect directly (no proxy)** — ignore any installation proxy.
   - **Use this proxy** — enter the address, and the user name and password if
     the proxy needs them.
4. Under **Connect directly to**, list the hosts that must not go through the
   proxy: your internal ServiceNow, an on-premises controller, an internal
   domain. One per line: a host name, a `.domain` (covers every name under it),
   an IP address or a CIDR range.
5. Select **Save**.

Private addresses (10.x, 172.16–31.x, 192.168.x, link-local), `localhost` and
single-word names such as Correlix's own services always connect directly. The
proxy password is sealed with the platform key and never shown again; leave the
field blank to keep it.

### Step 2 - Trust your inspection CA

1. Under **2. Inspection certificates**, paste the CA certificate or
   choose the file.
2. Add a label, for example *Head-office Zscaler*.
3. Select **Trust this certificate**.

The page lists each trusted CA with its subject, issuer, SHA-256 fingerprint and
expiry date, and warns 30 days before it expires.

Correlix accepts only CA certificates. A server certificate, an expired
certificate, a file over 64 KiB and anything containing a private key are
refused. If you pasted a private key by mistake, treat it as exposed.

### Step 3 - Test connection, and trust a CA from the result

1. Under **3. Test connection**, pick a destination and select **Test**. You can
   also type the address of a destination Correlix uses, such as your
   `https://yourcompany.service-now.com`.
2. Read the result. It names the step that failed:

   | Result | Meaning |
   | --- | --- |
   | **Connected** | The connection works. *TLS inspection detected (trusted)* means a CA you trusted verified it. |
   | **TLS inspection detected — certificate not trusted** | Something in the path re-signs certificates with a CA Correlix does not trust. The certificates presented are listed. |
   | **Proxy error** | The proxy could not be reached, asked for a password (407) or refused the destination (403). |
   | **Name not resolved (DNS)** | This server cannot resolve the name. If names resolve only through your proxy, set the proxy. |
   | **Could not connect (TCP)** or **Timed out** | A firewall refuses or drops the connection. Set the proxy, or ask for the destination to be allowed. |

3. When inspection is detected, the result lists the CA certificates the gateway
   presented. Compare the fingerprint with the one your security team gives you,
   then select **Trust this CA…**, type the last four bytes of the fingerprint,
   and select **Confirm and trust**. The test runs again.

Correlix takes the certificate from a fresh connection, not from the page, and
records who trusted it in the audit log.

## Result

Every outbound feature uses the proxy and the trusted CAs from the next
connection. Features that showed *TLS inspection detected — trust your
inspection CA in Platform → Configuration → Outbound network* recover on their
next attempt: the advisory sources at their next read, and each feature's own
**Test** button answers at once.

## What Correlix never does

- **It never turns certificate checking off.** There is no "insecure" switch. A
  certificate is either signed by a public CA or by a CA you trusted here.
- **It never trusts these CAs for its own services.** The inspection CAs are
  added for outbound connections only. Connections between Correlix's own
  services keep their own private CA.
- **It never replaces the public CAs.** Your CAs are added to the system trust
  store; sites with public certificates keep working.
- **It never sends internal traffic to the proxy**, and it keeps refusing
  private addresses for notification and ticketing destinations unless they are
  allowed with `SSRF_ALLOWED_HOSTS`.

## Installation defaults

The installer can set the same things, so a new installation works from the
first minute:

```bash
python3 scripts/install.py --https-proxy http://proxy.example.com:3128 \
  --no-proxy .corp.example,10.0.0.0/8 \
  --egress-ca-file /path/to/inspection-ca.pem
```

| Setting | Variable | Notes |
| --- | --- | --- |
| Proxy | `EGRESS_HTTPS_PROXY` | No user name or password: enter those on the page. |
| Connect directly to | `EGRESS_NO_PROXY` | Comma-separated. |
| Inspection CA | `OUTBOUND_HTTPS_CA_FILE` | The installer copies the file to `data/api/egress/inspection-ca.pem`. Listed on the page as *From the installation*. |

If you never open the page, the standard `HTTPS_PROXY`, `HTTP_PROXY` and
`NO_PROXY` variables of the api container are honoured as defaults. Precedence:
the page's choice wins, then `EGRESS_*`, then the standard variables. Trusted
CAs from the page and from `OUTBOUND_HTTPS_CA_FILE` are both used.

The `cloud-ingest` poller is a separate service and does not read this page yet.
It honours `HTTPS_PROXY` and `NO_PROXY` set on its container, and its CA bundle
comes from `REQUESTS_CA_BUNDLE` or `AWS_CA_BUNDLE`, which replace the system
bundle, so point them at a file holding the public CAs plus yours.

## Air-gapped sites

With no route to the internet at all, turn off the features that need one
instead of configuring a proxy:

- Turn off **Vendor advisory sync** on the Features page and use the offline
  advisory feed (`data/vuln/advisories.csv`, prepared with
  `scripts/vuln-feed-prepare.py`). See
  [Advisories & Exposures](/security/vulnerabilities#the-legacy-offline-feed).
- Iris answers from evidence without a model.
- Point notifications and ticketing at internal systems, listed under **Connect
  directly to** if a proxy is set.

See [Install in an air-gapped environment](/deploy/install-air-gapped).

## Troubleshooting

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| A source or test says *certificate signed by unknown authority* or *TLS inspection detected* | Your gateway re-signs TLS | Test the destination here and trust the CA it presents, or upload the CA. |
| *Proxy error* with 407 | The proxy needs a password, or the saved one is wrong | Enter the user name and password under **Use this proxy**. |
| *Proxy error* with 403 | The proxy's policy blocks the destination | Ask your network team to allow the host in the table above. |
| *Timed out* to every destination | The firewall allows the internet only through a proxy | Set the proxy. |
| *Name not resolved* | This server has no internet DNS | Set the proxy (the proxy resolves names), or fix DNS in [System settings](/administration/system-settings). |
| An internal integration broke after a proxy was set | Its host goes to the proxy | Add the host or its `.domain` under **Connect directly to**. |
| *Refused: private address* | A notification or ticketing destination resolves to a private address | Allow it with `SSRF_ALLOWED_HOSTS`. |
| Worked, then failed months later | The inspection CA expired or the gateway changed CA | Test again and trust the new CA; remove the old one. |
| The page says the saved settings could not be read | The settings store is unavailable | The last good settings stay in use; Correlix retries every minute. |

For a step-by-step diagnosis on the host, see the runbook
`docs/runbooks/source-or-integration-unreachable.md` in the repository.

## Related

- [Connectivity requirements](/reference/connectivity-requirements)
- [Install Correlix on a Linux host](/deploy/install-linux#behind-a-proxy-or-tls-inspection)
- [Advisories & Exposures](/security/vulnerabilities)
- [Set up Iris](/iris-ai/setup)
- [Configure a notification channel](/incident-response/notifications)
- [Connect ServiceNow or Jira](/incident-response/integrations)
- [Monitor cloud accounts](/monitoring/cloud)
- [Connect a vendor controller](/infrastructure/nms-integrations)
