# Runbook: a source or integration shows unreachable

**Symptom.** An outbound feature says it cannot reach its destination: an
advisory source shows **unreachable**, the Iris model **Test connection** fails,
a cloud connector check reports `network` / `tls_untrusted` / `proxy`, an ITSM
or TAC connector **Test** says *unreachable*, a notification **Send test**
fails. Often several at once — they share one outbound path.

**The one question this runbook answers:** is it **TLS inspection**, the
**proxy**, or the **firewall** (or DNS)? Each has a different owner and fix.

All of these features use the shared outbound layer (`internal/egress`), so the
same diagnosis applies to every one of them. Product page:
**Platform → Configuration → Outbound network** — docs
`docs-portal/docs/administration/outbound-network.md`.

## 1. Read the error the feature already gives

Every feature status maps an egress failure to one shared sentence:

| Text in the status / test result | Class | Go to |
| --- | --- | --- |
| *TLS inspection detected — the certificate presented is not trusted…* or `x509: certificate signed by unknown authority` | TLS inspection | §3 |
| *The outbound proxy refused the connection or could not be reached…*, `proxyconnect …`, `proxy refused the tunnel: …` | Proxy | §4 |
| `no such host`, `server misbehaving` | DNS | §5 |
| `i/o timeout`, `connection refused`, `no route to host` | Firewall / routing | §5 |
| `refusing to connect to non-public address … (SSRF guard)` | Private destination | §6 |

## 2. Run Test connection (the authoritative diagnosis)

As the platform administrator: **Outbound network → 3. Test connection**, pick
the destination (or type the feature's own https address — only destinations
Correlix uses, port 443, are accepted). The result names the failed **step**
(`dns`, `tcp`, `proxy`, `tls`) and, for TLS, lists the **certificates
presented** with issuer and SHA-256 fingerprint.

From the API (same thing, audited):

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"destination_id":"cisa-kev"}' https://<host>/api/platform/outbound-network/test
```

`GET /api/platform/outbound-network` → `in_force` shows the proxy in use
(`proxy_source`: `settings` | `install` | `none`), the connect-directly list, and
the installation CA file state (`install_ca_error`).

## 3. TLS inspection (certificate not trusted)

**Tell-tale:** step `tls`, kind `tls_untrusted`, and the presented chain's issuer
is NOT a public CA for a public host — e.g. `CN=Versa Intermediate CA,
O=Versa Networks Inc` for `www.cisa.gov`. The result says *TLS inspection
detected* and names the vendor when the issuer gives it away.

Confirm from the host (bypassing Correlix entirely):

```bash
openssl s_client -connect www.cisa.gov:443 -servername www.cisa.gov -showcerts </dev/null 2>/dev/null \
  | openssl x509 -noout -issuer -subject -fingerprint -sha256
# through an explicit proxy:
openssl s_client -proxy proxy.example.com:3128 -connect www.cisa.gov:443 -servername www.cisa.gov </dev/null
```

An issuer of your security vendor = inspection. **Fix:** trust the gateway's CA —
**Trust this CA…** on the test result (confirm the last 4 bytes of the
fingerprint against what the security team gives you), or upload the CA PEM
under **2. Inspection certificates**. Re-test. Never "fix" this by
turning verification off — there is no such switch, by design.

If the gateway sends only the leaf (no CA in the chain), the result says so:
get the CA PEM from the security team (or export the top certificate of the
chain from a browser on the same network) and upload it.

## 4. Proxy

**Tell-tale:** step `proxy`.

| Result | Meaning | Fix |
| --- | --- | --- |
| *could not be reached* | Wrong proxy host/port, or the proxy is down | Correct the address; `nc -vz proxy.example.com 3128` from the host |
| `407` | Proxy wants credentials, or they are wrong | Enter user name + password under **Use this proxy** (sealed) |
| `403` | Proxy policy blocks the destination | Network team allows the host (see the destination table in the docs page) |
| *did not answer the tunnel request* | Not an HTTP CONNECT proxy (e.g. SOCKS) | Use the HTTP(S) proxy address |

An internal integration that broke right after a proxy was set is going to the
proxy: add its host or `.domain` under **Connect directly to**. Private IP
literals and single-label names always go direct.

## 5. Firewall, routing or DNS (no proxy involved)

**Tell-tale:** step `dns` or `tcp` with `via_proxy` empty.

- `dns`: the api resolves via the host's resolvers (System settings). If
  internet names resolve only on the proxy, setting the proxy is the fix (the
  proxy resolves the target).
- `tcp` / timeout: something drops or refuses 443 to that host. If policy is
  "internet only through the proxy", set the proxy; otherwise the network team
  opens the destination.

```bash
# The api image is distroless (no shell): test from the host instead.
curl -sv --max-time 10 https://www.cisa.gov/ -o /dev/null          # direct
curl -sv --max-time 10 -x http://proxy.example.com:3128 https://www.cisa.gov/ -o /dev/null
```

## 6. Private destination refused

A notification / ticketing destination that resolves to a private address is
refused by the SSRF guard — through a proxy too (the target is screened before
it is handed to the proxy). Intended for a self-hosted ServiceNow/Jira/ntfy:
add it to `SSRF_ALLOWED_HOSTS` and list it under **Connect directly to**.

## 7. Still failing after the fix

- `GET /api/platform/outbound-network` → `store_status` not `ok`: the saved
  record could not be read (Postgres / vault); the last good settings stay in
  force and the read is retried every minute (log component `egress`).
- `install_ca_error` set: `OUTBOUND_HTTPS_CA_FILE` is unreadable or empty —
  re-run `install.py --egress-ca-file …`, or upload the CA on the page instead.
- The `cloud-ingest` poller (separate service) does not read the page: give it
  `HTTPS_PROXY` / `NO_PROXY` and a `REQUESTS_CA_BUNDLE` / `AWS_CA_BUNDLE` that
  holds the public CAs plus yours.
- Logs: `docker compose logs api | grep '"component":"egress"'`.

## Lab note (2026-12-03)

The lab's egress is a Versa SASE gateway re-signing as `CN=Versa Intermediate
CA, O=Versa Networks Inc`; the root is `/etc/ssl/certs/Versa-Root.pem` on the
host. Trust it once (Outbound network → upload that file, or Test
`www.cisco.com` → Trust this CA) and every outbound feature recovers.
