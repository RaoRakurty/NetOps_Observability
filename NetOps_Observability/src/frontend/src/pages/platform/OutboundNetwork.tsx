// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// OutboundNetwork — Platform → Configuration → Outbound network (2026-12-03).
//
// One place for how Correlix reaches the internet and the customer's
// integrations: the HTTPS proxy, and the CA certificates of a TLS-inspection
// gateway that re-signs outbound certificates. Every outbound feature
// (advisory sources, Iris models, cloud connectors, ITSM, notifications, NMS
// controllers) uses these settings, at once, with no restart.
//
// GATE. Every /api/platform/outbound-network route is requirePlatformAdmin
// (platform-global, CLAUDE.md §3a rule 3); the page lives in the provider-only
// Platform section and a 403 renders as "denied", never as a failure.
//
// SECURITY. Certificate verification is never turned off — there is no such
// switch. An untrusted certificate is shown (issuer, fingerprint) and the
// administrator trusts its CA only after confirming the fingerprint.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  type EgressCertInfo,
  type EgressProbeResult,
  type EgressProxyMode,
  type EgressTarget,
  type OutboundNetworkView,
} from "../../services/api";
import { httpFailure, operatorError } from "../../lib/errors";
import { fmtDateTime } from "../../lib/time";
import { PageHeader } from "../../components/kit";
import {
  OUTBOUND_DOC,
  certName,
  confirmMatches,
  fingerprintTail,
  groupDestinations,
  noProxyProblem,
  parseNoProxy,
  pemHasPrivateKey,
  probeHeadline,
  proxyProblem,
  sourceLine,
} from "./outboundNetworkModel";

type Load =
  | { kind: "loading" }
  | { kind: "denied" }
  | { kind: "error"; message: string }
  | { kind: "ready"; data: OutboundNetworkView };

type Msg = { tone: "good" | "bad"; text: string } | null;

const toneColor = { good: "var(--good)", bad: "var(--bad)" } as const;
const panel = { padding: "12px 14px", marginBottom: 14 } as const;
const h3 = { margin: "0 0 8px", fontSize: 16 } as const;
const input = { fontSize: 14, padding: "6px 8px", width: "100%", maxWidth: 520 } as const;

function Note({ msg, testId }: { msg: Msg; testId: string }) {
  if (!msg) return null;
  return (
    <span data-testid={testId} role={msg.tone === "bad" ? "alert" : "status"} style={{ color: toneColor[msg.tone] }}>
      {msg.text}
    </span>
  );
}

function CertRow({ c }: { c: EgressCertInfo }) {
  return (
    <>
      <div>
        <strong>{certName(c)}</strong>
      </div>
      <div className="fact-line">
        Issued by {c.issuer_cn}
        {c.issuer_org ? ` (${c.issuer_org})` : ""} · valid until {fmtDateTime(c.not_after)}
      </div>
      <div className="fact-line" style={{ fontFamily: "var(--font-mono, monospace)", wordBreak: "break-all" }}>
        SHA-256 {c.fingerprint_sha256}
      </div>
    </>
  );
}

export default function OutboundNetwork() {
  const [load, setLoad] = useState<Load>({ kind: "loading" });
  // proxy form
  const [mode, setMode] = useState<EgressProxyMode>("install");
  const [proxyURL, setProxyURL] = useState("");
  const [user, setUser] = useState("");
  const [password, setPassword] = useState("");
  const [clearPassword, setClearPassword] = useState(false);
  const [noProxyText, setNoProxyText] = useState("");
  const [proxyMsg, setProxyMsg] = useState<Msg>(null);
  // CA form
  const [pem, setPem] = useState("");
  const [label, setLabel] = useState("");
  const [caMsg, setCaMsg] = useState<Msg>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  // test
  const [destId, setDestId] = useState("");
  const [freeURL, setFreeURL] = useState("");
  const [result, setResult] = useState<EgressProbeResult | null>(null);
  const [lastTarget, setLastTarget] = useState<EgressTarget | null>(null);
  const [testMsg, setTestMsg] = useState<Msg>(null);
  const [confirmFor, setConfirmFor] = useState<EgressCertInfo | null>(null);
  const [confirmText, setConfirmText] = useState("");
  const [busy, setBusy] = useState(false);

  const adopt = useCallback((data: OutboundNetworkView) => {
    setLoad({ kind: "ready", data });
    setMode(data.mode);
    setProxyURL(data.proxy_url);
    setUser(data.proxy_username);
    setPassword("");
    setClearPassword(false);
    setNoProxyText(data.no_proxy.join("\n"));
    setDestId((cur) => cur || data.destinations[0]?.id || "");
  }, []);

  const refresh = useCallback(async () => {
    try {
      adopt(await api.outboundNetwork());
    } catch (e) {
      if (httpFailure(e)?.status === 403) setLoad({ kind: "denied" });
      else setLoad({ kind: "error", message: operatorError(e, "The outbound network settings could not be read.") });
    }
  }, [adopt]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const noProxy = useMemo(() => parseNoProxy(noProxyText), [noProxyText]);
  const badNoProxy = useMemo(() => noProxy.filter((e) => noProxyProblem(e) !== ""), [noProxy]);
  const proxyBad = mode === "manual" ? proxyProblem(proxyURL) : "";

  if (load.kind === "loading") return <div className="empty">Loading…</div>;
  if (load.kind === "denied") return <div className="empty">Only the platform administrator can change the outbound network settings.</div>;
  if (load.kind === "error") return <div className="empty" role="alert">{load.message}</div>;
  const v = load.data;

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    try {
      await fn();
    } finally {
      setBusy(false);
    }
  };

  const saveProxy = () =>
    run(async () => {
      setProxyMsg(null);
      try {
        adopt(
          await api.saveOutboundNetwork({
            mode,
            proxy_url: proxyURL.trim(),
            proxy_username: user.trim(),
            proxy_password: password,
            clear_proxy_password: clearPassword,
            no_proxy: noProxy,
          }),
        );
        setProxyMsg({ tone: "good", text: "Saved. Every outbound feature uses it now." });
      } catch (e) {
        setProxyMsg({ tone: "bad", text: operatorError(e, "Not saved. The settings in use did not change.") });
      }
    });

  const addCA = () =>
    run(async () => {
      setCaMsg(null);
      if (pemHasPrivateKey(pem)) {
        setCaMsg({ tone: "bad", text: "That text contains a PRIVATE KEY. Never paste a key here — only the CA certificate." });
        return;
      }
      try {
        adopt(await api.addOutboundCA(pem, label.trim()));
        setPem("");
        setLabel("");
        setCaMsg({ tone: "good", text: "Trusted. Outbound connections accept certificates this CA signs, from now on." });
      } catch (e) {
        setCaMsg({ tone: "bad", text: operatorError(e, "Not added.") });
      }
    });

  const removeCA = (fp: string) =>
    run(async () => {
      setCaMsg(null);
      try {
        adopt(await api.removeOutboundCA(fp));
        setCaMsg({ tone: "good", text: "Removed. Certificates it signs are no longer trusted." });
      } catch (e) {
        setCaMsg({ tone: "bad", text: operatorError(e, "Not removed.") });
      }
    });

  const readFile = async (f: File | undefined) => {
    if (!f) return;
    if (f.size > v.max_pem_bytes) {
      setCaMsg({ tone: "bad", text: `That file is larger than ${Math.round(v.max_pem_bytes / 1024)} KiB.` });
      return;
    }
    setPem(await f.text());
  };

  const test = (target: EgressTarget) =>
    run(async () => {
      setTestMsg(null);
      setResult(null);
      setConfirmFor(null);
      try {
        const r = await api.testOutbound(target);
        setResult(r);
        setLastTarget(target);
      } catch (e) {
        setTestMsg({ tone: "bad", text: operatorError(e, "The test could not run.") });
      }
    });

  const trust = (c: EgressCertInfo) =>
    run(async () => {
      if (!lastTarget) return;
      setTestMsg(null);
      try {
        adopt(await api.trustOutboundCA(lastTarget, c.fingerprint_sha256));
        setConfirmFor(null);
        setConfirmText("");
        setTestMsg({ tone: "good", text: `Trusted ${certName(c)}. Testing again…` });
        const r = await api.testOutbound(lastTarget);
        setResult(r);
      } catch (e) {
        setTestMsg({ tone: "bad", text: operatorError(e, "Not trusted.") });
      }
    });

  const inForce = v.in_force;
  return (
    <div className="outbound-network-page" style={{ fontSize: 14, maxWidth: 1000 }}>
      <PageHeader icon="external" title="Outbound network" />
      <p style={{ margin: "0 0 8px" }}>
        How Correlix reaches the internet and your integrations — vendor advisory sources, Iris AI models, cloud
        connectors, ticketing, notifications and NMS controllers. Set a proxy if your network requires one, and trust
        your TLS-inspection gateway's certificate authority if it re-signs outbound certificates. Changes apply at once.
      </p>
      <p className="fact-line" style={{ margin: "0 0 12px" }}>
        Certificate checking is never turned off. Trusted CAs here apply to outbound connections only, never to
        Correlix's internal service connections.{" "}
        <a href={OUTBOUND_DOC} target="_blank" rel="noreferrer" data-testid="outbound-doc-link">
          Read: Outbound network, proxies &amp; TLS inspection
        </a>
      </p>

      {v.store_status !== "ok" && (
        <div className="cc-panel" role="alert" style={{ ...panel, borderColor: "var(--warn)" }} data-testid="outbound-store-banner">
          The saved settings could not be read{v.store_status === "stale" ? "; the last good settings stay in use" : "; the installation settings are in use"}.
          Correlix retries every minute.
        </div>
      )}

      <section className="cc-panel" style={panel} aria-labelledby="ob-proxy">
        <h3 id="ob-proxy" style={h3}>1. Proxy</h3>
        <div className="fact-line" data-testid="outbound-source" style={{ marginBottom: 8 }}>
          {sourceLine(inForce)}
          {inForce.proxy_problem ? ` ${inForce.proxy_problem}` : ""}
        </div>
        <fieldset style={{ border: 0, padding: 0, margin: "0 0 8px" }}>
          <legend className="sr-only">How Correlix reaches the internet</legend>
          {(
            [
              ["install", `Use the installation's settings${inForce.install_proxy ? ` (${inForce.install_proxy})` : " (none set — direct)"}`],
              ["direct", "Connect directly (no proxy)"],
              ["manual", "Use this proxy"],
            ] as Array<[EgressProxyMode, string]>
          ).map(([m, text]) => (
            <label key={m} style={{ display: "block", margin: "4px 0" }}>
              <input type="radio" name="ob-mode" value={m} checked={mode === m} onChange={() => setMode(m)} /> {text}
            </label>
          ))}
        </fieldset>
        {mode === "manual" && (
          <div style={{ display: "grid", gap: 8, marginBottom: 8 }}>
            <label>
              Proxy address
              <input
                style={input}
                data-testid="outbound-proxy-url"
                placeholder="http://proxy.example.com:3128"
                value={proxyURL}
                onChange={(e) => setProxyURL(e.target.value)}
                spellCheck={false}
              />
            </label>
            {proxyBad && (
              <div role="alert" style={{ color: "var(--bad)" }} data-testid="outbound-proxy-problem">
                {proxyBad}
              </div>
            )}
            <label>
              Proxy user name (optional)
              <input style={input} value={user} onChange={(e) => setUser(e.target.value)} autoComplete="off" />
            </label>
            <label>
              Proxy password (optional){v.proxy_password_set ? " — a password is saved; leave blank to keep it" : ""}
              <input
                style={input}
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="new-password"
              />
            </label>
            {v.proxy_password_set && (
              <label>
                <input type="checkbox" checked={clearPassword} onChange={(e) => setClearPassword(e.target.checked)} /> Remove the
                saved password
              </label>
            )}
          </div>
        )}
        {mode !== "direct" && (
          <label style={{ display: "block", marginBottom: 8 }}>
            Connect directly to (one per line: host names, .domains, IP addresses or CIDR ranges)
            {mode === "install" ? " — the installation's list is used in this mode" : ""}
            <textarea
              data-testid="outbound-no-proxy"
              value={noProxyText}
              disabled={mode === "install"}
              onChange={(e) => setNoProxyText(e.target.value)}
              rows={4}
              spellCheck={false}
              style={{ ...input, fontFamily: "var(--font-mono, monospace)", display: "block" }}
            />
          </label>
        )}
        {badNoProxy.length > 0 && mode === "manual" && (
          <ul role="alert" style={{ color: "var(--bad)", margin: "6px 0", paddingLeft: 18 }}>
            {badNoProxy.map((e) => (
              <li key={e}>
                {e} — {noProxyProblem(e)}
              </li>
            ))}
          </ul>
        )}
        <p className="fact-line" style={{ margin: "0 0 8px" }}>
          Private addresses, localhost and single-word names (Correlix's own services) always connect directly.
        </p>
        <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
          <button
            className="btn"
            style={{ fontSize: 14 }}
            disabled={busy || proxyBad !== "" || (mode === "manual" && badNoProxy.length > 0)}
            onClick={() => void saveProxy()}
          >
            {busy ? "Saving…" : "Save"}
          </button>
          <Note msg={proxyMsg} testId="outbound-proxy-msg" />
        </div>
        {v.updated_by && v.updated_at && (
          <div className="fact-line" style={{ marginTop: 6 }}>
            Last changed by {v.updated_by} on {fmtDateTime(v.updated_at)}.
          </div>
        )}
      </section>

      <section className="cc-panel" style={panel} aria-labelledby="ob-cas">
        <h3 id="ob-cas" style={h3}>2. Inspection certificates</h3>
        <p style={{ margin: "0 0 8px" }}>
          If your network inspects TLS (Zscaler, Netskope, Palo Alto, Fortinet, Versa and similar), Correlix sees
          certificates signed by your gateway's CA instead of the public one. Add that CA here. It is added to the
          trusted set — the public CAs stay trusted.
        </p>
        {v.cas.length === 0 && inForce.install_cas.length === 0 && (
          <div className="fact-line" data-testid="outbound-no-cas">No inspection CA is trusted.</div>
        )}
        {v.cas.length > 0 && (
          <ul data-testid="outbound-ca-list" style={{ listStyle: "none", padding: 0, margin: "0 0 10px" }}>
            {v.cas.map((c) => (
              <li key={c.fingerprint_sha256} style={{ borderTop: "1px solid var(--border)", padding: "8px 0" }}>
                <CertRow c={c} />
                <div className="fact-line">
                  {c.label ? `${c.label} · ` : ""}
                  {c.via === "trust" ? "trusted from a test" : "uploaded"}
                  {c.added_by ? ` by ${c.added_by}` : ""}
                  {c.added_at ? ` on ${fmtDateTime(c.added_at)}` : ""}
                  {c.state === "expired" && <strong style={{ color: "var(--bad)" }}> · EXPIRED — replace it</strong>}
                  {c.state === "expiring" && <strong style={{ color: "var(--warn)" }}> · expires within 30 days</strong>}
                </div>
                <button
                  className="btn-ghost"
                  style={{ fontSize: 14, marginTop: 4 }}
                  disabled={busy}
                  onClick={() => void removeCA(c.fingerprint_sha256)}
                >
                  Remove
                </button>
              </li>
            ))}
          </ul>
        )}
        {inForce.install_cas.length > 0 && (
          <div style={{ margin: "0 0 10px" }} data-testid="outbound-install-cas">
            <div className="fact-line">From the installation ({inForce.install_ca_file}) — change it with the installer:</div>
            {inForce.install_cas.map((c) => (
              <div key={c.fingerprint_sha256} style={{ padding: "6px 0" }}>
                <CertRow c={c} />
              </div>
            ))}
          </div>
        )}
        {inForce.install_ca_error && (
          <div role="alert" style={{ color: "var(--bad)", marginBottom: 8 }}>
            The installation's CA file ({inForce.install_ca_file}) is {inForce.install_ca_error}.
          </div>
        )}
        <label style={{ display: "block", marginBottom: 6 }}>
          Paste the CA certificate (PEM text starting with -----BEGIN CERTIFICATE-----), or choose a file
          <textarea
            data-testid="outbound-ca-pem"
            value={pem}
            onChange={(e) => {
              setPem(e.target.value);
              setCaMsg(null);
            }}
            rows={5}
            spellCheck={false}
            style={{ ...input, maxWidth: 620, fontFamily: "var(--font-mono, monospace)", display: "block" }}
          />
        </label>
        <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap", marginBottom: 6 }}>
          <input
            ref={fileRef}
            type="file"
            accept=".pem,.crt,.cer,text/plain"
            aria-label="CA certificate file"
            onChange={(e) => void readFile(e.target.files?.[0])}
          />
          <label>
            Label (optional){" "}
            <input style={{ ...input, width: 260 }} value={label} onChange={(e) => setLabel(e.target.value)} />
          </label>
        </div>
        <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
          <button className="btn" style={{ fontSize: 14 }} disabled={busy || pem.trim() === ""} onClick={() => void addCA()}>
            Trust this certificate
          </button>
          <Note msg={caMsg} testId="outbound-ca-msg" />
        </div>
        <p className="fact-line" style={{ margin: "8px 0 0" }}>
          Only CA certificates are accepted (no server certificates, no private keys), at most {v.max_cas}.
        </p>
      </section>

      <section className="cc-panel" style={panel} aria-labelledby="ob-test">
        <h3 id="ob-test" style={h3}>3. Test connection</h3>
        <p style={{ margin: "0 0 8px" }}>
          Connects to a destination through the settings above and says where it fails: name lookup, connection, the
          proxy, or the certificate.
        </p>
        <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap", marginBottom: 8 }}>
          <label>
            Destination{" "}
            <select data-testid="outbound-dest" value={destId} onChange={(e) => setDestId(e.target.value)} style={{ fontSize: 14 }}>
              {groupDestinations(v).map(([feature, ds]) => (
                <optgroup key={feature} label={feature}>
                  {ds.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.label} — {d.url}
                    </option>
                  ))}
                </optgroup>
              ))}
            </select>
          </label>
          <button className="btn" style={{ fontSize: 14 }} disabled={busy || !destId} onClick={() => void test({ destination_id: destId })}>
            {busy ? "Testing…" : "Test"}
          </button>
        </div>
        <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap", marginBottom: 8 }}>
          <label>
            Or an address{" "}
            <input
              style={{ ...input, width: 360 }}
              placeholder="https://yourcompany.service-now.com"
              value={freeURL}
              onChange={(e) => setFreeURL(e.target.value)}
              spellCheck={false}
            />
          </label>
          <button className="btn-ghost" style={{ fontSize: 14 }} disabled={busy || !freeURL.trim()} onClick={() => void test({ url: freeURL.trim() })}>
            Test this address
          </button>
        </div>
        <Note msg={testMsg} testId="outbound-test-msg" />
        {result && (
          <div
            data-testid="outbound-result"
            className="cc-panel"
            style={{ padding: "10px 12px", marginTop: 8, borderColor: result.ok ? "var(--good)" : "var(--bad)" }}
          >
            <div style={{ fontSize: 16, fontWeight: 600, color: result.ok ? "var(--good)" : "var(--bad)" }} data-testid="outbound-result-headline">
              {probeHeadline(result)}
            </div>
            <div style={{ margin: "4px 0" }}>{result.message}</div>
            <div className="fact-line">
              {result.host} · step: {result.stage} · {result.elapsed_ms} ms{result.via_proxy ? ` · through ${result.via_proxy}` : " · direct"}
            </div>
            {result.detail && <div className="fact-line" style={{ wordBreak: "break-all" }}>Detail: {result.detail}</div>}
            {result.chain.length > 0 && (
              <div style={{ marginTop: 8 }}>
                <div style={{ fontWeight: 600 }}>Certificates presented</div>
                <ol style={{ margin: "4px 0", paddingLeft: 20 }} data-testid="outbound-chain">
                  {result.chain.map((c) => (
                    <li key={c.fingerprint_sha256} style={{ marginBottom: 6 }}>
                      <CertRow c={c} />
                    </li>
                  ))}
                </ol>
              </div>
            )}
            {!result.ok && result.trust_candidates.length > 0 && (
              <div style={{ marginTop: 8 }} data-testid="outbound-trust">
                <div style={{ fontWeight: 600 }}>Trust this CA?</div>
                <p className="fact-line" style={{ margin: "2px 0 6px" }}>
                  Only if it is your organization's inspection gateway. Check the fingerprint with your security team first.
                </p>
                {result.trust_candidates.map((c) => (
                  <div key={c.fingerprint_sha256} style={{ marginBottom: 8 }}>
                    <CertRow c={c} />
                    {confirmFor?.fingerprint_sha256 === c.fingerprint_sha256 ? (
                      <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", marginTop: 4 }}>
                        <label>
                          Type the last 4 bytes of the fingerprint ({fingerprintTail(c.fingerprint_sha256).replace(/[0-9A-F]/g, "•")}) to confirm{" "}
                          <input
                            data-testid="outbound-confirm-fp"
                            style={{ ...input, width: 160, fontFamily: "var(--font-mono, monospace)" }}
                            value={confirmText}
                            onChange={(e) => setConfirmText(e.target.value)}
                            spellCheck={false}
                          />
                        </label>
                        <button
                          className="btn"
                          style={{ fontSize: 14 }}
                          disabled={busy || !confirmMatches(confirmText, c.fingerprint_sha256)}
                          onClick={() => void trust(c)}
                        >
                          Confirm and trust
                        </button>
                        <button className="btn-ghost" style={{ fontSize: 14 }} onClick={() => setConfirmFor(null)}>
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button
                        className="btn-ghost"
                        style={{ fontSize: 14, marginTop: 4 }}
                        disabled={busy}
                        onClick={() => {
                          setConfirmFor(c);
                          setConfirmText("");
                        }}
                      >
                        Trust this CA…
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
