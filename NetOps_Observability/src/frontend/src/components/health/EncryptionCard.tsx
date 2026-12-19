// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// EncryptionCard — "Encryption and certificates" on Stack Health (owner decision
// 2026-12-14: this replaced the Transport Security page). It answers two
// questions: is traffic between Correlix's own services encrypted, and which
// certificate runs out next. Platform administrators only, like the page.

import Icon from "../Icon";
import AskIris from "../AskIris";
import { StatusChip } from "../kit";
import { fmtAgoWords } from "../../pages/dataProtection.model";
import {
  ENCRYPTION_DOC,
  certificateState,
  checkRows,
  expiryDay,
  oldestCheck,
  readEncryption,
  sortCertificates,
} from "./encryption.model";

export default function EncryptionCard({ raw, now }: { raw: unknown; now: number }) {
  const h = readEncryption(raw);
  const checks = h ? checkRows(h) : [];
  const checked = h ? fmtAgoWords(oldestCheck(h.endpoints), now) : null;
  return (
    <section className="card sh-card enc" data-section="encryption" aria-label="Encryption and certificates">
      <div className="pw-head">
        <span className="pw-head-icon"><Icon name="lock" size={18} /></span>
        <div>
          <h2>Encryption and certificates<AskIris topic="tls.certificates" label="Encryption and certificates" /></h2>
        </div>
      </div>

      {!h ? (
        <p className="enc-line">The certificate list could not be read. It is tried again every 15 seconds.</p>
      ) : !h.enabled ? (
        <p className="enc-line">
          <StatusChip kind="warn" label="Off" /> Traffic between Correlix services is not encrypted.{" "}
          <a href={ENCRYPTION_DOC} target="_blank" rel="noopener noreferrer">Turn on encryption</a>
        </p>
      ) : (
        <>
          <ul className="enc-list">
            {sortCertificates(h.endpoints).map((e) => {
              const st = certificateState(e.state);
              const day = expiryDay(e.not_after);
              return (
                <li key={e.name} data-state={e.state}>
                  <span className="enc-name">{e.label}</span>
                  <StatusChip kind={st.kind} label={st.text} />
                  <span className="enc-day">{day ? `${e.state === "expired" ? "Expired" : "Expires"} ${day}` : "Expiry unknown"}</span>
                </li>
              );
            })}
          </ul>
          <p className="enc-line enc-muted">{checked ? `Checked ${checked}.` : "The first check has not finished."}</p>
        </>
      )}

      {h && h.findings === undefined && <p className="enc-line">The security checks could not be read.</p>}
      {checks.length > 0 && (
        <>
          <h3>Needs attention</h3>
          <ul className="enc-checks">
            {checks.map((c) => (
              <li key={c.rule}>
                <span>{c.text}</span>
                <span className="enc-muted">{c.fix} <span className="mono">{c.rule}</span></span>
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
