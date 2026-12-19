// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { useState } from "react";
import SnmpCredentials from "./SnmpCredentials";
import SnmpConfigGenerator from "./SnmpConfigGenerator";
import { useAuth } from "../hooks/useAuth";

// SnmpProfileManager — the SNMP logins Correlix polls with, and (platform
// administrators only, since the server refuses anyone else) the commands that
// set a device up for one.
//
// The vendor metric library that used to sit here was removed on 2026-12-14: it
// saved to a file no poller read, so a metric added there was never collected.
// What is polled is the collector's own profile set (collectors/profiles.go).
type Pane = "credentials" | "generate";

export default function SnmpProfileManager() {
  const { user } = useAuth();
  const platform = !!user?.platform_admin;
  const [pane, setPane] = useState<Pane>("credentials");
  const panes: { id: Pane; label: string }[] = [
    { id: "credentials", label: "Credentials" },
    ...(platform ? [{ id: "generate" as Pane, label: "Set up a device" }] : []),
  ];
  const shown = platform ? pane : "credentials";
  return (
    <>
      <div className="card" style={{ paddingTop: 12, paddingBottom: 12 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
          <h2 style={{ margin: 0, fontSize: 16 }}>SNMP</h2>
          {panes.length > 1 && (
            <div className="seg" style={{ display: "inline-flex", gap: 4, background: "var(--hover)", borderRadius: 8, padding: 3 }}>
              {panes.map((p) => (
                <button
                  key={p.id}
                  onClick={() => setPane(p.id)}
                  className={shown === p.id ? "btn accent" : "btn"}
                  style={{ border: "none", background: shown === p.id ? undefined : "transparent" }}
                >
                  {p.label}
                </button>
              ))}
            </div>
          )}
        </div>
        {/* SNMP credentials live in ONE place: subnet discovery has none of its
            own and tries the platform-owned profiles here, in name order. */}
        <p style={{ margin: "8px 0 0", color: "var(--muted)", fontSize: 14 }}>
          <a href="#/admin/discovery/scan">Network Scan</a> tries the platform&apos;s profiles in name order
          and links each device it finds to the one that answered.
        </p>
      </div>
      {shown === "credentials" ? <SnmpCredentials /> : <SnmpConfigGenerator />}
    </>
  );
}
