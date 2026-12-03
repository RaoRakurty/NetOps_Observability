// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Platform → Configuration → Outbound network (2026-12-03), end to end
// against a faked API: the platform administrator sets a proxy, tests a
// destination behind a TLS-inspecting gateway, sees the presented chain and
// "TLS inspection detected", confirms the CA by fingerprint, trusts it, and the
// retest connects; a tenant administrator never sees — or fetches — the page.

import { test, expect, type Page, type Route } from "@playwright/test";

const FP_INTER = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:9F:3A:01:BC";
const FP_LEAF = "11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11";

const inter = {
  subject: "CN=Versa Intermediate CA,O=Versa Networks Inc",
  subject_cn: "Versa Intermediate CA",
  subject_org: "Versa Networks Inc",
  issuer: "CN=Versa Root CA,O=Versa Networks Inc",
  issuer_cn: "Versa Root CA",
  issuer_org: "Versa Networks Inc",
  fingerprint_sha256: FP_INTER,
  not_before: "2026-01-01T00:00:00Z",
  not_after: "2030-01-01T00:00:00Z",
  is_ca: true,
  self_signed: false,
};
const leaf = { ...inter, subject_cn: "www.cisa.gov", subject_org: "", issuer_cn: "Versa Intermediate CA", fingerprint_sha256: FP_LEAF, is_ca: false };

type Srv = { view: Record<string, unknown>; reads: number; puts: unknown[]; tests: unknown[]; trusts: unknown[]; trusted: boolean };

function newServer(): Srv {
  return {
    view: {
      mode: "install",
      proxy_url: "",
      proxy_username: "",
      proxy_password_set: false,
      no_proxy: [],
      cas: [],
      in_force: { version: 1, proxy_source: "none", proxy_in_use: "", http_proxy_in_use: "", no_proxy_in_use: [], install_proxy: "", install_no_proxy: [], install_cas: [] },
      store_status: "ok",
      destinations: [
        { id: "cisa-kev", feature: "Advisories & exposures", label: "CISA Known Exploited Vulnerabilities", url: "https://www.cisa.gov/", public: true },
        { id: "openai", feature: "Iris AI models", label: "OpenAI API", url: "https://api.openai.com/", public: true },
      ],
      max_cas: 20,
      max_pem_bytes: 65536,
      doc_path: "/docs/administration/outbound-network",
    },
    reads: 0,
    puts: [],
    tests: [],
    trusts: [],
    trusted: false,
  };
}

async function boot(page: Page, platform: boolean, srv: Srv) {
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route: Route) => {
    const req = route.request();
    const p = new URL(req.url()).pathname;
    const json = (b: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(b) });
    if (p === "/api/auth/me") {
      return json(platform
        ? { username: "root", role: "admin", tenant_id: "", platform_admin: true, all_tenants: true, accessible_tenants: [], org_id: "global" }
        : { username: "ops", role: "admin", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false, org_id: "org-acme" });
    }
    if (p === "/api/scopes") return json({ scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", org_id: "org-acme", org_name: "Acme", region: "us" }], all_tenants: platform });
    if (p.startsWith("/api/platform/outbound-network")) {
      srv.reads++;
      if (!platform) return json({ error: "platform administrator only" }, 403);
    }
    if (p === "/api/platform/outbound-network") {
      if (req.method() === "PUT") {
        const b = req.postDataJSON() as { mode: string; proxy_url: string; proxy_username: string; proxy_password: string; no_proxy: string[] };
        srv.puts.push(b);
        srv.view = {
          ...srv.view,
          mode: b.mode,
          proxy_url: b.proxy_url,
          proxy_username: b.proxy_username,
          proxy_password_set: b.proxy_password !== "",
          no_proxy: b.no_proxy,
          in_force: { ...(srv.view.in_force as object), proxy_source: "settings", proxy_in_use: b.proxy_url },
          updated_by: "root",
          updated_at: "2026-12-03T09:00:00Z",
        };
      }
      return json(srv.view);
    }
    if (p === "/api/platform/outbound-network/test") {
      srv.tests.push(req.postDataJSON());
      if (srv.trusted) {
        return json({ target: "https://www.cisa.gov", host: "www.cisa.gov", ok: true, kind: "ok", stage: "done",
          message: "Connected. TLS inspection detected: the certificate was re-signed by a CA saved in Outbound network, which Correlix trusts. (through the proxy http://proxy.corp.example:3128)",
          via_proxy: "http://proxy.corp.example:3128", elapsed_ms: 80, chain: [leaf, inter], trusted_by: "inspection",
          inspection_detected: true, inspection_vendor: "Versa Networks", trust_candidates: [] });
      }
      return json({ target: "https://www.cisa.gov", host: "www.cisa.gov", ok: false, kind: "tls_untrusted", stage: "tls",
        message: "TLS inspection detected. The certificate presented for www.cisa.gov is not trusted — it was issued by Versa Intermediate CA (Versa Networks Inc). That looks like a Versa Networks inspection gateway.",
        via_proxy: "http://proxy.corp.example:3128", elapsed_ms: 60, chain: [leaf, inter], inspection_detected: true,
        inspection_vendor: "Versa Networks", trust_candidates: [inter] });
    }
    if (p === "/api/platform/outbound-network/trust") {
      const b = req.postDataJSON() as { fingerprint: string };
      srv.trusts.push(b);
      if (b.fingerprint !== FP_INTER) return json({ error: "not presented" }, 409);
      srv.trusted = true;
      srv.view = { ...srv.view, cas: [{ ...inter, state: "ok", via: "trust", added_by: "root", added_at: "2026-12-03T09:01:00Z", label: "Trusted from a test of www.cisa.gov" }] };
      return json(srv.view);
    }
    return json([]);
  });
}

test("platform administrator sets a proxy, tests, and trusts the inspection CA by fingerprint", async ({ page }) => {
  const srv = newServer();
  await boot(page, true, srv);
  await page.goto("/#/platform/outbound-network");
  await expect(page.getByRole("heading", { name: "Outbound network" })).toBeVisible();
  await expect(page.getByTestId("outbound-doc-link")).toHaveAttribute("href", "/docs/administration/outbound-network");

  await page.getByLabel("Use this proxy").check();
  await page.getByTestId("outbound-proxy-url").fill("http://proxy.corp.example:3128");
  await page.getByLabel(/^Proxy user name/).fill("svc-correlix");
  await page.getByLabel(/^Proxy password/).fill("placeholder-e2e-proxy-pass");
  await page.getByTestId("outbound-no-proxy").fill(".corp.example\n10.0.0.0/8");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("outbound-proxy-msg")).toContainText("Saved");
  await expect(page.getByTestId("outbound-source")).toContainText("saved here");
  expect(srv.puts).toHaveLength(1);
  // The password went up once and never comes back into the page.
  await expect(page.getByLabel(/^Proxy password/)).toHaveValue("");

  await page.getByRole("button", { name: "Test", exact: true }).click();
  await expect(page.getByTestId("outbound-result-headline")).toContainText("TLS inspection detected");
  await expect(page.getByTestId("outbound-chain")).toContainText("Versa Intermediate CA");
  await expect(page.getByTestId("outbound-result")).toContainText(FP_INTER);

  await page.getByRole("button", { name: "Trust this CA…" }).click();
  const confirm = page.getByRole("button", { name: "Confirm and trust" });
  await expect(confirm).toBeDisabled();
  await page.getByTestId("outbound-confirm-fp").fill("12:34:56:78");
  await expect(confirm).toBeDisabled();
  await page.getByTestId("outbound-confirm-fp").fill("9F:3A:01:BC");
  await confirm.click();
  await expect(page.getByTestId("outbound-result-headline")).toContainText("Connected");
  await expect(page.getByTestId("outbound-ca-list")).toContainText("Versa Intermediate CA");
  await expect(page.getByTestId("outbound-ca-list")).toContainText("trusted from a test");
  expect(srv.trusts).toEqual([{ destination_id: "cisa-kev", fingerprint: FP_INTER, label: "" }]);
});

test("a tenant administrator neither sees nor fetches the Outbound network page", async ({ page }) => {
  const srv = newServer();
  await boot(page, false, srv);
  await page.goto("/#/platform/outbound-network");
  await page.waitForTimeout(500);
  await expect(page.getByRole("heading", { name: "Outbound network" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Outbound network" })).toHaveCount(0);
  expect(srv.reads).toBe(0);
});
