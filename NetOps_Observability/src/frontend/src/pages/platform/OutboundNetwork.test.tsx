// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import type { EgressCertInfo, EgressProbeResult, OutboundNetworkView } from "../../services/api";
import {
  confirmMatches,
  fingerprintTail,
  noProxyProblem,
  parseNoProxy,
  pemHasPrivateKey,
  probeHeadline,
  proxyProblem,
  sourceLine,
} from "./outboundNetworkModel";

// A key-SHAPED block assembled at run time: no key-like literal in the history (gitleaks).
const fakeKey = (kind: string) => `${"-".repeat(5)}BEGIN ${kind}${"-".repeat(5)}\nAAAA\n${"-".repeat(5)}END ${kind}${"-".repeat(5)}`;

const FP_INTER = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:9F:3A:01:BC";
const FP_LEAF = "11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11";

const cert = (o: Partial<EgressCertInfo> = {}): EgressCertInfo => ({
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
  ...o,
});

const view = (o: Partial<OutboundNetworkView> = {}): OutboundNetworkView => ({
  mode: "install",
  proxy_url: "",
  proxy_username: "",
  proxy_password_set: false,
  no_proxy: [],
  cas: [],
  in_force: {
    version: 1,
    proxy_source: "none",
    proxy_in_use: "",
    http_proxy_in_use: "",
    no_proxy_in_use: [],
    install_proxy: "",
    install_no_proxy: [],
    install_cas: [],
  },
  store_status: "ok",
  destinations: [
    { id: "cisa-kev", feature: "Advisories & exposures", label: "CISA Known Exploited Vulnerabilities", url: "https://www.cisa.gov/", public: true },
    { id: "openai", feature: "Iris AI models", label: "OpenAI API", url: "https://api.openai.com/", public: true },
  ],
  max_cas: 20,
  max_pem_bytes: 65536,
  doc_path: "/docs/administration/outbound-network",
  ...o,
});

const untrusted = (): EgressProbeResult => ({
  target: "https://www.cisa.gov",
  host: "www.cisa.gov",
  ok: false,
  kind: "tls_untrusted",
  stage: "tls",
  message: "TLS inspection detected. The certificate presented for www.cisa.gov is not trusted — it was issued by Versa Intermediate CA (Versa Networks Inc).",
  elapsed_ms: 42,
  chain: [cert({ subject_cn: "www.cisa.gov", subject_org: "", issuer_cn: "Versa Intermediate CA", fingerprint_sha256: FP_LEAF, is_ca: false }), cert()],
  inspection_detected: true,
  inspection_vendor: "Versa Networks",
  trust_candidates: [cert()],
});

const apiMock = vi.hoisted(() => ({
  outboundNetwork: vi.fn(),
  saveOutboundNetwork: vi.fn(),
  addOutboundCA: vi.fn(),
  removeOutboundCA: vi.fn(),
  testOutbound: vi.fn(),
  trustOutboundCA: vi.fn(),
}));
vi.mock("../../services/api", () => ({ api: apiMock }));

import OutboundNetwork from "./OutboundNetwork";

describe("outboundNetworkModel", () => {
  it("reads the connect-directly list in any separator and folds *.domain", () => {
    expect(parseNoProxy(" .corp.example, 10.0.0.0/8\n*.Lab.Example  vmanage.corp.example\n.corp.example")).toEqual([
      ".corp.example",
      "10.0.0.0/8",
      ".lab.example",
      "vmanage.corp.example",
    ]);
    expect(noProxyProblem(".corp.example")).toBe("");
    expect(noProxyProblem("192.0.2.0/24")).toBe("");
    expect(noProxyProblem("*")).toBe("");
    expect(noProxyProblem("bad host!")).toMatch(/not a host name/);
  });

  it("names proxy address mistakes like the server", () => {
    expect(proxyProblem("http://proxy.example.com:3128")).toBe("");
    expect(proxyProblem("proxy.example.com:3128")).toBe("");
    expect(proxyProblem("")).toMatch(/Enter the proxy/);
    expect(proxyProblem("http://u:p@proxy:3128")).toMatch(/own fields/);
    expect(proxyProblem("socks5://proxy:1080")).toMatch(/SOCKS/);
    expect(proxyProblem("http://proxy:3128/path")).toMatch(/no path/);
  });

  it("confirms Trust this CA only with the fingerprint's last 4 bytes", () => {
    expect(fingerprintTail(FP_INTER)).toBe("9F:3A:01:BC");
    expect(confirmMatches("9F:3A:01:BC", FP_INTER)).toBe(true);
    expect(confirmMatches("9f3a01bc", FP_INTER)).toBe(true);
    expect(confirmMatches("01:BC", FP_INTER)).toBe(false); // too short
    expect(confirmMatches("00:00:00:00", FP_INTER)).toBe(false);
  });

  it("refuses a pasted private key and says where the proxy comes from", () => {
    expect(pemHasPrivateKey(fakeKey("EC PRIVATE KEY"))).toBe(true);
    expect(pemHasPrivateKey("-----BEGIN CERTIFICATE-----\nAAA")).toBe(false);
    expect(sourceLine(view().in_force)).toMatch(/no proxy/);
    expect(sourceLine({ ...view().in_force, proxy_source: "install", proxy_in_use: "http://p:3128" })).toMatch(/installation/);
    expect(sourceLine({ ...view().in_force, proxy_source: "settings", proxy_in_use: "http://p:3128" })).toMatch(/saved here/);
    expect(probeHeadline(untrusted())).toMatch(/TLS inspection detected/);
    expect(probeHeadline({ ...untrusted(), ok: true, kind: "ok", inspection_detected: false })).toBe("Connected");
    expect(probeHeadline({ ...untrusted(), kind: "proxy" })).toBe("Proxy error");
  });
});

describe("OutboundNetwork page", () => {
  beforeEach(() => {
    Object.values(apiMock).forEach((m) => m.mockReset());
  });

  it("renders denied for a 403", async () => {
    apiMock.outboundNetwork.mockRejectedValue(new Error("403 Forbidden: forbidden"));
    render(<OutboundNetwork />);
    await waitFor(() => expect(screen.getByText(/Only the platform administrator/)).toBeTruthy());
  });

  it("saves a manual proxy with the password write-only, and links the docs", async () => {
    apiMock.outboundNetwork.mockResolvedValue(view());
    apiMock.saveOutboundNetwork.mockResolvedValue(
      view({ mode: "manual", proxy_url: "http://proxy.corp.example:3128", proxy_username: "svc", proxy_password_set: true,
        in_force: { ...view().in_force, proxy_source: "settings", proxy_in_use: "http://****@proxy.corp.example:3128" } }),
    );
    render(<OutboundNetwork />);
    expect((await screen.findByTestId("outbound-doc-link")).getAttribute("href")).toBe("/docs/administration/outbound-network");
    fireEvent.click(screen.getByLabelText("Use this proxy"));
    fireEvent.change(screen.getByTestId("outbound-proxy-url"), { target: { value: "http://u:p@proxy:3128" } });
    expect(screen.getByTestId("outbound-proxy-problem").textContent).toMatch(/own fields/);
    fireEvent.change(screen.getByTestId("outbound-proxy-url"), { target: { value: "http://proxy.corp.example:3128" } });
    fireEvent.change(screen.getByLabelText(/Proxy user name/), { target: { value: "svc" } });
    fireEvent.change(screen.getByLabelText(/Proxy password/), { target: { value: "s3cret-value" } });
    fireEvent.change(screen.getByTestId("outbound-no-proxy"), { target: { value: ".corp.example\n10.0.0.0/8" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(apiMock.saveOutboundNetwork).toHaveBeenCalled());
    expect(apiMock.saveOutboundNetwork.mock.calls[0][0]).toEqual({
      mode: "manual",
      proxy_url: "http://proxy.corp.example:3128",
      proxy_username: "svc",
      proxy_password: "s3cret-value",
      clear_proxy_password: false,
      no_proxy: [".corp.example", "10.0.0.0/8"],
    });
    await waitFor(() => expect(screen.getByTestId("outbound-proxy-msg").textContent).toMatch(/Saved/));
    // The password field is emptied after the save; the page says one is saved.
    expect((screen.getByLabelText(/Proxy password/) as HTMLInputElement).value).toBe("");
    expect(screen.getByTestId("outbound-source").textContent).toMatch(/saved here/);
  });

  it("refuses a pasted private key without sending it", async () => {
    apiMock.outboundNetwork.mockResolvedValue(view());
    render(<OutboundNetwork />);
    fireEvent.change(await screen.findByTestId("outbound-ca-pem"), { target: { value: fakeKey("PRIVATE KEY") } });
    fireEvent.click(screen.getByRole("button", { name: "Trust this certificate" }));
    await waitFor(() => expect(screen.getByTestId("outbound-ca-msg").textContent).toMatch(/PRIVATE KEY/));
    expect(apiMock.addOutboundCA).not.toHaveBeenCalled();
  });

  it("tests, shows the presented chain, and trusts only after the fingerprint is confirmed", async () => {
    apiMock.outboundNetwork.mockResolvedValue(view());
    apiMock.testOutbound.mockResolvedValueOnce(untrusted()).mockResolvedValueOnce({
      ...untrusted(), ok: true, kind: "ok", stage: "done", trusted_by: "inspection",
      message: "Connected. TLS inspection detected: the certificate was re-signed by a CA saved in Outbound network, which Correlix trusts.",
      trust_candidates: [],
    });
    apiMock.trustOutboundCA.mockResolvedValue(view({ cas: [{ ...cert(), state: "ok", via: "trust", added_by: "root" }] }));
    render(<OutboundNetwork />);
    fireEvent.click(await screen.findByRole("button", { name: "Test" }));
    await waitFor(() => expect(screen.getByTestId("outbound-result-headline").textContent).toMatch(/TLS inspection detected/));
    expect(apiMock.testOutbound).toHaveBeenCalledWith({ destination_id: "cisa-kev" });
    expect(screen.getByTestId("outbound-chain").textContent).toMatch(/Versa Intermediate CA/);
    fireEvent.click(screen.getByRole("button", { name: "Trust this CA…" }));
    const confirm = screen.getByRole("button", { name: "Confirm and trust" }) as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    fireEvent.change(screen.getByTestId("outbound-confirm-fp"), { target: { value: "00:00:00:00" } });
    expect(confirm.disabled).toBe(true);
    fireEvent.change(screen.getByTestId("outbound-confirm-fp"), { target: { value: "9f:3a:01:bc" } });
    expect(confirm.disabled).toBe(false);
    fireEvent.click(confirm);
    await waitFor(() => expect(apiMock.trustOutboundCA).toHaveBeenCalledWith({ destination_id: "cisa-kev" }, FP_INTER));
    await waitFor(() => expect(screen.getByTestId("outbound-result-headline").textContent).toMatch(/Connected/));
    expect(screen.getByTestId("outbound-ca-list").textContent).toMatch(/trusted from a test/);
  });
});

describe("EgressHint", () => {
  it("renders the shared sentence with the settings and docs links, and nothing without a hint", async () => {
    const { default: EgressHint } = await import("../../components/EgressHint");
    const { container, rerender } = render(<EgressHint hint="TLS inspection detected — trust your inspection CA" />);
    const links = Array.from(container.querySelectorAll("a")).map((a) => a.getAttribute("href"));
    expect(links).toEqual(["#/platform/outbound-network", "/docs/administration/outbound-network"]);
    rerender(<EgressHint />);
    expect(container.textContent).toBe("");
  });
});
