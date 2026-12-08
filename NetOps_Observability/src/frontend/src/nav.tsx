// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import React, { lazy } from "react";
import { SectionCtx } from "./context/shell";
import { AI_NAME } from "./brand";

// Pages / tabs (existing components, reparented into product sections).
// Every page is route-level code-split via React.lazy — the shell renders the
// active leaf inside ONE <Suspense> boundary in App.tsx, so only the visited
// page's chunk is fetched. nav.tsx itself stays in the initial bundle (it is
// the route table), which is why nothing here may import a page eagerly.
// Route-chunk registry (perf wave 2026-08-25): every page's import thunk,
// addressable OUTSIDE React.lazy so the shell can PREFETCH chunks (idle
// warm-up in App.tsx). lazy() below consumes the same thunk, so each page
// still code-splits exactly as before — one chunk, fetched once, shared
// between prefetch and first render.
export const ROUTE_CHUNKS: Record<string, () => Promise<unknown>> = {
  DemoShowcase: () => import("./pages/DemoShowcase"),
  Overview: () => import("./pages/overview/OverviewPage"),
  MyDashboards: () => import("./pages/overview/MyDashboards"),
  Devices: () => import("./pages/Devices"),
  DeviceMonitoring: () => import("./pages/DeviceMonitoring"),
  InterfacePerformance: () => import("./pages/InterfacePerformance"),
  PortsWorkbench: () => import("./pages/PortsWorkbench"),
  Wireless: () => import("./pages/Wireless"),
  ProtocolsPage: () => import("./pages/protocols/ProtocolsPage"),
  Troubleshooting: () => import("./pages/Troubleshooting"),
  Correlations: () => import("./tabs/Correlations"),
  RcaReports: () => import("./pages/RcaReports"),
  // Owner IA (2026-09-07): the old "Services" leaf split by what feeds it —
  // Cloud (what cloud connectors feed) and Applications (the provider-neutral
  // application layer). Two thin shells over the same tab bodies, so the two
  // entries share one route chunk — the one the single leaf already fetched.
  CloudObservability: () => import("./pages/CloudObservability"),
  ApplicationsObservability: () => import("./pages/ApplicationsObservability"),
  ReliabilityScorecard: () => import("./pages/ReliabilityScorecard"),
  Quality: () => import("./pages/Quality"),
  PathsPage: () => import("./pages/paths/PathsPage"),
  Reports: () => import("./pages/Reports"),
  TopologyCanvas: () => import("./features/topology/renderers/react-flow/TopologyCanvas"),
  Alerts: () => import("./tabs/Alerts"),
  MaintenanceWindows: () => import("./tabs/MaintenanceWindows"),
  ProcessorsAdmin: () => import("./tabs/ProcessorsAdmin"),
  SensitiveDataAccess: () => import("./tabs/SensitiveDataAccess"),
  Rules: () => import("./tabs/Rules"),
  Findings: () => import("./tabs/Findings"),
  Incidents: () => import("./tabs/Incidents"),
  SavedSearches: () => import("./tabs/SavedSearches"),
  Flows: () => import("./tabs/Flows"),
  MetricsExplorer: () => import("./tabs/MetricsExplorer"),
  GrafanaTab: () => import("./tabs/Grafana"),
  SearchDashboardsTab: () => import("./tabs/SearchDashboards"),
  Settings: () => import("./tabs/Settings"),
  DataProtection: () => import("./pages/DataProtection"),
  Licence: () => import("./pages/Licence"),
  SourceOfTruth: () => import("./tabs/SourceOfTruth"),
  StackHealth: () => import("./tabs/StackHealth"),
  AuditLog: () => import("./tabs/AuditLog"),
  TransportSecurity: () => import("./tabs/TransportSecurity"),
  AccessExplorer: () => import("./tabs/AccessExplorer"),
  VulnerabilityManagement: () => import("./pages/VulnerabilityManagement"),
  // Security CTEM section (P3-T8) — one chunk per route, lazily fetched.
  SecurityOverview: () => import("./pages/security/SecurityOverview"),
  SecurityCompliance: () => import("./pages/security/SecurityCompliance"),
  SecurityNotifications: () => import("./pages/security/SecurityNotifications"),
  NewMonitor: () => import("./pages/NewMonitor"),
  CommandCenter: () => import("./pages/CommandCenter"),
  ActionQueue: () => import("./pages/ActionQueue"),
  DigitalExperience: () => import("./pages/DigitalExperience"),
  Sites: () => import("./pages/Sites"),
  // Subnet discovery (Administration → Data sources) and the NMS vendor-
  // controller integrations (Infrastructure) — split out of the 2026-08
  // "Discovery & NMS" composite.
  NmsIntegrations: () => import("./pages/NmsIntegrations"),
  // Administration → Discovery: SNMP Profiles, Network Scan, Sensors and the two
  // coverage views in one page (owner 2026-10-18).
  DiscoveryHub: () => import("./pages/discovery/DiscoveryHub"),
  LogsExplore: () => import("./pages/LogsExplore"),
  // Configuration backup & drift (Project 3, FEATURE_CONFIG_BACKUP).
  ConfigDrift: () => import("./pages/config/ConfigDrift"),
  // Pipeline debugger GUI (Platform → Tools) — the in-console view over the
  // same /api/debug/* routes correlix-debug drives from the CLI.
  PipelineDebugger: () => import("./pages/platform/PipelineDebugger"),
  // ITSM delivery observability (Administration → Incident Response).
  // Administration → RCA Tickets: rules + case routing + deliveries as one flow.
  RcaTickets: () => import("./pages/admin/RcaTickets"),
  // Administration → Iris (owner 2026-11-19, "consolidate"): ONE page with
  // tabs — AI models, Knowledge (network context N-F1, names, runbooks N-F2),
  // Learning & review (N-F5, recent questions, how Iris decided), Investigations.
  IrisAdmin: () => import("./pages/admin/IrisAdmin"),
  // Sealed-quarantine viewer (Platform → Tools) — /api/quarantine is
  // requirePlatformAdmin, so the page belongs to the provider section.
  Quarantine: () => import("./pages/platform/Quarantine"),
  Features: () => import("./pages/platform/Features"),
  PlatformAlerts: () => import("./pages/platform/PlatformAlerts"),
  CorsOrigins: () => import("./pages/platform/CorsOrigins"),
  OutboundNetwork: () => import("./pages/platform/OutboundNetwork"),
};

const DemoShowcase = lazy(ROUTE_CHUNKS["DemoShowcase"] as () => Promise<{ default: React.ComponentType<any> }>);
const Overview = lazy(ROUTE_CHUNKS["Overview"] as () => Promise<{ default: React.ComponentType<any> }>);
const MyDashboards = lazy(ROUTE_CHUNKS["MyDashboards"] as () => Promise<{ default: React.ComponentType<any> }>);
const Devices = lazy(ROUTE_CHUNKS["Devices"] as () => Promise<{ default: React.ComponentType<any> }>);
const DeviceMonitoring = lazy(ROUTE_CHUNKS["DeviceMonitoring"] as () => Promise<{ default: React.ComponentType<any> }>);
const InterfacePerformance = lazy(ROUTE_CHUNKS["InterfacePerformance"] as () => Promise<{ default: React.ComponentType<any> }>);
const PortsWorkbench = lazy(ROUTE_CHUNKS["PortsWorkbench"] as () => Promise<{ default: React.ComponentType<any> }>);
const Wireless = lazy(ROUTE_CHUNKS["Wireless"] as () => Promise<{ default: React.ComponentType<any> }>);
const ProtocolsPage = lazy(ROUTE_CHUNKS["ProtocolsPage"] as () => Promise<{ default: React.ComponentType<any> }>);
const Troubleshooting = lazy(ROUTE_CHUNKS["Troubleshooting"] as () => Promise<{ default: React.ComponentType<any> }>);
const Correlations = lazy(ROUTE_CHUNKS["Correlations"] as () => Promise<{ default: React.ComponentType<any> }>);
const RcaReports = lazy(ROUTE_CHUNKS["RcaReports"] as () => Promise<{ default: React.ComponentType<any> }>);
const CloudObservability = lazy(ROUTE_CHUNKS["CloudObservability"] as () => Promise<{ default: React.ComponentType<any> }>);
const ApplicationsObservability = lazy(ROUTE_CHUNKS["ApplicationsObservability"] as () => Promise<{ default: React.ComponentType<any> }>);
const ReliabilityScorecard = lazy(ROUTE_CHUNKS["ReliabilityScorecard"] as () => Promise<{ default: React.ComponentType<any> }>);
const Quality = lazy(ROUTE_CHUNKS["Quality"] as () => Promise<{ default: React.ComponentType<any> }>);
const PathsPage = lazy(ROUTE_CHUNKS["PathsPage"] as () => Promise<{ default: React.ComponentType<any> }>);
const Reports = lazy(ROUTE_CHUNKS["Reports"] as () => Promise<{ default: React.ComponentType<any> }>);
const TopologyCanvas = lazy(ROUTE_CHUNKS["TopologyCanvas"] as () => Promise<{ default: React.ComponentType<any> }>);
const Alerts = lazy(ROUTE_CHUNKS["Alerts"] as () => Promise<{ default: React.ComponentType<any> }>);
const MaintenanceWindows = lazy(ROUTE_CHUNKS["MaintenanceWindows"] as () => Promise<{ default: React.ComponentType<any> }>);
const ProcessorsAdmin = lazy(ROUTE_CHUNKS["ProcessorsAdmin"] as () => Promise<{ default: React.ComponentType<any> }>);
const SensitiveDataAccess = lazy(ROUTE_CHUNKS["SensitiveDataAccess"] as () => Promise<{ default: React.ComponentType<any> }>);
const Rules = lazy(ROUTE_CHUNKS["Rules"] as () => Promise<{ default: React.ComponentType<any> }>);
const Findings = lazy(ROUTE_CHUNKS["Findings"] as () => Promise<{ default: React.ComponentType<any> }>);
const Incidents = lazy(ROUTE_CHUNKS["Incidents"] as () => Promise<{ default: React.ComponentType<any> }>);
const SavedSearches = lazy(ROUTE_CHUNKS["SavedSearches"] as () => Promise<{ default: React.ComponentType<any> }>);
const Flows = lazy(ROUTE_CHUNKS["Flows"] as () => Promise<{ default: React.ComponentType<any> }>);
const MetricsExplorer = lazy(ROUTE_CHUNKS["MetricsExplorer"] as () => Promise<{ default: React.ComponentType<any> }>);
const GrafanaTab = lazy(ROUTE_CHUNKS["GrafanaTab"] as () => Promise<{ default: React.ComponentType<any> }>);
const SearchDashboardsTab = lazy(ROUTE_CHUNKS["SearchDashboardsTab"] as () => Promise<{ default: React.ComponentType<any> }>);
const Settings = lazy(ROUTE_CHUNKS["Settings"] as () => Promise<{ default: React.ComponentType<any> }>);
const DataProtection = lazy(ROUTE_CHUNKS["DataProtection"] as () => Promise<{ default: React.ComponentType<any> }>);
const Licence = lazy(ROUTE_CHUNKS["Licence"] as () => Promise<{ default: React.ComponentType<any> }>);
const SourceOfTruth = lazy(ROUTE_CHUNKS["SourceOfTruth"] as () => Promise<{ default: React.ComponentType<any> }>);
const StackHealth = lazy(ROUTE_CHUNKS["StackHealth"] as () => Promise<{ default: React.ComponentType<any> }>);
const AuditLog = lazy(ROUTE_CHUNKS["AuditLog"] as () => Promise<{ default: React.ComponentType<any> }>);
const TransportSecurity = lazy(ROUTE_CHUNKS["TransportSecurity"] as () => Promise<{ default: React.ComponentType<any> }>);
const AccessExplorer = lazy(ROUTE_CHUNKS["AccessExplorer"] as () => Promise<{ default: React.ComponentType<any> }>);
// tabs/admin exports its 9 views by name; lazy() needs a default, so each
// wrapper re-shapes the named export. They all share the one admin chunk.
const IdentityAccess = lazy(() => import("./tabs/admin").then((m) => ({ default: m.IdentityAccess })));
const RegionsAdmin = lazy(() => import("./tabs/admin").then((m) => ({ default: m.RegionsAdmin })));
const SessionsAdmin = lazy(() => import("./tabs/admin").then((m) => ({ default: m.SessionsAdmin })));
const AuthenticationAdmin = lazy(() => import("./tabs/admin").then((m) => ({ default: m.AuthenticationAdmin })));
const ApiAccessAdmin = lazy(() => import("./tabs/admin").then((m) => ({ default: m.ApiAccessAdmin })));
const IntegrationsAdmin = lazy(() => import("./tabs/admin").then((m) => ({ default: m.IntegrationsAdmin })));
const NotificationsAdmin = lazy(() => import("./tabs/admin").then((m) => ({ default: m.NotificationsAdmin })));
const GraphQLExplorer = lazy(() => import("./tabs/admin").then((m) => ({ default: m.GraphQLExplorer })));
const VulnerabilityManagement = lazy(ROUTE_CHUNKS["VulnerabilityManagement"] as () => Promise<{ default: React.ComponentType<any> }>);
const SecurityOverview = lazy(ROUTE_CHUNKS["SecurityOverview"] as () => Promise<{ default: React.ComponentType<any> }>);
const SecurityCompliance = lazy(ROUTE_CHUNKS["SecurityCompliance"] as () => Promise<{ default: React.ComponentType<any> }>);
const SecurityNotifications = lazy(ROUTE_CHUNKS["SecurityNotifications"] as () => Promise<{ default: React.ComponentType<any> }>);
const NewMonitor = lazy(ROUTE_CHUNKS["NewMonitor"] as () => Promise<{ default: React.ComponentType<any> }>);
const CommandCenter = lazy(ROUTE_CHUNKS["CommandCenter"] as () => Promise<{ default: React.ComponentType<any> }>);
// Nav-redesign promotions (2026-08, owner tree): the extracted Action Queue
// page, the Sites page (Device Geomap folded in as its Map tab), the
// Logs explorer (Log Search + Cloud Logs); subnet discovery and NMS
// Integrations are their own leaves (Administration · Infrastructure).
const ActionQueue = lazy(ROUTE_CHUNKS["ActionQueue"] as () => Promise<{ default: React.ComponentType<any> }>);
const DigitalExperience = lazy(ROUTE_CHUNKS["DigitalExperience"] as () => Promise<{ default: React.ComponentType<any> }>);
const Sites = lazy(ROUTE_CHUNKS["Sites"] as () => Promise<{ default: React.ComponentType<any> }>);
const NmsIntegrations = lazy(ROUTE_CHUNKS["NmsIntegrations"] as () => Promise<{ default: React.ComponentType<any> }>);
const LogsExplore = lazy(ROUTE_CHUNKS["LogsExplore"] as () => Promise<{ default: React.ComponentType<any> }>);
// Parser programme A6 — Administration → Data Collection coverage view.
// Fleet configuration drift — Infrastructure → Config Drift.
const ConfigDrift = lazy(ROUTE_CHUNKS["ConfigDrift"] as () => Promise<{ default: React.ComponentType<any> }>);
// Pipeline debugger GUI — Platform → Tools.
const PipelineDebugger = lazy(ROUTE_CHUNKS["PipelineDebugger"] as () => Promise<{ default: React.ComponentType<any> }>);
// ITSM delivery outbox + audit trail — Administration → Incident Response.
const RcaTickets = lazy(ROUTE_CHUNKS["RcaTickets"] as () => Promise<{ default: React.ComponentType<any> }>);
const DiscoveryHub = lazy(ROUTE_CHUNKS["DiscoveryHub"] as () => Promise<{ default: React.ComponentType<any> }>);
const IrisAdmin = lazy(ROUTE_CHUNKS["IrisAdmin"] as () => Promise<{ default: React.ComponentType<any> }>);
// Sealed-quarantine viewer — Platform → Tools.
const Quarantine = lazy(ROUTE_CHUNKS["Quarantine"] as () => Promise<{ default: React.ComponentType<any> }>);
const Features = lazy(ROUTE_CHUNKS["Features"] as () => Promise<{ default: React.ComponentType<any> }>);
const PlatformAlerts = lazy(ROUTE_CHUNKS["PlatformAlerts"] as () => Promise<{ default: React.ComponentType<any> }>);
const CorsOrigins = lazy(ROUTE_CHUNKS["CorsOrigins"] as () => Promise<{ default: React.ComponentType<any> }>);
const OutboundNetwork = lazy(ROUTE_CHUNKS["OutboundNetwork"] as () => Promise<{ default: React.ComponentType<any> }>);

// A leaf is one rendered view. Sections with multiple leaves get a SubNav.
export type NavLeaf = {
  id: string;
  label: string;
  // icon: the leaf's menu glyph (a key of components/Icon.tsx). REQUIRED — the
  // visual language (owner 2026-11-24) puts an icon beside every menu item;
  // nav.icons.test.ts checks each one exists.
  icon: string;
  render: (c: SectionCtx) => JSX.Element;
  platformOnly?: boolean; // visible only to the cross-tenant platform owner
  requiresGrafana?: boolean; // shown only when the self-monitoring add-on runs
  // group: render this leaf under a labelled heading in the hover flyout
  // (e.g. "Monitors"). Consecutive leaves sharing a group sit under one header.
  group?: string;
  // subItems: in-page sub-categories shown (small) beneath this leaf in the
  // flyout. They deep-link to `#/section/leaf/<subId>`; the page reads the
  // suffix to open the matching tile/modal. Not separate routes.
  // `route` (optional): when set, the flyout sub-item navigates to that full
  // hash route (e.g. "analytics/device-monitoring") instead of scrolling to an
  // in-page anchor (e.g. a sub-item that lives on another page, like Cloud
  // Logs). A sub-item must never re-link a page that already has its own leaf:
  // that is a duplicate (nav.analytics.test.ts guards Analytics).
  // platformOnly on a sub-item hides it from tenants like a platformOnly leaf.
  subItems?: { id: string; label: string; route?: string; platformOnly?: boolean }[];
  // collapsible: the flyout hides this leaf's sub-items until the leaf is
  // clicked (owner, 2026-11-23: Digital Experience and Cloud). Clicking the leaf
  // then toggles them instead of navigating; its first sub-item is the page's
  // default tab, so the page is still one click away. Open already when the
  // current route is inside the leaf.
  collapsible?: boolean;
};

export type NavSection = {
  id: string;
  label: string;
  icon: string;
  children?: NavLeaf[];
  render?: (c: SectionCtx) => JSX.Element;
  action?: "copilot"; // opens the slide-over instead of routing
  footer?: boolean; // pinned to the bottom of the sidebar
  platformOnly?: boolean; // visible only to the cross-tenant platform owner
};

// The information architecture (owner tree, 2026-08 nav redesign). Organized by
// the operator journey rather than by signal type or implementation surface:
//   Overview      — where do I start? (Command Center · Operations · My board)
//   Operations    — what is happening right now? (problems · incidents · alerts),
//                   most aggregated first: correlated problems, then owned incidents,
//                   then the raw alert firings
//   Investigate   — why is it happening? (RCA · findings · topology · paths)
//   Infrastructure— what do I own / what is observed?
//   Explore       — the raw telemetry planes (metrics · logs · flows · events)
//   Security      — tenant-facing security posture
//   Analytics     — trends, boards and management views
// with Iris AI pinned to the foot and, anchored beneath it, the two governance
// sections: Administration (tenant-level — every route behind it is
// requirePerm/requireAdmin and tenant-filtered) and Platform (provider-only —
// every route behind it is requirePlatformAdmin/requireCrossTenant). The split
// is by BACKEND GATE, not by topic; see docs/design/ADMIN_IA_2026-09-05.md.
// Section/leaf ids ARE the URL space — every pre-redesign hash resolves via the
// alias tables below (see canonicalHash / LEGACY_ROUTE_ALIAS).
export const NAV: NavSection[] = [
  // ── Overview — the landing zone ─────────────────────────────────────────────
  {
    id: "overview",
    label: "Overview",
    icon: "overview",
    children: [
      // Home IS the operational control plane (Command Center) — consistently, on
      // first load, in-app navigation, and refresh alike (UI-7).
      { id: "home", label: "Home", icon: "home", render: () => <CommandCenter /> },
      // Overview (owner, 2026-11-22): Operations Overview and My Dashboard merged
      // into ONE default page. The id stays `operations` so saved landings and
      // links keep resolving; the old My Dashboard route aliases here.
      { id: "operations", label: "Overview", icon: "dashboards", render: () => <Overview /> },
      // The tenant's own dashboards: #/overview/dashboards[/new | /<id>]. Each
      // dashboard has its own address (the third segment), read by the page.
      { id: "dashboards", label: "My dashboards", icon: "board", render: () => <MyDashboards /> },
    ],
  },
  // ── Operations — what is happening right now ────────────────────────────────
  {
    id: "operations",
    label: "Operations",
    icon: "monitoring",
    children: [
      // Problems: the correlated cases that need action (the Command Center's
      // triage queue as a routed page; id `queue` kept, so every link and
      // bookmark still resolves). Ordered most-aggregated first (owner, 2026-11-22).
      { id: "queue", label: "Problems", icon: "alert-triangle", render: () => <ActionQueue /> },
      { id: "incidents", label: "Incidents", icon: "incident", render: () => <Incidents /> },
      { id: "alerts", label: "Active Alerts", icon: "bell", render: () => <Alerts /> },
      // Digital Experience (DEM). Sub-items mirror the page's seven tabs, and
      // each one is a real deep link: #/operations/digital-experience/<tab>.
      { id: "digital-experience", label: "Digital Experience", icon: "globe", render: () => <DigitalExperience />, collapsible: true, subItems: [
        { id: "experience", label: "Experience" }, { id: "incidents", label: "Incidents" },
        { id: "journeys", label: "Journeys" }, { id: "paths", label: "Service Paths" },
        { id: "synthetics", label: "Synthetics" }, { id: "changes", label: "Changes" },
        { id: "data-health", label: "Data Health" },
      ] },
      // Cloud (owner IA, 2026-09-07) — what the cloud connectors feed, and only
      // that. The application layer left for Infrastructure → Applications, so
      // the old "Services → Services" repetition is gone. Cloud Logs moved in
      // from Explore → Logs and deep-links to the log plane it still renders on.
      { id: "cloud", label: "Cloud", icon: "cloud", render: () => <CloudObservability />, collapsible: true, subItems: [
        { id: "overview", label: "Overview" }, { id: "resources", label: "Resources" },
        { id: "logs", label: "Cloud Logs", route: "explore/logs/cloud" },
        { id: "datasources", label: "Data Sources" }, { id: "security", label: "Security" },
        { id: "investigations", label: "Investigations" }, { id: "settings", label: "Settings" },
      ] },
      { id: "network-health", label: "Network Health", icon: "activity", render: (c) => <Quality rangeMinutes={c.rangeMinutes} /> },
      { id: "rules", label: "Monitor Rules", icon: "sliders", group: "Monitors", render: () => <Rules /> },
      { id: "new", label: "Create Monitor", icon: "plus", group: "Monitors", render: () => <NewMonitor /> },
      // Item 121: planned-work windows — pause notifications, stamp reliability
      // rollups as planned maintenance. Sits with the alert surface it governs.
      { id: "maintenance", label: "Maintenance Windows", icon: "calendar", group: "Monitors", render: () => <MaintenanceWindows /> },
    ],
  },
  // ── Investigate — why is it happening (the RCA heart) ───────────────────────
  {
    id: "investigate",
    label: "Investigate",
    icon: "explore",
    children: [
      // The full engineer surface (every candidate); the promoted-outage library
      // lives under Analytics → RCA Reports (#113).
      { id: "rca", label: "RCA", icon: "target", render: () => <Correlations /> },
      // Troubleshooting is the case workbench (pick a case, read the answer,
      // open the evidence) — it sits beside RCA, not under the Paths header it
      // used to inherit by following the Paths leaves without a group of its
      // own (Paths redesign P0, 2026-11-20).
      { id: "troubleshooting", label: "Troubleshooting", icon: "tool", render: (c) => <Troubleshooting rangeMinutes={c.rangeMinutes} /> },
      // Label unified to "Findings" (the component was Findings.tsx all along;
      // the old nav called it "Anomalies" — two names for one view).
      { id: "findings", label: "Findings", icon: "flag", render: () => <Findings /> },
      // Correlix Topology Operating Canvas (React Flow + ELK) — the SINGLE
      // topology view; Capacity/Change-Review/Executive stay in-canvas modes.
      { id: "topology", label: "Topology", icon: "topology", render: () => <TopologyCanvas /> },
      // Paths — how traffic actually traverses the network (the measurement
      // plane). ONE leaf since Paths redesign P5 (2026-11-21): Tunnels and WAN
      // circuits share one header (site filter, the "Path data" drawer). The
      // Measured paths tab was retired on 2026-11-22: each measured path is on
      // the row it measures. The old leaves (flowtrace, tunnels, wan-paths) and
      // the measured tab are aliases below, so every bookmark lands on a tab.
      { id: "paths", label: "Paths", icon: "route", render: () => <PathsPage />, collapsible: true, subItems: [
        { id: "tunnels", label: "Tunnels" },
        { id: "wan-circuits", label: "WAN circuits" },
      ] },
    ],
  },
  // ── Infrastructure — what do I own / what is observed ───────────────────────
  {
    id: "infrastructure",
    label: "Infrastructure",
    icon: "infrastructure",
    children: [
      { id: "devices", label: "Devices", icon: "server", render: () => <Devices /> },
      // Applications (owner IA, 2026-09-07) — the provider-neutral application
      // layer the identity engine and the catalogues fill, sitting beside the
      // device inventory because it answers the same question: what do I own.
      { id: "applications", label: "Applications", icon: "app-window", render: () => <ApplicationsObservability />, collapsible: true, subItems: [
        { id: "catalog", label: "Catalog" }, { id: "appmap", label: "Application Map" },
        { id: "registries", label: "Registries" }, { id: "business", label: "Business Services" },
      ] },
      // Port Intelligence workbench (#94) — fleet interfaces/ports/optics/DDM.
      { id: "interfaces", label: "Interfaces & Optics", icon: "plug", render: () => <PortsWorkbench /> },
      // Sites — the promoted sites surface; the Device Geomap is folded in as
      // its Map tab (deep links: #/infrastructure/sites/{map|sites|locations}).
      { id: "sites", label: "Sites", icon: "map-pin", render: () => <Sites />, collapsible: true, subItems: [
        { id: "map", label: "Map" },
        { id: "sites", label: "Manage Sites" },
        { id: "locations", label: "Set Locations" },
      ] },
      // Wireless canonical inventory (#128): controllers, APs + radios, WLANs.
      // Wired + wireless are ONE LAN domain (owner ruling) — this is the
      // wireless VIEW of it, filled by controller connectors (Catalyst 9800).
      { id: "wireless", label: "Wireless", icon: "wireless", render: () => <Wireless /> },
      // NMS vendor-controller integrations (#95, dormant unless
      // FEATURE_NMS_INTEGRATIONS). Subnet discovery left this section for
      // Administration → Data sources (SNMP credentials live in ONE place,
      // SNMP Profiles, and discovery sits beside them).
      { id: "nms", label: "NMS Integrations", icon: "link", render: () => <NmsIntegrations /> },
      // Config drift — fleet configuration state; each row deep-links to the
      // device's Configuration panel. Dormant (renders "not enabled") unless
      // FEATURE_CONFIG_BACKUP is set on the backend.
      { id: "config-drift", label: "Config Drift", icon: "git-compare", render: () => <ConfigDrift /> },
      { id: "sot", label: "Source of Truth", icon: "datasets", platformOnly: true, render: () => <SourceOfTruth /> },
    ],
  },
  // ── Explore — the raw telemetry planes ──────────────────────────────────────
  {
    id: "explore",
    label: "Explore",
    icon: "datasets",
    children: [
      { id: "metrics", label: "Metrics", icon: "metrics", render: (c) => <MetricsExplorer rangeMinutes={c.rangeMinutes} /> },
      // Log Search + Cloud Logs in one leaf; #/explore/logs/cloud deep-links the
      // cloud plane (see pages/LogsExplore.tsx). The Cloud Logs NAV entry moved
      // to Operations → Cloud (owner IA, 2026-09-07) and routes back here.
      { id: "logs", label: "Logs", icon: "logs", render: (c) => <LogsExplore initialQuery={c.query} rangeMinutes={c.rangeMinutes} /> },
      // Flows (redesigned 2026-11-12, P1): links first, the flow records explain
      // them — Right now / Who is talking / Capacity (tabs/Flows.tsx).
      { id: "flows", label: "Flows", icon: "flows", render: (c) => <Flows rangeMinutes={c.rangeMinutes} /> },
      // The separate Events leaf was removed (owner 2026-11-11): the Logs page's
      // Events tab (the default) shows every store, and active alerts have their
      // own page, Operations → Active Alerts. Old links alias to Logs below.
      { id: "saved", label: "Saved Searches", icon: "bookmark", render: () => <SavedSearches /> },
    ],
  },
  // ── Security (P3-T8) ────────────────────────────────────────────────────
  // Three leaves (owner decisions 2026-12-03, security is self-contained):
  // Overview, Advisories & Exposures, Compliance. Exposure Stories was removed
  // (no security verdict is correlation evidence any more); Exposures and
  // Detection Rules became tabs of Compliance ("Exposures", "Rules").
  // "Vulnerabilities" became "Advisories & Exposures" (A2+A3: vendor PSIRT
  // advisories matched to device versions). Threat Detection and Saved Views
  // were removed on 2026-12-02 (security PR0). Every old link aliases below.
  {
    id: "security",
    label: "Security",
    icon: "shield",
    children: [
      { id: "overview", label: "Security Overview", icon: "shield", render: () => <SecurityOverview /> },
      // "Vulnerabilities" became "Advisories & Exposures" (A2+A3, 2026-12-03):
      // vendor PSIRT advisories matched to device versions. The old
      // #/security/vuln aliases here (LEGACY_ROUTE_ALIAS).
      { id: "advisories", label: "Advisories & Exposures", icon: "bug", render: () => <VulnerabilityManagement /> },
      {
        id: "compliance", label: "Compliance", icon: "clipboard-check", render: () => <SecurityCompliance />,
        collapsible: true, // owner 2026-11-30
        // Each sub-item deep-links to its tab (#/security/compliance/<id>,
        // SecurityCompliance.subViewFromHash).
        subItems: [
          { id: "controls", label: "Control set" },
          { id: "exposures", label: "Exposures" },
          { id: "drift", label: "Drift & baselines" },
          { id: "rules", label: "Rules" },
        ],
      },
      // Security → Notifications (tracker 501 / A5): who is told, how loudly,
      // and the recent episodes with acknowledge.
      { id: "notifications", label: "Notifications", icon: "bell", render: () => <SecurityNotifications /> },
    ],
  },
  // ── Analytics — boards, reports and management trend views ──────────────────
  {
    id: "analytics",
    label: "Analytics",
    icon: "analytics",
    children: [
      // Marketing demo board: the same live panel registry as Overview with
      // flashier chrome — a sales surface, so for a NOC it repeats Overview and
      // My dashboards. Platform owner only (2026-11-22, owner: "no duplicates
      // under Analytics"); tenants never see it.
      { id: "demo", label: "Demo Showcase", icon: "play", group: "Dashboards", platformOnly: true, render: () => <DemoShowcase /> },
      // The device-monitoring board suite (docs/design/device-monitoring-dashboards.md).
      { id: "device-monitoring", label: "Device Monitoring", icon: "model", group: "Metric Dashboards", render: (c) => <DeviceMonitoring rangeMinutes={c.rangeMinutes} /> },
      { id: "interface-performance", label: "Interface Performance", icon: "gauge", group: "Metric Dashboards", render: (c) => <InterfacePerformance rangeMinutes={c.rangeMinutes} /> },
      // One leaf, three tabs (2026-11-22). The BGP tab is the consolidated BGP
      // outage screen (item 10, 2026-08-25), formerly its own "BGP Operations"
      // leaf: its "sessions down or flapping" duplicated this page's BGP charts.
      { id: "protocols", label: "Protocol Monitoring", icon: "share", group: "Metric Dashboards", render: (c) => <ProtocolsPage rangeMinutes={c.rangeMinutes} />, collapsible: true, subItems: [
        { id: "bgp", label: "BGP" }, { id: "ospf", label: "OSPF" }, { id: "isis", label: "IS-IS" },
      ] },
      { id: "reports", label: "Reports", icon: "file-text", render: () => <Reports /> },
      // #113: the management library — ONLY promoted real outages + documents.
      { id: "rca-reports", label: "RCA Reports", icon: "docs", render: () => <RcaReports /> },
      { id: "scorecard", label: "Recovery Scorecard", icon: "award", render: () => <ReliabilityScorecard /> },
    ],
  },
  // Iris is an ACTION: clicking it opens the ask slide-over. It carries no
  // pages. Its knowledge — the TAC catalogue of issue classes and per-vendor
  // checks, the playbooks, the docs corpus, the skills — is built into Iris and
  // read before it answers (owner, 2026-09-15: an administrator should not have
  // to read what Iris knows). The Knowledge page that used to sit here is gone.
  {
    id: "copilot",
    label: AI_NAME,
    icon: "copilot",
    action: "copilot",
    footer: true,
  },
  // Administration — config + power-user escape hatches to the raw backend
  // tools, kept out of the day-to-day monitoring sections (as Grafana
  // do: backends live under admin/connections, not next to dashboards).
  {
    id: "admin",
    label: "Administration",
    icon: "crown",
    footer: true,
    children: [
      // Group order is SETUP order (owner IA 2026-10-18, Administration
      // phase 4): get data in, act on it, shape it, teach Iris, then people,
      // audit, and the workspace itself. Each group has one colour
      // (admin/adminTheme.ts). Every leaf is grouped.
      // Data sources — ONE leaf (owner 2026-10-18): everything that makes
      // devices and their data appear, in setup order. The five leaves it
      // replaced (datasources, snmp, sensors, telemetry-coverage, the old
      // "Subnet Discovery") are aliases below, so every bookmark lands on its
      // section. Gates are unchanged per section: Sensors is
      // requireCrossTenant (main.go handleCollectors) and its switches
      // requirePlatformAdmin, so the hub neither renders nor fetches it for a
      // tenant, and the sub-item is platformOnly; the scan config is
      // requireCrossTenant but SubnetDiscovery carries its own audience gate;
      // SNMP profiles, collection coverage and the tenant's unrecognized
      // shapes are tenant-scoped (requirePerm + tenant filter).
      {
        id: "discovery", label: "Discovery", icon: "radio-tower", group: "Data sources", render: () => <DiscoveryHub />,
        // Collapsible (owner 2026-11-30): its six sections fold under it.
        collapsible: true,
        subItems: [
          { id: "snmp", label: "SNMP Profiles" },
          { id: "logins", label: "Device Logins" },
          { id: "scan", label: "Network Scan" },
          { id: "sensors", label: "Sensors", platformOnly: true },
          { id: "coverage", label: "Collection Coverage" },
          { id: "telemetry", label: "Telemetry Coverage" },
          { id: "wan", label: "WAN circuits" },
        ],
      },
      // Incident response plumbing — configuration, not operations (the old
      // Incident Response rail section dissolved into here).
      { id: "integrations", label: "Integrations", icon: "webhook", group: "Incident response", render: () => <IntegrationsAdmin /> },
      { id: "notifications", label: "Notifications", icon: "mail", group: "Incident response", render: () => <NotificationsAdmin /> },
      // RCA Tickets (owner 2026-10-18): "Ticketing & Automation" and "Ticket
      // Delivery" are ONE numbered, prerequisite-gated flow — connect
      // destinations → ticket rules → vendor case routing (optional) →
      // deliveries. Both former pages were tenant-scoped (requirePerm(
      // administration) policies; requirePerm(infrastructure, read) outbox
      // and audit + principalTenant), so the merged leaf is tenant-level.
      // The old #/admin/ticket-delivery is an alias to its Deliveries step.
      {
        id: "ticketing", label: "RCA Tickets", icon: "ticket", group: "Incident response", render: () => <RcaTickets />,
        // Collapsible (owner 2026-11-30): its sections fold under it.
        collapsible: true,
        subItems: [
          { id: "status", label: "Status" },
          { id: "destinations", label: "Destinations" },
          { id: "rules", label: "Ticket rules" },
          { id: "deliveries", label: "Deliveries" },
          { id: "cases", label: "Vendor cases" },
        ],
      },
      // Data handling — how a record is reshaped on the way in, and who was
      // allowed to look at what it hid. Owner IA (2026-09-05): Processors and
      // Sensitive Data Access are ONE group; both are tenant-scoped on the
      // server (requireAdmin + tenant filter · sensitive_data:admin).
      { id: "processors", label: "Processors", icon: "automation", group: "Data handling", render: () => <ProcessorsAdmin /> },
      { id: "sensitive-data-access", label: "Sensitive Data Access", icon: "eye-off", group: "Data handling", render: () => <SensitiveDataAccess /> },
      // Identity & Access — consolidates Users · Roles · Security Settings.
      // Sub-items deep-link its internal views via the #/admin/identity/<sub>
      // suffix (read by IdentityAccess, same mechanism as admin/api).
      // Iris — ONE page, four tabs (owner 2026-11-19, "consolidate"). Every
      // section keeps its own server gate: /api/ai/context, /api/ai/runbooks and
      // /api/ai/learning are requirePerm(administration) + the caller's own
      // tenant with a second approver; the AI models tab makes the drawer's old
      // calls (platform settings requirePlatformAdmin, workspace settings for
      // the workspace's own admin) — tenant-level, not platform-stamped. The old
      // leaves (network-context, iris-runbooks, iris-learning) are aliases below.
      {
        id: "iris", label: "Iris", icon: "copilot", group: "Iris", render: () => <IrisAdmin />,
        // Collapsible (owner 2026-11-30): its tabs fold under it.
        collapsible: true,
        subItems: [
          { id: "ai-models", label: "AI models" },
          { id: "knowledge", label: "Knowledge" },
          { id: "review", label: "Learning & review" },
          { id: "investigations", label: "Investigations" },
        ],
      },
      { id: "identity", label: "Identity & Access", icon: "users", group: "People & access", render: () => <IdentityAccess /> },
      {
        id: "api", label: "API Access", icon: "key", group: "People & access", render: () => <ApiAccessAdmin />,
        // Collapsible (owner 2026-11-30).
        collapsible: true,
        subItems: [
          { id: "keys", label: "Generate API key" },
          { id: "token", label: "Token Policy" },
          { id: "rest", label: "REST API Reference" },
        ],
      },
      // Sessions — who is signed in right now. session_handlers.go
      // handleSessions, requireAdmin + sameTenant() filter (a tenant admin sees
      // only its own tenant's sessions; 2026-09-05 IA: not platform-stamped,
      // because the data already is scoped). People & access since 2026-10-18.
      { id: "sessions", label: "Sessions", icon: "laptop", group: "People & access", render: () => <SessionsAdmin /> },
      // Audit & security — who can reach what, what was done, and how the
      // transport carrying it is secured. Every route behind this group is
      // requireAdmin + tenant-filtered on the server, so the whole group is
      // tenant-level and none of it is platform-stamped:
      //   access    → access_explain.go handleAccessExplain, requireAdmin
      //   audit     → audit.go handleAudit, requireAdmin
      //   transport → main.go /api/security/transport-posture, requireAdmin
      //               (only the EXPORT is requirePlatformAdmin; the page hides
      //               that control for a tenant admin rather than 403ing it)
      // Authentication providers moved OUT of this group to Platform → Security
      // in the same change: OIDC/LDAP/TACACS/token-policy are all
      // requirePlatformAdmin, i.e. provider-level plumbing.
      { id: "access", label: "Access Explorer", icon: "directory", group: "Audit & security", render: () => <AccessExplorer /> },
      { id: "audit", label: "Audit Log", icon: "list", group: "Audit & security", render: () => <AuditLog /> },
      { id: "transport", label: "Transport Security", icon: "lock", group: "Audit & security", render: () => <TransportSecurity /> },
      { id: "settings", label: "Settings", icon: "settings", group: "Workspace", render: () => <Settings /> },
      // Licence — what this installation is licensed to run and where this
      // tenant stands against every ceiling. TENANT-LEVEL since the 2026-09-05
      // read split: GET /api/system/licence is licenceReadGate → requireAdmin
      // and answers a per-tenant projection (tier, entitled features, the
      // installation's ceilings against THIS tenant's own usage, expiry and
      // grace, who manages it), while PUT/DELETE stay on licenceGate →
      // requirePlatformAdmin. There is one licence file per installation, so
      // installing or replacing it remains the provider's action — the page
      // branches on the PAYLOAD's scope, not on who is looking, and hides the
      // install controls for a tenant admin instead of 403ing them.
      { id: "licence", label: "License", icon: "badge-check", group: "Workspace", render: () => <Licence /> },
    ],
  },
  // ── Platform — the PROVIDER's own section (owner IA, 2026-09-05) ────────────
  // ONE section, provider-only. `platformOnly` on the SECTION means a tenant or
  // org administrator never sees it at all — not the leaf-by-leaf stamping the
  // old "Platform"/"Platform Security" groups inside Administration used.
  //
  // The membership rule is the backend ROUTE GATE, not the topic: an item lives
  // here only when every route behind it is requirePlatformAdmin or
  // requireCrossTenant (CLAUDE.md §3a rule 3 — platform-GLOBAL plumbing). A
  // page whose gate is requirePerm/requireAdmin + a tenant filter is per-tenant
  // data and stays in Administration, however "infrastructural" it reads.
  // The gate for each leaf below is named beside it; the full inventory, and
  // the three places the gate disagrees with the owner's spoken placement, are
  // in docs/design/ADMIN_IA_2026-09-05.md.
  {
    id: "platform",
    label: "Platform",
    icon: "stack",
    footer: true,
    platformOnly: true,
    children: [
      // Security — the provider-level security plumbing.
      // auth            → oidc_config.go / auth_config.go / token_policy.go,
      //                   every route requirePlatformAdmin
      // data-protection → internal/dataprotect via dataProtectGate →
      //                   requirePlatformAdmin, uniformly on all six routes
      { id: "auth", label: "Authentication", icon: "user-check", group: "Security", render: () => <AuthenticationAdmin /> },
      { id: "data-protection", label: "Data Protection", icon: "lock", group: "Security", render: () => <DataProtection /> },
      // Configuration — what this installation runs (tracker 348, 2026-10-11).
      // features → feature_flags.go handlePlatformFeatures / handlePlatformRestart,
      //            requirePlatformAdmin (the switches are platform-global)
      { id: "features", label: "Features", icon: "toggle", group: "Configuration", render: () => <Features /> },
      // platform-alerts → internal/platformalert via platformAlertAPI,
      //                   requirePlatformAdmin on GET/PUT and the test send
      //                   (where Correlix's OWN alerts go; owner 2026-11-11:
      //                   GUI, not env)
      { id: "platform-alerts", label: "Platform alerts", icon: "bell", group: "Configuration", render: () => <PlatformAlerts /> },
      // cors-origins → internal/corsallow via corsAPI, requirePlatformAdmin on
      //                GET/PUT (tracker 439: the real-user tag's cross-origin
      //                allowlist; a saved list wins over CORS_ALLOWED_ORIGINS)
      { id: "cors-origins", label: "Cross-origin access", icon: "globe", group: "Configuration", render: () => <CorsOrigins /> },
      // outbound-network → internal/egress via egressAPI, requirePlatformAdmin
      //                    on every route (2026-12-03: the proxy + the
      //                    TLS-inspection CAs every outbound feature uses;
      //                    Test connection, Trust this CA)
      { id: "outbound-network", label: "Outbound network", icon: "external", group: "Configuration", render: () => <OutboundNetwork /> },
      // Tools — the provider's operational instruments and the raw-backend
      // escape hatches.
      // health     → stack_health.go, requireCrossTenant
      // grafana    → nginx auth_request → handleOSDGate, isPlatformOwner
      // opensearch → nginx auth_request → handleOSDGate, isPlatformOwner
      // regions    → region_router.go handleRegionTopology, requireCrossTenant
      // graphql    → /api/graphql is requirePerm(infrastructure, read); the UI
      //              keeps it provider-only, which is STRICTER than the route,
      //              i.e. fail-closed. Unhiding it would be a new exposure and
      //              is not part of this change.
      { id: "health", label: "Stack Health", icon: "activity", group: "Tools", render: () => <StackHealth /> },
      { id: "grafana", label: "Self-Monitoring", icon: "metrics", group: "Tools", requiresGrafana: true, render: () => <GrafanaTab /> },
      { id: "opensearch", label: "Search Dashboards", icon: "search", group: "Tools", render: () => <SearchDashboardsTab /> },
      // pipeline-debugger → internal/pipedebug via debugAuthz →
      // requirePlatformAdmin on all five /api/debug/* routes. The agreed route
      // id names the group as well as the leaf; the two-part router has no room
      // for that, so "platform/tools/pipeline-debugger" is aliased onto this
      // leaf below (LEGACY_ROUTE_ALIAS) and resolves to the same page.
      { id: "pipeline-debugger", label: "Pipeline Debugger", icon: "bug", group: "Tools", render: () => <PipelineDebugger /> },
      { id: "regions", label: "Regions", icon: "map", group: "Tools", render: () => <RegionsAdmin /> },
      { id: "graphql", label: "GraphQL Explorer", icon: "code", group: "Tools", render: () => <GraphQLExplorer /> },
      // quarantine → pipeline_processors.go handleQuarantineList,
      // requirePlatformAdmin: the index holds events that could not be
      // attributed to ANY tenant, so it is provider-only by construction.
      { id: "quarantine", label: "Quarantine", icon: "archive", group: "Tools", render: () => <Quarantine /> },
    ],
  },
];

export type Resolved = {
  section: NavSection;
  leaf?: NavLeaf;
};

// ── Permanent resource URLs (Wave 6 #20) ─────────────────────────────────────
// #/resource/{kind}/{id} is a first-class route OUTSIDE the section/leaf nav
// tree: a stable, shareable page per resource. The id is the canonical opaque
// id (URL-encoded; may itself contain "/" once encoded — everything after the
// kind segment is the id). resolveResourceRoute is checked BEFORE resolveRoute
// in the shell; a null means "not a resource URL, use the nav router".
export type ResourceRoute = { kind: string; id: string };

export function resolveResourceRoute(hash: string): ResourceRoute | null {
  const path = hash.replace(/^#\/?/, "").split("?")[0];
  const segs = path.split("/");
  if (segs[0] !== "resource" || segs.length < 3) return null;
  const kind = segs[1];
  const rawID = segs.slice(2).join("/");
  if (!kind || !rawID) return null;
  let id = rawID;
  try {
    id = decodeURIComponent(rawID);
  } catch {
    // malformed escapes: keep the raw form — the backend will honestly 404
  }
  return { kind, id };
}

/** The hash route (no leading "#/") for a resource's permanent page. */
export function resourceRouteFor(kind: string, id: string): string {
  return `resource/${kind}/${encodeURIComponent(id)}`;
}

// filteredNav drops platform-owner-only sections/leaves for tenant-scoped users.
// The platform owner sees the full tree. This is UX gating; the backend enforces
// the boundary independently (e.g. /api/stack/health returns 403).
export function filteredNav(platformAdmin: boolean, grafanaEnabled = true): NavSection[] {
  // Grafana is the self-monitoring ADD-ON's console: hide its tab entirely
  // when the deployment doesn't run it (a dead iframe is not navigation).
  const dropGrafana = (s: NavSection): NavSection =>
    s.children && !grafanaEnabled
      ? { ...s, children: s.children.filter((l) => !l.requiresGrafana) }
      : s;
  if (platformAdmin) return NAV.map(dropGrafana);
  const tenantLeaf = (l: NavLeaf): NavLeaf =>
    l.subItems?.some((x) => x.platformOnly) ? { ...l, subItems: l.subItems.filter((x) => !x.platformOnly) } : l;
  return NAV.filter((s) => !s.platformOnly).map((s) =>
    dropGrafana(s.children ? { ...s, children: s.children.filter((l) => !l.platformOnly).map(tenantLeaf) } : s),
  );
}

// ── Legacy route aliases (2026-08 nav redesign) ──────────────────────────────
// The pre-redesign IA (Dashboards · Monitoring · Incident Response · Automation
// · Metrics/Flows/Logs · the admin collector pages) was re-mapped onto the
// owner's 2026-08 tree. EVERY old hash — bookmarks, saved landings, panel
// drills, the panels.tsx ghost routes, and the 2026-07-10 Explain/Stack
// legacies — must keep resolving to the moved page instead of silently falling
// back to Home. Two tables, applied by aliasSegs in this order:
//
//  1. LEGACY_ROUTE_ALIAS, exact "section/leaf" key (also bare-section /
//     one-segment ghost keys) → the new route, which may carry its own
//     sub-item suffix (e.g. logs/cloud → explore/logs/cloud). Any further
//     original segments are appended, so in-page suffixes survive
//     (monitoring/appobs/investigations → operations/cloud/investigations).
//  2. LEGACY_SECTION_ALIAS, leaf-preserving section renames for leaves not in
//     table 1 (stack/graphql → admin/graphql; leaf ids were preserved there).
const LEGACY_ROUTE_ALIAS: Record<string, string> = {
  // Dashboards section → Overview / Analytics
  "dashboards": "overview/home",
  "dashboards/home": "overview/home",
  "dashboards/operations": "overview/operations",
  // My Dashboard merged into Overview (2026-11-22); aliases apply once, never
  // chained, so both point straight at the live leaf.
  "dashboards/board": "overview/operations",
  "overview/board": "overview/operations",
  "dashboards/demo": "analytics/demo",
  // Analytics → Dashboard List removed (2026-11-22): its cards re-linked pages
  // that have their own leaves, and its builder moved to Overview → My
  // dashboards. Each old address goes straight to where its content lives.
  "dashboards/list": "overview/dashboards",
  "analytics/dashboards": "overview/dashboards",
  "analytics/dashboards/device-metric": "analytics/device-monitoring",
  "analytics/dashboards/bandwidth": "analytics/device-monitoring",
  "analytics/dashboards/interface-metric": "analytics/interface-performance",
  "analytics/dashboards/bgp-metric": "analytics/protocols",
  "analytics/dashboards/wan-circuit": "investigate/paths/wan-circuits",
  "dashboards/reports": "analytics/reports",
  // Monitoring section → Operations / Investigate / Explore / Analytics
  "monitoring/monitors": "operations/rules",
  "monitoring/new": "operations/new",
  "monitoring/triggered": "operations/alerts",
  "monitoring/maintenance": "operations/maintenance",
  "monitoring/quality": "operations/network-health",
  "monitoring/events": "explore/logs",
  "monitoring/incidents": "operations/incidents",
  "monitoring/anomalies": "investigate/findings",
  "monitoring/correlations": "investigate/rca",
  "monitoring/rca-reports": "analytics/rca-reports",
  // The pre-redesign Service View. Its cloud half is now Operations → Cloud;
  // its application half moved to Infrastructure → Applications, so the four
  // application sub-views need three-segment entries of their own (tried first
  // by aliasSegs) or they would follow the section rewrite to the wrong page.
  "monitoring/appobs": "operations/cloud",
  "monitoring/appobs/services": "infrastructure/applications/catalog",
  "monitoring/appobs/applications": "infrastructure/applications/catalog",
  "monitoring/appobs/catalog": "infrastructure/applications/business",
  "monitoring/appobs/registries": "infrastructure/applications/registries",
  "monitoring/appobs/map": "infrastructure/applications/appmap",
  "monitoring/appobs/appmap": "infrastructure/applications/appmap",
  "monitoring/reliability": "analytics/scorecard",
  // ── Services → Cloud + Applications (owner IA, 2026-09-07) ───────────────
  // The 2026-08 leaf "operations/services" carried BOTH halves. Its cloud tabs
  // keep their ids under the renamed leaf (the two-segment entry appends any
  // suffix), while the four application sub-views get explicit three-segment
  // entries — including the one id that CHANGED MEANING: the old "catalog" was
  // the business-service catalog, and the new "catalog" is the application list.
  "operations/services": "operations/cloud",
  "operations/services/services": "infrastructure/applications/catalog",
  "operations/services/applications": "infrastructure/applications/catalog",
  "operations/services/catalog": "infrastructure/applications/business",
  "operations/services/registries": "infrastructure/applications/registries",
  "operations/services/map": "infrastructure/applications/appmap",
  "operations/services/appmap": "infrastructure/applications/appmap",
  // Incident Response section → Overview / Administration
  "incident": "overview/home",
  "incident/overview": "overview/home",
  "incident/notifications": "admin/notifications",
  "incident/integrations": "admin/integrations",
  "incident/rca-ticketing": "admin/ticketing",
  // Automation section (one leaf) → Infrastructure
  "automation": "infrastructure/sot",
  "automation/sot": "infrastructure/sot",
  // Infrastructure leaves that moved out or were renamed
  "infrastructure/ports": "infrastructure/interfaces",
  // The 2026-08 "Discovery & NMS" composite split (2026-10): subnet discovery
  // moved to Administration → Data sources, NMS Integrations became its own
  // Infrastructure leaf (so the pre-2026-08 "infrastructure/nms" is canonical
  // again). Three-segment keys are tried first, so the explicit sub-tabs land
  // on their own page rather than following the two-segment entry.
  "infrastructure/discovery": "admin/discovery/scan",
  "infrastructure/discovery/discovery": "admin/discovery/scan",
  "infrastructure/discovery/nms": "infrastructure/nms",
  "infrastructure/monitoring": "analytics/device-monitoring",
  "infrastructure/ifperf": "analytics/interface-performance",
  "infrastructure/bgpospf": "analytics/protocols",
  // BGP Operations became the BGP tab of Protocol Monitoring (2026-11-22).
  "analytics/bgp-ops": "analytics/protocols/bgp",
  "infrastructure/troubleshooting": "investigate/troubleshooting",
  "infrastructure/topology-canvas": "investigate/topology",
  // Topology's pre-move home (also an old FrontPage drill target). Without the
  // alias it silently resolved to Infrastructure's first leaf — Devices.
  "infrastructure/topology": "investigate/topology",
  "infrastructure/geomap": "infrastructure/sites/map",
  "infrastructure/flowtrace": "investigate/paths/wan-circuits",
  "infrastructure/wan-circuits": "investigate/paths/wan-circuits",
  "infrastructure/tunnels": "investigate/paths/tunnels",
  // Paths redesign P5 (2026-11-21): the three Paths leaves became the tabs of
  // one "paths" leaf. Each old leaf lands on its own tab; a deeper suffix or a
  // ?query is kept (aliasSegs).
  "investigate/flowtrace": "investigate/paths/wan-circuits",
  // The Measured paths tab (P5) was retired on 2026-11-22: its paths are on
  // the WAN circuit and tunnel rows they measure.
  "investigate/paths/measured": "investigate/paths/wan-circuits",
  "investigate/tunnels": "investigate/paths/tunnels",
  "investigate/wan-paths": "investigate/paths/wan-circuits",
  // The old top-level data-plane sections → Explore
  "metrics": "explore/metrics",
  "flows": "explore/flows",
  "logs": "explore/logs",
  "logs/logs": "explore/logs",
  "logs/cloud": "explore/logs/cloud",
  "logs/saved": "explore/saved",
  // Explore → Events was removed (owner 2026-11-11). Its content is the Logs
  // page's Events tab, which Logs opens on by default, so old bookmarks and
  // drills land there. Active alerts live on Operations → Active Alerts.
  "explore/events": "explore/logs",
  // Vulnerabilities → Advisories & Exposures (2026-12-03).
  "security/vuln": "security/advisories",
  // Security → Threat Detection and Saved Views were removed (owner
  // 2026-12-02, security PR0): the flow threat rules fired on Correlix's own
  // polling, and no tenant had saved a view. Detections land on the Security
  // Overview; the Network Behavior sub-view was flow panels, so it lands on
  // the Flows page.
  "security/threat": "security/overview",
  "security/threat/detections": "security/overview",
  "security/threat/behavior": "explore/flows",
  "security/views": "security/overview",
  // Owner decisions 2026-12-03 (security is self-contained): Exposure Stories
  // was removed — no security verdict is correlation evidence — so its links
  // (story ids included) land on the Security Overview. Exposures and Detection
  // Rules became tabs of Compliance.
  "security/stories": "security/overview",
  "security/exposures": "security/compliance/exposures",
  "security/rules": "security/compliance/rules",
  // Admin renames (collectors → sensors → Discovery's Sensors section).
  // Aliases resolve ONCE, so each old leaf points straight at its section.
  "admin/collectors": "admin/discovery/sensors",
  // Administration → Discovery merge (owner 2026-10-18): the five Data
  // sources leaves became sections of one page.
  "admin/sensors": "admin/discovery/sensors",
  // RCA Tickets merge (owner 2026-10-18).
  "admin/ticket-delivery": "admin/ticketing/deliveries",
  // Administration → Iris consolidation (owner 2026-11-19): the three leaves
  // became tabs of one page.
  "admin/network-context": "admin/iris/knowledge",
  "admin/iris-runbooks": "admin/iris/knowledge",
  "admin/iris-learning": "admin/iris/review",
  "admin/datasources": "admin/discovery/coverage",
  "admin/snmp": "admin/discovery/snmp",
  "admin/telemetry-coverage": "admin/discovery/telemetry",
  // ── Administration → Platform split (owner IA, 2026-09-05) ────────────────
  // The provider-level leaves left Administration for the new, provider-only
  // Platform section. Leaf ids were preserved, so every saved bookmark and
  // configured landing keeps resolving to the SAME page at its new address.
  "admin/auth": "platform/auth",
  "admin/data-protection": "platform/data-protection",
  "admin/health": "platform/health",
  "admin/grafana": "platform/grafana",
  "admin/opensearch": "platform/opensearch",
  "admin/regions": "platform/regions",
  "admin/graphql": "platform/graphql",
  // The debugger GUI's agreed route id carries a "tools" segment the two-part
  // section/leaf router has no room for, so it is aliased onto the real leaf
  // rather than left to fall back to the section's first page.
  "platform/tools/pipeline-debugger": "platform/pipeline-debugger",
  "platform/tools": "platform/health",
  // Licence came BACK (2026-09-05, after the read split): the GET is
  // requireAdmin with a per-tenant projection, so the page is tenant-level and
  // the alias points the other way — every link written while it lived under
  // Platform still resolves.
  "platform/licence": "admin/licence",
  // Explain + Stack rail sections dissolved into Administration (2026-07-10);
  // bare hashes land on their old first page. Stack's four leaves have since
  // moved on to the Platform section, so the bare hash follows them.
  "explain": "admin/access",
  "stack": "platform/health",
  // panels.tsx ghost drill routes (never existed as sections — they silently
  // fell back to Home before the redesign; now they land where they meant to)
  "alerts/active": "operations/alerts",
  "alerts/incidents": "operations/incidents",
  "topology/map": "infrastructure/sites/map",
  "topology/tunnels": "investigate/paths/tunnels",
  "topology-canvas": "investigate/topology",
};
// Leaf-preserving section renames (leaf ids kept in the move). Applied only
// when table 1 has no exact entry.
const LEGACY_SECTION_ALIAS: Record<string, string> = {
  explain: "admin",
  // Every leaf the old Stack section carried (health · grafana · opensearch ·
  // graphql) now lives in Platform, so the leaf-preserving rename points there.
  stack: "platform",
  dashboards: "overview",
  monitoring: "operations",
  incident: "overview",
  automation: "infrastructure",
  logs: "explore",
  alerts: "operations",
  topology: "investigate",
};

// aliasSegs maps a legacy path (split on "/") to its canonical segments, or
// null when the path is already canonical (or unknown — resolveRoute then
// applies its usual first-section/first-leaf fallback).
function aliasSegs(segs: string[]): string[] | null {
  // A three-segment key is tried FIRST, so a route that names a group as well
  // as a leaf ("platform/tools/pipeline-debugger") maps onto the real
  // section/leaf pair instead of being read as leaf "tools" plus an in-page
  // sub-item. Only the three consumed segments are replaced; anything deeper
  // (a genuine sub-item suffix) is preserved.
  if (segs.length >= 3) {
    const exact3 = LEGACY_ROUTE_ALIAS[`${segs[0]}/${segs[1]}/${segs[2]}`];
    if (exact3) return [...exact3.split("/"), ...segs.slice(3)];
  }
  const key = segs.length >= 2 ? `${segs[0]}/${segs[1]}` : segs[0];
  const exact = LEGACY_ROUTE_ALIAS[key];
  if (exact) return [...exact.split("/"), ...segs.slice(2)];
  const section = LEGACY_SECTION_ALIAS[segs[0]];
  if (section) return [section, ...segs.slice(1)];
  const bare = LEGACY_ROUTE_ALIAS[segs[0]];
  if (bare) return [...bare.split("/"), ...segs.slice(1)];
  return null;
}

// canonicalHash rewrites a legacy hash to its canonical form, PRESERVING any
// sub-item suffix and ?query (deep-link params). Returns null when the hash is
// already canonical. App.tsx applies this via history.replaceState so pages
// that read their tab from the third hash segment always see canonical routes.
// #/resource/... is a first-class route and is never rewritten.
export function canonicalHash(hash: string): string | null {
  const raw = hash.replace(/^#\/?/, "");
  const qi = raw.indexOf("?");
  const path = qi >= 0 ? raw.slice(0, qi) : raw;
  const query = qi >= 0 ? raw.slice(qi) : "";
  if (!path || path.split("/")[0] === "resource") return null;
  const next = aliasSegs(path.split("/"));
  if (!next) return null;
  return `#/${next.join("/")}${query}`;
}

// Parse "#/section/leaf" into the section + active leaf, with fallbacks. The nav
// defaults to the full tree; pass a filtered tree to keep hidden routes
// unreachable via the hash (they fall back to the first visible entry).
function canonicalPath(hash: string): [string, string | undefined] {
  const path = hash.replace(/^#\/?/, "").split("?")[0]; // drop ?query (deep-link params)
  const segs = path.split("/");
  const aliased = aliasSegs(segs) ?? segs;
  return [aliased[0], aliased[1]];
}

export function resolveRoute(hash: string, nav: NavSection[] = NAV): Resolved {
  const [sectionId, leafId] = canonicalPath(hash);
  const section = nav.find((s) => s.id === sectionId) ?? nav[0];
  if (!section.children) return { section };
  const leaf = section.children.find((l) => l.id === leafId) ?? section.children[0];
  return { section, leaf };
}

// landingResolves reports whether an administratively-configured landing route
// points at a REAL, ACCESSIBLE leaf in the given (already principal-filtered) nav —
// i.e. resolveRoute round-trips it instead of silently falling back. Used to apply a
// configured default landing only when it's valid for this user; otherwise the app
// keeps its built-in home. (resolveRoute never reports "not found", so we compare.)
export function landingResolves(hash: string, nav: NavSection[] = NAV): boolean {
  // Compare against the CANONICAL path so a landing saved before the redesign
  // keeps validating (it resolves to the moved leaf).
  const [sectionId, leafId] = canonicalPath(hash);
  if (!sectionId) return false;
  const r = resolveRoute(hash, nav);
  if (r.section.id !== sectionId) return false;
  return !leafId || r.leaf?.id === leafId;
}

// Build the canonical route string for a section (first leaf if grouped).
export function routeFor(section: NavSection, leaf?: NavLeaf): string {
  if (section.children) return `${section.id}/${(leaf ?? section.children[0]).id}`;
  return section.id;
}

// A flat, navigable destination — one entry per leaf (or per leafless section).
// Powers the ⌘K command palette. `action` mirrors NavSection.action (copilot).
export type NavDestination = {
  label: string; // "Section · Leaf"
  section: string; // section label, for grouping/secondary text
  route: string; // hash route (without leading #/)
  action?: "copilot";
};

// navDestinations flattens the nav into the list of places ⌘K can jump to.
// Defaults to the full tree; pass a filtered tree so the palette can't jump to
// sections the current user isn't allowed to see.
export function navDestinations(nav: NavSection[] = NAV): NavDestination[] {
  const out: NavDestination[] = [];
  for (const s of nav) {
    if (s.action) {
      // The action itself ("Ask Iris" opens the slide-over) …
      out.push({ label: s.label, section: s.label, route: s.id, action: s.action });
      // … and, when the section also routes, every leaf as a real destination.
      // Without this an acting section's pages would be unreachable from ⌘K,
      // which is where an operator who knows the page name looks first.
      for (const l of s.children ?? []) {
        out.push({ label: `${s.label} · ${l.label}`, section: s.label, route: `${s.id}/${l.id}` });
      }
      continue;
    }
    if (s.children) {
      for (const l of s.children) {
        const label = l.label === s.label ? s.label : `${s.label} · ${l.label}`;
        out.push({ label, section: s.label, route: `${s.id}/${l.id}` });
        // Deep-link sub-categories (e.g. API Access ▸ Token Policy) into ⌘K.
        for (const sub of l.subItems ?? []) {
          out.push({ label: `${s.label} · ${sub.label}`, section: s.label, route: sub.route ?? `${s.id}/${l.id}/${sub.id}` });
        }
      }
    } else {
      out.push({ label: s.label, section: s.label, route: s.id });
    }
  }
  return out;
}
