# Identity & Access

> **Status: implemented.** Local accounts, granular RBAC, multi-tenancy, rotating
> refresh tokens and SSO (OIDC/SAML/LDAP via Keycloak) are live in the Go API and
> under **Administration** (`src/frontend/src/tabs/admin.tsx`). This document is
> both the design rationale and the as-built reference. The identity/saved stores
> persist through a single pluggable backend (`kvstore.go`): file-backed by
> default, **Postgres** with `STORE_BACKEND=postgres` — same methods, same API
> (see *Storage backend* below).
>
> **➜ For the org/tenant hierarchy + isolation model (as-built), see
> [design/org-tenant-model.md](design/org-tenant-model.md) — the canonical
> current-state reference.**
>
> **As-built quick map**
> - Local auth + RBAC: `auth.go`, `rbac.go`, `identity_handlers.go`, `users.go`
> - Rotating refresh tokens: `refresh.go` (single-use, 7d, replay → revoke lineage)
> - SSO broker flow: `oidc.go`; RS256/JWKS verify: `jwks.go`
> - Multi-tenancy isolation: `tenancy.go` (+ `tenancy_test.go`)
> - Endpoints: `POST /api/auth/login` · `POST /api/auth/refresh` ·
>   `GET /api/auth/sso/{config,login,callback}` · `GET /api/auth/permissions`

The goal: turn the current single-admin login into a real, enterprise-ready
identity layer — **multi-tenant**, with **granular RBAC**, **built-in and custom
roles**, and **SSO/SAML/LDAP** — while keeping the Go backend dependency-free
(stdlib-only) by pushing federation out to **Keycloak**.

---

## The two planes

We deliberately split identity into two cooperating planes so the backend stays
lean and the enterprise features are pluggable:

```
                         ┌────────────────────────────┐
   Browser / API client  │  React SPA  ·  API clients  │
                         └───────────────┬────────────┘
                                         │ Bearer <JWT>
                         ┌───────────────▼────────────┐
   AUTHORIZATION plane   │   Go API (stdlib only)      │
   (who can do what)     │  · validates JWT (RS256)    │
                         │  · loads tenant + role grant│
                         │  · enforces RBAC per request│
                         │  · local accounts fallback  │
                         └───────────────┬────────────┘
                                         │ OIDC / token introspection
                         ┌───────────────▼────────────┐
   AUTHENTICATION plane  │   Keycloak (compose svc)    │
   (who you are)         │  · OAuth2/OIDC · SAML2      │
                         │  · LDAP/AD federation       │
                         │  · MFA, brute-force, JIT    │
                         └────────────────────────────┘
```

- **Authentication** (proving identity) → **Keycloak**. It already speaks OIDC,
  SAML 2.0 and LDAP/AD, does MFA and brute-force protection, and brokers
  external IdPs (Okta, Azure AD, Google). We do **not** reimplement SAML/LDAP in
  Go — that is the whole reason to add Keycloak.
- **Authorization** (deciding what you may do) → **our Go API**. RBAC and tenant
  scoping are product logic and stay in-house, enforced on every request.

**Local accounts** remain a first-class, always-available fallback (the existing
PBKDF2 + JWT path), so the stack still works with zero external IdP — Keycloak is
opt-in per deployment.

---

## Data model (PostgreSQL)

The user store moves from `users.json` to PostgreSQL (already in the stack for
app state). Proposed tables:

```
tenants(id, name, slug, settings_jsonb, created_at)

users(id, tenant_id?, email, display_name,
      auth_source ENUM(local|oidc|saml|ldap),
      pw_hash?,            -- only for auth_source=local
      external_subject?,   -- IdP 'sub' for federated users
      status ENUM(active|invited|disabled),
      created_at, last_seen_at)

roles(id, tenant_id?, name, builtin BOOL, description)
      -- tenant_id NULL = global/built-in role

permissions(role_id, module TEXT, level ENUM(none|read|write|admin))
      -- one row per (role, module); module ∈ product sections

memberships(user_id, tenant_id, role_id)
      -- a user can hold different roles in different tenants

api_keys(id, tenant_id, label, hash, scopes TEXT[], created_by,
         created_at, last_used_at, revoked_at?)   -- see API_ACCESS.md
```

A user with `tenant_id NULL` and a `Super Admin` membership is a cross-tenant
operator; everyone else is scoped through `memberships`.

---

## RBAC model

**Modules** map 1:1 to the product's nav sections, so permissions are intuitive:

`Overview · Explore · Alerts · Infrastructure · Topology · Reports · Administration`

As-built there is one additional, deliberately non-nav module:
**`sensitive_data`** — see *Sensitive data & quarantine* below. It exists so
that revealing protected values is its own grant, never a side effect of
being an admin of something else.

**Levels** are a 4-step ladder, monotonic (each implies the one below):

| Level   | Means |
|---------|-------|
| `none`  | section hidden |
| `read`  | view dashboards, alerts, devices |
| `write` | acknowledge/silence alerts, run discovery, edit dashboards |
| `admin` | manage the module's config; on `Administration` = manage identity |

**Built-in roles** (global, non-deletable presets):

| Role        | Shape |
|-------------|-------|
| Super Admin | `admin` on every module, across all tenants |
| Operator    | `write` on Alerts/Infrastructure, `read` elsewhere, no Admin |
| Read-only   | `read` everywhere except Administration |

**Custom roles** are just rows: an admin composes any `(module → level)` grid in
the UI (the matrix on **Administration → Roles**) and scopes it to a tenant.
There is no special-casing — built-in roles are seeded rows with `builtin=true`.

### Enforcement

A single middleware resolves `(user, tenant)` from the JWT, loads the effective
permission grid, and gates each handler with a required `(module, level)`:

```go
mux.Handle("POST /api/alerts/{id}/ack",
    rbac.Require("Alerts", rbac.Write)(ackHandler))
```

Tenant scoping is enforced at the query layer (every tenant-owned table carries
`tenant_id`; the request's tenant is bound into each query). Defense-in-depth:
the UI also hides sections the user can't `read`, but the API is the source of
truth.

---

## Tokens (JWT)

- **Algorithm:** migrate local signing from HS256 → **RS256** so Keycloak and the
  Go API share one verification path (JWKS). Local accounts get tokens signed by
  the API's own RSA key; federated tokens are verified against Keycloak's JWKS.
- **Access token TTL:** short (default **15 min**), configurable.
- **Refresh tokens:** rotating, longer TTL (default **7 days**); refresh endpoint
  issues a new access token and rotates the refresh token (reuse detection).
- **Claims:** `sub`, `tenant`, `roles`, `email`, standard `exp/iat/iss/aud`.
- **Logout / revocation:** refresh-token revocation list in Postgres/Redis.

These knobs surface read-only on **Administration → Authentication → Token
policy** and are set via env / tenant settings.

---

## Keycloak integration

- Add Keycloak as a compose service (its own Postgres schema or DB).
- One **realm** per deployment; **tenants → Keycloak groups** (or realm roles)
  mapped onto NetOps `memberships` via a group/attribute mapper.
- **OIDC:** Authorization Code + PKCE from the SPA; the API validates the
  resulting JWT against Keycloak's JWKS.
- **SAML 2.0:** configured per-tenant in Keycloak (IdP metadata + attribute
  mapping); NetOps never parses SAML itself.
- **LDAP/AD:** Keycloak's LDAP federation provider binds to AD and syncs
  users/groups; group→role mapping flows through the same membership table.
- **JIT provisioning / SCIM:** first federated login upserts a `users` row
  (`auth_source` set, `pw_hash` null); optional SCIM endpoint for push-sync.

The Go backend gains **zero** third-party modules for this — it only learns to
verify RS256 against a JWKS URL (stdlib `crypto/rsa` + `encoding/json`, see
`jwks.go`).

### As-built: bringing SSO up

Keycloak is **default-on**: `sso` is in the installer's default
`COMPOSE_PROFILES` (`DEFAULT_PROFILES` in `scripts/install.py`; it can be
dropped for footprint-constrained installs). `install.py` creates Keycloak's
database and starts the service, so there is no manual `createdb` or
`compose --profile sso up`.

Everything a customer sets — including every secret — is set in the product UI
at **Platform → Security → Authentication** (platform administrator only;
`requirePlatformAdmin` on every route):

1. **Single Sign-On** tile → **Connection**: issuer, client ID, **client
   secret** (write-only, sealed at rest), redirect URL, extra IdP buttons
   (`providers`), and the admin/operator role mapping and default role.
2. **Single Sign-On** tile → **Identity Providers**: upstream SAML/OIDC
   providers brokered through Keycloak (the IdP client secret is write-only).
3. **LDAP / Active Directory** tile: bind DN and **bind password** (write-only).
4. **TACACS+** tile: server and **shared secret** (write-only).

The login page then renders the live providers; a Keycloak realm role in the
admin/operator role lists maps a federated user onto a NetOps built-in role at
first login.

A customer never puts `OIDC_CLIENT_SECRET`, `LDAP_BIND_PASSWORD` or
`TACACS_SECRET` in `.env` (owner rule 2026-12-07). Those env vars (and the
other `OIDC_*` values) remain only as a support/TAC first-boot seed /
break-glass fallback; a configuration saved in the UI is persisted and **wins**
over them (see `docs/runbooks/okta-sso-setup.md` §2b).

---

## Multi-tenancy (as-built)

Tenant isolation is enforced at the API boundary, not just hidden in the UI:

- Every device carries a `tenant_id` (`models.Device`); empty = global/shared.
- Access tokens carry the principal's `tenant` claim (set at login / refresh /
  SSO callback from the user's tenant).
- A principal is **cross-tenant** (sees everything) when it is a super-admin or
  is unbound / bound to the `global` tenant — that covers the seeded admin and
  platform operators. Everyone else is **strictly scoped**: `GET /api/devices`
  returns only their tenant's (and shared/global) devices, `GET /api/alerts` is
  filtered to alerts on devices they can see, fetching another tenant's device by
  id returns **404** (never confirm it exists), and a scoped principal can only
  create devices inside its own tenant and delete only its own (not shared ones).
- Scoping extends past devices/alerts to the rest of the device-keyed surface:
  - **Flows** (`/api/flows/*`) are restricted to rows whose `src_addr`/`dst_addr`
    is one of the principal's device addresses; **tunnels** (`/api/tunnels`) to
    those terminating on a visible device.
  - **Findings** (`/api/findings`) are restricted to those whose `device` column
    matches a visible device id/name.
  - **Saved objects** (`/api/saved`) carry a `tenant_id`: a scoped principal sees
    only its own (and shared/global) objects, may mutate/delete only its own, and
    new objects are stamped with the creator's tenant. **Global search**
    (`/api/search/global`) applies the same device/alert/saved scoping.
  A scoped principal with no visible devices gets an empty (not errored) result.
- API keys are tenant-bound, so a machine client is scoped the same way.

See `tenancy.go`; the cross-tenant leak cases are pinned by `tenancy_test.go`,
`tenancy_saved_test.go` and `tenancy_flows_test.go`.

---

## Sensitive data & quarantine (as-built)

The **`sensitive_data`** module (`internal/rbac/roles.go`) gates reversible
masking — the Sealed Fields feature — and is its own module rather than a
level of `administration` on purpose: revealing a card number is a different
capability from configuring the platform, and an infrastructure or alerting
admin must not acquire it by being an admin of something else. On the
monotonic ladder:

| Level | Means |
|---|---|
| `read`  | see that a field is sealed, and its masked display form |
| `write` | create, edit, delete and preview every data-handling rule (Processors: hiding, sealing, dropping). Since 2026-12-19, not `administration:admin`. A saved role with `administration:admin` and no `sensitive_data` entry is given `write` (never `admin`) once at start, so nobody loses the page |
| `admin` | reveal plaintext through the audited unseal endpoint |

**It also gates quarantine re-attribution — dual-gated with the platform
identity.** `POST /api/quarantine/reattribute` (the audited restore of
unattributable telemetry — `docs/runbooks/security/quarantine-operations.md`,
ADR-SEC-009) requires **both** `sensitive_data:admin` *and* the platform-admin
gate, in that order. The pairing is deliberate: re-attribution unseals other
parties' payloads, so it demands the unseal-equivalent capability **and**
platform custody — a tenant's own `sensitive_data:admin` cannot reach it, and
`GET /api/quarantine` (metadata only) is platform-admin gated as well.

**The `quarantine` key scope is NOT a tenant.** Quarantined payloads are
sealed under a dedicated scope whose token owner is `quarantine` — a name no
tenant can ever be (`t_<hex>` minting). The unseal endpoint refuses any
non-cross principal whose tenant does not match a token's owner **as a 404**
(confirming another owner's token exists is itself a disclosure), which makes
quarantine tokens structurally unreachable by every tenant principal: only a
cross-tenant/platform principal holding `sensitive_data:admin` can ever
resolve them, and in practice only through the re-attribution workflow.

**Audit events involved:**

- **`quarantine_reattribute`** (`secobs.SecEventQuarantineRestore`) — recorded
  explicitly by the restore handler on top of the coarse request-audit
  middleware: actor, actor tenant + cross flag, the `identity_sha`, the
  resolved tenant, and the restored/failed/deleted/delete-failed counts.
  Never payload contents, never a token.
- **The unseal audit shape** (`POST /api/pipeline/processors/unseal`, path
  recorded on every attempt): outcome (`granted`, `denied_cross_tenant`,
  `key_unavailable`, `unreadable`), the value's owning tenant, the
  field/processor/data-type context, the operator's stated reason (bounded),
  the key version, and a token *fingerprint* — deliberately never the
  plaintext or anything derived from it, because an audit trail that leaks
  what it audits concentrates every revealed secret in one admin-readable
  place.

## Storage backend (PostgreSQL ↔ file ↔ memory)

All the JSON-blob stores (users, roles, tenants, API keys, refresh tokens, SNMP
credentials, saved objects) persist through one seam — `Backend` in
`internal/platformdb/kv.go` — so moving them between backends is a swap with **no
change to any store's logic and no change to the HTTP API**:

| `STORE_BACKEND` | Durability | Role |
|---|---|---|
| `postgres` | Durable | **Default for a new installation.** Normalized per-row tables with FORCE Row-Level Security (`internal/platformdb/rows.go`, migrations `0001…`), reached through the vendored, allowlisted `pgx` driver. |
| `file` | Durable | Explicit compatibility / PostgreSQL-less mode: atomic JSON files on the data volume. |
| `memory` | **Ephemeral** | Development and test ONLY. Never a default, never entered implicitly. |

An unknown value is a configuration error that aborts the boot; it is never
downgraded to one of the above. `STORE_BACKEND=postgres` with an unreachable
database also fails the boot — there is no failover to files or RAM, because
authoritative state written to a second backend would silently diverge from the
first (tracker 245).

Not every registry exists on every backend. One that has no implementation on the
configured backend reports itself **unavailable** (`GET /api/registries/status`,
and a `501` from its own routes) instead of quietly using an in-memory store: the
Applications registry is PostgreSQL-only, as are the service catalog and cloud
business services. Enabling and migrating the PostgreSQL backend, including
exactly which collections the one-time file→PostgreSQL importer covers, is in
[`DEPLOY_POSTGRES_APPSTATE.md`](DEPLOY_POSTGRES_APPSTATE.md).

## Build order

1. **Postgres user store + local accounts CRUD** — replace `users.json`; keep
   PBKDF2; add `/api/users` (Super Admin only). *(Foundation.)*
2. **Tenants + memberships + RBAC middleware** — modules/levels, built-in roles
   seeded, enforcement on every handler. Wire **Users/Roles/Tenants** UI.
3. **RS256 + refresh tokens** — token policy, rotation, revocation.
4. **Keycloak** — compose service, OIDC first, then SAML, then LDAP/AD. Wire
   **Authentication** UI.
5. **API keys** — see [`API_ACCESS.md`](API_ACCESS.md).

Each step is independently shippable and leaves the existing login working.

---

## Related

- [`AUTH.md`](AUTH.md) — the current, live auth (single admin, JWT HS256).
- [`API_ACCESS.md`](API_ACCESS.md) — programmatic API & API keys.
- [`ITSM_INTEGRATION.md`](ITSM_INTEGRATION.md) — ServiceNow/Jira ticketing.
- UI: `src/frontend/src/tabs/admin.tsx`.
