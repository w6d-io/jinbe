<h1 align="center">Jinbe</h1>

<p align="center"><strong>The RBAC control plane for self-hosted auth.</strong></p>

<p align="center">
  Identity groups · service roles · route permissions · OPA bundles · Oathkeeper rules — one API.
</p>

<p align="center">
  <a href="./LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <a href="https://nodejs.org/"><img alt="Node ≥ 22" src="https://img.shields.io/badge/node-%E2%89%A522-339933?logo=node.js&logoColor=white"></a>
  <a href="https://www.typescriptlang.org/"><img alt="TypeScript" src="https://img.shields.io/badge/typescript-strict-3178C6?logo=typescript&logoColor=white"></a>
  <a href="https://fastify.dev/"><img alt="Fastify" src="https://img.shields.io/badge/fastify-4-000000?logo=fastify&logoColor=white"></a>
  <img alt="Tests" src="https://img.shields.io/badge/tests-450%2B%20passing-brightgreen">
  <a href="https://www.conventionalcommits.org/"><img alt="Conventional Commits" src="https://img.shields.io/badge/conventional%20commits-1.0.0-FE5196?logo=conventionalcommits&logoColor=white"></a>
  <a href="./CONTRIBUTING.md"><img alt="PRs welcome" src="https://img.shields.io/badge/PRs-welcome-brightgreen"></a>
</p>

<p align="center">
  <sub>Self-hosted alternative to managed OAuth platforms · MIT · Production-grade · Multi-tenant ready</sub>
</p>

---

Jinbe is the management layer that glues [Ory Kratos](https://www.ory.sh/kratos/) (identity), [Ory Oathkeeper](https://www.ory.sh/oathkeeper/) (API gateway), [OPAL](https://github.com/permitio/opal) (policy distribution) and [OPA](https://www.openpolicyagent.org/) (policy engine) into a single, programmable RBAC system. Together, that stack is a self-hosted alternative to managed OAuth and SSO products like Auth0, Okta or Cognito — without the per-MAU bill, without vendor lock-in, and without giving up control of identity data.

Where the others are protocol servers, Jinbe is the **API + audit + policy authorship layer** on top. One HTTP surface for users, groups, services, roles, route-permissions, Oathkeeper rules, and OPA bundles. Everything is versioned in Redis, streamed through OPAL, and audited to a stream you can ship anywhere.

---

## What you get

| Concern | What Jinbe does |
|---|---|
| **Identity groups** | Reads / writes `metadata_admin.groups` on Kratos identities |
| **Service roles** | Stores `role → permission` maps per registered service in Redis |
| **Route permissions** | Maps HTTP `method + path` to a required permission |
| **Oathkeeper rules** | Serves access rules dynamically over HTTP — no ConfigMap reload |
| **OPA policy sync** | Exposes an OPA bundle endpoint; OPAL pulls and distributes it |
| **Multi-tenant scoping** | Org-scoped user management endpoints (`/api/organizations/:orgId/...`) |
| **Machine-to-machine auth** | In-cluster callers authenticate with a Kubernetes ServiceAccount token; external ones with a Hydra `client_credentials` key |
| **Privilege-escalation guards** | 422-gated assignment of admin-power groups, with optional MFA enforcement |
| **Audit log** | Every mutation and authz decision appended to a Redis Stream |
| **Backup / restore** | Snapshots of the access model, people's org roles and direct grants, site intents, platform settings and organizations — as a file or in S3 (accounts and OAuth clients need a database backup) |
| **Bootstrap** | Seeds default groups, roles and Oathkeeper rules on first start |

---

## Architecture

```
            Browser / API client
                    │
                    ▼
            Oathkeeper proxy  ◄── access rules ──  Jinbe  /api/oathkeeper/rules
                    │                                  │
       cookie_session ──► Kratos                       │  RBAC data (Redis)
       remote_json    ──► OPA                          │
                              ▲                        │
                          OPAL client                  │
                              │                        │
                          OPAL server ◄── Jinbe  /api/opa/bundle
                              │
                              ▼
                       Upstream service
                  (sees X-User-Id, X-User-Email, X-User-Groups)
```

### Request flow

1. Browser hits Oathkeeper.
2. Oathkeeper checks the session via Kratos `/sessions/whoami`.
3. Oathkeeper asks OPA at `/v1/data/rbac/allow` with `{ subject, email, groups, path, method }`.
4. OPA decides using RBAC data that OPAL last pushed.
5. On allow, Oathkeeper forwards the request with identity headers injected.
6. Jinbe is the source of truth — it serves both the Oathkeeper rule feed and the OPA data bundle.

### Identity headers a site receives

Every identity header is set by the gateway or blanked, never passed through from the client.

| Header | Value |
|---|---|
| `X-User-Id`, `X-User-Email` | the session's subject and address |
| `X-User-Groups` (opt-in, see below) | the caller's groups: a **JSON array**, e.g. `["staff-support"]` |
| `X-User-Roles`, `X-User-Permissions` (opt-in, see below) | the caller's roles and permissions **in this site's app only** (platform grants, direct grants included; never another org's): **JSON arrays**, e.g. `["support"]`, `["orgs:read","users:read"]`; `[]` when none |
| `X-User-AAL`, `X-User-2FA-At` | the session's sign-in strength and when it last proved a second factor |
| `X-Impersonator-Id`, `X-Impersonator-Email` (only with `IMPERSONATION_ENABLED`) | empty, except while an administrator browses the site as the user (read-only): then the administrator's identity id and address, and `X-User-*` are the user's |

Parse the arrays as JSON, not as comma-separated lists. `X-User-Groups`, `X-User-Roles` and `X-User-Permissions` are blank by default. They are sent only on a gate with `passRoles: true` whose "Who may pass" is the policy, and only when the platform sets `SITES_ROLE_HEADERS=true`. Those gates ask the decision endpoint (`SITES_AUTHZ_DECISION_URL`, or the gateway's remote_json remote with `/allow` → `/decision`), and the decision proxy must emit them (opa-authz-proxy ≥ v0.5.0). Otherwise they arrive blank.

Jinbe **ignores** the `x-user-*` headers Oathkeeper injects for downstream services. Its own trust anchors are the `ory_kratos_session` cookie (validated against Kratos `/sessions/whoami`) and — when enabled — a Kubernetes ServiceAccount token verified by the cluster's API server. Trusting the headers would let any in-cluster pod impersonate an admin by setting them.

---

## Notification System (Sidecar)

Jinbe ships a **pluggable notification system** that pushes entity events (user/org/role CRUD) to external services. Events are written to a Redis Stream (`notifications:outbox`) for durable, at-least-once delivery with automatic retry.

```
Controller mutation
        │
        ▼
  notificationService.emit()  →  Redis Stream (XADD)
                                       │
                                  Consumer loop (XREADGROUP)
                                       │
                                  ┌────┴────┐
                                  │Notifier │  (pluggable transport)
                                  └────┬────┘
                                       │
                             HTTP POST /ingest
                                       │
                                  jinbe-service  →  PG + Kafka
```

### Enabling

Set `JINBE_SERVICE_URL` to activate the HTTP notifier:

```yaml
JINBE_SERVICE_URL: http://jinbe-service:8080
```

When set, every user/org/role mutation in the admin and organization-user controllers emits an event to the sidecar. The sidecar materializes the event to PostgreSQL and publishes it to Kafka via the transactional outbox.

### Delivery guarantees

- **Durable**: events are persisted in a Redis Stream before the HTTP response is sent
- **Retry**: failed deliveries are retried with exponential backoff (1s → 30s max)
- **Reclaim**: unacknowledged events are reclaimed after 30s of idle time
- **Dismiss**: events older than 1 hour are dismissed (acknowledged without delivery)
- **Non-blocking**: `emit()` returns immediately; the consumer loop runs in the background

### Adding a new transport

Implement the `Notifier` interface and register it in `server.ts`:

```ts
import type { Notifier, EntityEvent, NotifyResult } from './services/notifications/index.js'

class KafkaNotifier implements Notifier {
  readonly name = 'kafka'
  async notify(event: EntityEvent): Promise<NotifyResult> {
    // publish to Kafka topic
    return { acknowledged: true }
  }
}

// In server.ts after bootstrap:
notificationService.register(new KafkaNotifier())
```

### Event shape

```json
{
  "action": "created",
  "entity_type": "user",
  "payload": {
    "id": "...",
    "email": "alice@example.com",
    "display_name": "Alice",
    "organization_id": "...",
    "status": "active"
  },
  "timestamp": "2026-05-15T22:00:00.000Z"
}
```

---

## Stack requirements

| Component | Role | Min version |
|---|---|---|
| [Ory Kratos](https://www.ory.sh/kratos/docs/) | Identity & session | v1.x |
| [Ory Oathkeeper](https://www.ory.sh/oathkeeper/docs/) | Gateway / access proxy | v0.40+ |
| [OPAL Server + Client](https://docs.opal.ac/) | Policy + data distribution | v0.7+ |
| [OPA](https://www.openpolicyagent.org/) | Policy evaluation | v0.60+ |
| Redis | RBAC store + audit stream | v7+ |

Jinbe doesn't replace any of these. It's the API and the audit on top.

---

## Quick start (local)

```bash
git clone https://github.com/<org>/jinbe
cd jinbe
cp .env.example .env       # edit ENCRYPTION_KEY at minimum
docker compose up -d       # Redis + OPA + Jinbe
```

- API → http://localhost:3000
- Swagger → http://localhost:3000/docs
- Healthz → http://localhost:3000/health

For a full stack (Kratos + Oathkeeper + OPAL + OPA + Redis + Jinbe), see [Helm chart](#helm-chart).

### Minimal required env

| Variable | Purpose |
|---|---|
| `ENCRYPTION_KEY` | ≥ 32 chars. Encrypts stored DB credentials. |
| `REDIS_URL` | RBAC store + audit stream. Defaults to `redis://redis:6379`. |
| `KRATOS_PUBLIC_URL` / `KRATOS_ADMIN_URL` | Ory Kratos endpoints. |
| `OPA_URL` | Where the admin middleware queries OPA. |

The full list lives in [.env.example](./.env.example) — every variable is documented.

### First-run bootstrap admin

```bash
ADMIN_EMAIL=admin@example.com
ADMIN_PASSWORD=<at-least-16-characters-no-weak-prefix>
ADMIN_NAME=Admin
```

These are only consulted on the very first start (empty Redis). On subsequent restarts, bootstrap is a no-op.

---

## API overview

### Auth
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/whoami` | Current session identity |

Every non-public route accepts either credential: an `ory_kratos_session` cookie (humans) or, when `K8S_SA_AUTH_ENABLED=true`, a Kubernetes ServiceAccount token as `Authorization: Bearer …` (machines — see [machine-to-machine auth](#machine-to-machine-auth)).

### Users (global admin)
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/admin/users` | List Kratos identities. Response includes `credentials.{totp,webauthn,lookup_secret}` so admin UIs can render 2FA state. |
| `GET / PUT` | `/api/admin/users/:email/groups` | Get or set a user's groups. See [security gates](#security-gates). |

### Users (org-scoped)
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/organizations/:orgId/users` | List users in an org |
| `POST` | `/api/organizations/:orgId/users` | Create user in an org |
| `GET / PUT / DELETE` | `/api/organizations/:orgId/users/:id` | Per-user operations |
| `GET` | `/api/organizations/:orgId/users/:id/groups` | A member's groups in the org. Changes go through `PUT /api/organizations/:orgId/users/:id/grants`. |

### Groups
| Method | Path | Description |
|---|---|---|
| `GET / POST` | `/api/admin/rbac/groups` | List / create groups |
| `PUT / DELETE` | `/api/admin/rbac/groups/:name` | Update / delete a group |

### Services
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/admin/rbac/services` | List services |
| `GET / PUT` | `/api/admin/rbac/services/:name/roles` | Read / replace service role-permission map |
| `GET / PUT` | `/api/admin/rbac/services/:name/routes` | Read / replace route-permission map |

### Access rules
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/oathkeeper/rules` | **Feed Oathkeeper points its `repositories` at this URL.** |

### Audit
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/audit/events` | Audit trail (audit/v1, read from Loki) |

### Bundle
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/admin/rbac/bundle/export` | Download the current snapshot (format 2; no accounts, no OAuth clients) |
| `POST` | `/api/admin/rbac/bundle/import` | Restore a snapshot file (format 1 or 2; gateway rules never restored, organizations never deleted, applied sites published again) |
| `GET` | `/api/admin/rbac/bundle/backups/download?key=` | Download one S3 snapshot |

### OPA / OPAL
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/admin/rbac/opal-datasource` | OPAL external data source config |

---

## Security gates

`PUT /api/admin/users/:email/groups` (and the org-scoped equivalent) enforce two non-bypassable rules whenever a *newly added* group grants admin power:

| Status | `error` | Trigger |
|---|---|---|
| `422` | `privilege_escalation_blocked` | The actor doesn't hold the authority to grant that level. Global path: actor isn't a `super_admin`. Org-scoped path: actor doesn't hold `*` permission for the target org. |
| `422` | `mfa_required` | The *target* user has no second factor configured (TOTP / WebAuthn / lookup secret) but is being added to a system + admin-power group. |

**Why 422 and not 403:** ingress-nginx `custom-http-errors` rewrites 4xx / 5xx through a default backend that strips the response body and CORS headers. 422 isn't in that list, so the body and `Access-Control-Allow-Origin` reach the browser — clients can render meaningful toasts instead of "Failed to fetch."

**Fail-closed identity resolution:** if Kratos cannot resolve the target user, the request returns `404 Not Found`. Previously the admin path silently returned `200` with `id: null`, which bypassed the MFA gate when Kratos was degraded. That hole is now closed.

---

## Machine-to-machine auth

Two ways for a service to call Jinbe without a browser session. Pick by where the caller runs:

| Caller | Credential | Why |
|---|---|---|
| Pod in Jinbe's own cluster | **Kubernetes ServiceAccount token** | No secret to distribute, kubelet-rotated, audience-bound, revoked with the pod |
| Anything else (external, or another managed cluster) | **Hydra `client_credentials` API key** (`/api/organizations/:orgId/api-keys`) | Jinbe can't `TokenReview` a token minted by a cluster it doesn't hold credentials for |

### ServiceAccount tokens (in-cluster)

Jinbe never verifies the token signature itself — it hands the token to the cluster's API server via `TokenReview`, the only authority on its own tokens. The resulting `system:serviceaccount:<ns>:<sa>` is mapped to a **synthetic subject** `<sa>.<ns>@K8S_SA_EMAIL_DOMAIN`, and everything downstream (OPA group/role/permission resolution, org scoping, audit) runs exactly as it does for a human. Authentication is therefore *not* authorization: a valid token whose synthetic subject has no Kratos identity resolves to zero permissions and gets `403`.

**1. Let Jinbe call TokenReview.** Its ServiceAccount needs `create` on `tokenreviews` — the built-in ClusterRole exists for this:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: jinbe-token-review
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: system:auth-delegator
subjects:
  - kind: ServiceAccount
    name: jinbe          # Jinbe's own ServiceAccount
    namespace: auth      # Jinbe's namespace
```

**2. Enable it on Jinbe:**

```
K8S_SA_AUTH_ENABLED=true
K8S_SA_TOKEN_AUDIENCE=jinbe
K8S_SA_EMAIL_DOMAIN=serviceaccount.cluster.local
K8S_SA_ALLOWED_SUBJECTS=acme-prod:provisioner    # optional; `acme-prod:*` also works
```

**3. Give the caller a projected token with an explicit audience:**

```yaml
spec:
  serviceAccountName: provisioner
  containers:
    - name: app
      volumeMounts:
        - { name: jinbe-token, mountPath: /var/run/secrets/jinbe, readOnly: true }
  volumes:
    - name: jinbe-token
      projected:
        sources:
          - serviceAccountToken:
              path: token
              audience: jinbe
              expirationSeconds: 3600
```

**Re-read the file on every request** — kubelet rotates it in place at ~80% of lifetime, so a token cached at startup starts failing after ~48 minutes.

**4. Create the synthetic identity** (as a human admin, once per ServiceAccount). For `system:serviceaccount:acme-prod:provisioner`:

```bash
curl -X POST "https://api.example.com/api/organizations/$ORG/users" \
  -H 'content-type: application/json' -b "ory_kratos_session=$SESSION" \
  -d '{
        "email": "provisioner.acme-prod@serviceaccount.cluster.local",
        "name":  "ServiceAccount provisioner (acme-prod)",
        "groups": ["<org-admin-group>"],
        "sendInvite": false
      }'
```

One call sets `organization_id` and the group, through the same delegation/containment guard as the group-assign endpoint. Keep `sendInvite: false` — the address isn't routable. Grant the same group a human org admin would get for that org, not `admins` / `super_admins`. The identity has no credentials, so it can never log in interactively.

**5. Call Jinbe from the pod:**

```bash
curl -H "Authorization: Bearer $(cat /var/run/secrets/jinbe/token)" \
     "https://api.example.com/api/organizations/$ORG/users/$USER_ID"
```

### Security properties

- **Audience binding is load-bearing.** Jinbe asks the API server to validate `K8S_SA_TOKEN_AUDIENCE`, and rejects a review that comes back authenticated with *no* audience — that means "valid for the API server's own audience", i.e. a default pod token. Without this, every pod's default token would be a Jinbe credential and a token sent to Jinbe could be replayed against the API server. Never point `K8S_SA_TOKEN_AUDIENCE` at `https://kubernetes.default.svc`.
- **`K8S_SA_EMAIL_DOMAIN` must not be routable.** Synthetic subjects share the identity namespace with human logins; a registrable domain would let a human identity impersonate a ServiceAccount.
- **Fail-closed everywhere.** Unreachable API server, missing RBAC grant, `authenticated: false`, audience mismatch, a non-ServiceAccount subject, or a subject outside `K8S_SA_ALLOWED_SUBJECTS` all deny.
- **No step-up.** A machine principal carries no `aal` / session, so MFA-gated routes (`requireRecentMfa`) can never be satisfied by one. That's deliberate.
- **A rejected token falls through**, rather than short-circuiting the request — so a caller sending both a stale token and a valid session still authenticates as the human.
- **Caching.** `TokenReview` results are cached by token hash for `K8S_SA_CACHE_TTL_MS`, always capped by the token's own `exp`; failures are cached ~10s so a token spray can't hammer the API server.
- **`/api/admin/*` stays human-only** unless you deliberately put a synthetic identity in `admins`. Prefer the org-scoped endpoints: a machine confined to one org can't reach a sibling tenant.

### Troubleshooting

| Symptom | Cause |
|---|---|
| `401` | `TokenReview` rejected the token. Check Jinbe logs for the audience-mismatch or "not a ServiceAccount" warning; confirm the `system:auth-delegator` binding exists. |
| `403` | Token verified, but the synthetic subject has no OPA-resolved permission for that org. Check the identity's group, and that `manageable_orgs` includes the org. |
| Works, then fails after ~48 min | The caller cached the token instead of re-reading the projected file after kubelet rotation. |

---

## Bootstrap behaviour

On first start with an empty Redis:

1. Creates default groups: `super_admins`, `admins`, `devs`, `viewers`, `users`.
2. Creates default roles for `global` and `jinbe` services.
3. Seeds Oathkeeper access rules templated from `AUTH_DOMAIN`, `APP_DOMAIN`, `API_DOMAIN`.
4. With backup on, restores the backup's `latest.json` over what was just seeded (what code defines is kept, applied sites are published again), as `BACKUP_RESTORE_ON_FIRST_INIT` says (see [Backup](#backup)).
5. Creates the bootstrap admin identity in Kratos (if `ADMIN_EMAIL` is set).
6. Retries up to 15× in background if Redis or Kratos are not ready yet.

Subsequent restarts are idempotent — bootstrap is skipped when the bootstrap marker is present.

A pre-flight helper for migrating an existing cluster (originally bootstrapped under an older inline code path) is in [`scripts/seed-bootstrap-marker.sh`](./scripts/seed-bootstrap-marker.sh).

---

## Helm chart

A Helm chart is published separately and bundles the full stack (Kratos, Oathkeeper, OPAL, OPA, Redis, Jinbe) so a fresh cluster can come up with one `helm install`.

### Minimum viable values

```yaml
global:
  domain: example.com   # used to derive auth.<domain>, app.<domain>, api.<domain>

jinbe:
  enabled: true
  env:
    ENCRYPTION_KEY: "" # REQUIRED — ≥ 32 chars
```

That's it. Every other URL is templated from the Helm release name + namespace + `global.domain` (see [auto-computed below](#auto-computed-by-the-chart)).

### Full env catalog

#### Required

| Variable | Notes |
|---|---|
| `ENCRYPTION_KEY` | ≥ 32 chars. Encrypts stored DB credentials at rest. |

#### First-boot bootstrap admin (optional — only consulted with an empty Redis)

| Variable | Default | Notes |
|---|---|---|
| `ADMIN_EMAIL` | unset | If set, creates a Kratos identity with this email on first boot. |
| `ADMIN_PASSWORD` | unset | ≥ 16 chars, must not start with a weak prefix (`changeme`/`password`/`admin`/`123`). Required if `ADMIN_EMAIL` is set. Bootstrap refuses to seed a weak value. |
| `ADMIN_NAME` | `Admin` | Display name for the bootstrap admin. |

#### Auto-computed by the chart

Every value in this group can be overridden via `jinbe.env.<NAME>` but you almost never need to. The chart templates them from the Helm release.

| Variable | Auto-computed as |
|---|---|
| `REDIS_URL` | `redis://<release>-redis-master:6379` |
| `KRATOS_PUBLIC_URL` | `http://<release>-kratos-public:80` |
| `KRATOS_ADMIN_URL` | `http://<release>-kratos-admin:80` |
| `OPA_URL` | `http://<release>-opal-client:8181` |
| `OPAL_SERVER_URL` | `http://<release>-opal-server:7002` |
| `OPA_DATA_URL` | `http://<release>-opal-client:8181` |
| `OPA_AUTHZ_REMOTE` | `http://<release>-opa-authz-proxy:8080/v1/data/rbac/allow` |
| `JINBE_INTERNAL_URL` | `http://<release>-jinbe:8080` (URL opal-server uses to fetch RBAC data) |
| `OPAL_DATA_FETCHER` | `ClientTokenFetchProvider` when `opal.client.clientTokenFetcher.enabled`: data source entries name the opal-client fetch provider instead of carrying the client token |
| `LOGIN_UI_URL` | `http://<release>-kratos-login-ui:80` |
| `ADMIN_UI_URL` | `http://<release>-admin-ui:80` |
| `AUTH_DOMAIN` | `global.authDomain` or `auth.<global.domain>` |
| `APP_DOMAIN` | `global.appDomain` or `app.<global.domain>` |
| `AUTH_DOMAIN_ALIASES` | `global.authDomainAliases`, comma-joined (unset when empty) |
| `APP_DOMAIN_ALIASES` | `global.appDomainAliases`, comma-joined (unset when empty) |
| `API_DOMAIN` | same as `APP_DOMAIN` |
| `SERVICE_DEFAULT_NAMESPACE` | `.Release.Namespace` |
| `SERVICE_DEFAULT_DOMAIN` | same as `APP_DOMAIN` |
| `SERVICE_DEFAULT_PORT` | `8080` |
| `CORS_ORIGIN` | `https://<APP_DOMAIN>,https://<AUTH_DOMAIN>`, then `https://<alias>` for each alias |
| `RELEASE_NAME` | `.Release.Name` |
| `APP_VERSION` | `image.tag` or `Chart.AppVersion` |
| `COMMIT_SHA` | same as `APP_VERSION` |

#### Server runtime (override only if you need to)

| Variable | Default | Notes |
|---|---|---|
| `NODE_ENV` | `production` | |
| `PORT` | `3000` | Container listens on this port. |
| `HOST` | `0.0.0.0` | |
| `BASE_URL` | unset | Absolute external URL of the API. Drives `links` in responses. |
| `LOG_LEVEL` | `info` | `fatal\|error\|warn\|info\|debug\|trace`. |
| `ENABLE_SWAGGER` | `false` (chart) / `true` (raw) | Toggles `/docs`. Disabled by default in chart for production. |
| `APP_NAME` | `jinbe` | Identifier passed to OPA for fine-grained authorization. |

#### CORS

| Variable | Default | Notes |
|---|---|---|
| `CORS_ORIGIN` | auto (chart) / `*` (raw) | Comma-separated allow-list. |
| `CORS_CREDENTIALS` | `false` | Set `true` to enable `Access-Control-Allow-Credentials`. |
| `DISABLE_CORS` | `true` (chart `extraEnv`) / `false` (raw) | Set `true` when an upstream proxy (ingress-nginx / Oathkeeper) emits its own CORS headers — prevents browsers rejecting duplicate `Access-Control-Allow-Origin`. |

#### Rate limiting

| Variable | Default | Notes |
|---|---|---|
| `RATE_LIMIT_MAX` | `100` | Requests per window. |
| `RATE_LIMIT_TIME_WINDOW` | `60000` | Window in milliseconds. |
| `TRUSTED_PROXY_HOPS` | `1` | Proxies trusted in front of jinbe, the socket peer first; the client is the X-Forwarded-For entry after them. `1` = Envoy (or nginx) → Oathkeeper → jinbe (Oathkeeper forwards the header untouched). `0` = the socket peer. |
| `TRUST_ENVOY_EXTERNAL_ADDRESS` | `false` | Prefer Envoy's `x-envoy-external-address`. Only where every external request reaches jinbe through Envoy; elsewhere the client writes it. |

#### Redis

| Variable | Default | Notes |
|---|---|---|
| `REDIS_URL` | auto | See above. |
| `REDIS_PASSWORD` | unset | If your Redis requires AUTH. |
| `REDIS_DB` | `0` | Logical DB index. |
| `REDIS_AUDIT_STREAM` | `auth:audit:events` | Stream key for audit events. |

#### Backup

Chart: the `backup` block (`backup.enabled`, `backup.s3.*`, `backup.schedule`, `backup.restoreOnFirstInit`).

| Variable | Default | Notes |
|---|---|---|
| `BACKUP_ENABLED` | `false` | Read and write snapshots in S3 (credentials from the default AWS chain, IRSA). |
| `BACKUP_S3_BUCKET` | unset | The bucket. |
| `BACKUP_S3_PREFIX` | `auth-backup` | Key prefix; `latest.json` sits under it. |
| `BACKUP_S3_REGION` | `eu-west-3` | Bucket region. |
| `BACKUP_SCHEDULE` | `0 2 * * *` | jinbe's own scheduled backup (cron, UTC). |
| `BACKUP_RESTORE_ON_FIRST_INIT` | `auto` | First init only (no bootstrap marker). `auto`: restore `latest.json` when backup is on; keep the freshly seeded model when there is none or the import fails. `false`: never restore, for a deliberate fresh rebuild (logs `first init: restore skipped`). `true`: disaster recovery: restore or fail the bootstrap with exit code 9 (backup off, no `latest.json`, or a failed import). No marker is written, so the next run tries again. |

#### Sidecar notification

| Variable | Default | Notes |
|---|---|---|
| `JINBE_SERVICE_URL` | unset | When set, enables the notification system. Events are pushed to `<url>/ingest`. Example: `http://jinbe-service:8080`. |

#### Machine-to-machine auth (optional)

See [machine-to-machine auth](#machine-to-machine-auth) for the full setup — including the `system:auth-delegator` ClusterRoleBinding Jinbe's ServiceAccount needs before `K8S_SA_AUTH_ENABLED` does anything.

| Variable | Default | Notes |
|---|---|---|
| `K8S_SA_AUTH_ENABLED` | `false` | Accept projected Kubernetes ServiceAccount tokens as a Bearer credential, verified via `TokenReview`. |
| `K8S_SA_TOKEN_AUDIENCE` | `jinbe` | Audience the caller's token must carry. **Never** set this to the API server's own audience (`https://kubernetes.default.svc`) — every pod's default token would become a Jinbe credential. |
| `K8S_SA_EMAIL_DOMAIN` | `serviceaccount.cluster.local` | Domain of the synthetic subject `<sa>.<ns>@<domain>`. Must not be routable or registrable. |
| `K8S_SA_ALLOWED_SUBJECTS` | unset | Optional allow-list of `namespace:serviceaccount` (`namespace:*` for a whole namespace). Empty ⇒ no subject filter; Kratos identity + OPA permissions still gate. |
| `K8S_SA_CACHE_TTL_MS` | `60000` | `TokenReview` cache TTL, always capped by the token's own `exp`. |
| `HYDRA_ADMIN_URL` | `http://auth-hydra-admin:4445` | Private Hydra Admin API backing per-org `client_credentials` API keys. Never expose publicly. |
| `HYDRA_ADMIN_TOKEN` / `KRATOS_ADMIN_TOKEN` | unset | Sent as `Authorization: Bearer` on every Hydra / Kratos admin call, for admin APIs behind the chart's token sidecar (`hydra.adminAuth`, `kratos.adminAuth`). Unset ⇒ no header. |
| `API_KEY_ALLOWED_SCOPES` | `api:read,api:write` | Scope catalog validated server-side when an API key is created. |

#### Impersonation (optional)

An administrator holding `users:impersonate` (support, super admins) browses the sites behind the gateway as one user, read-only (`GET`/`HEAD`/`OPTIONS`), for a bounded time; the console and Jinbe keep seeing the administrator. Every site gate that takes the session cookie is rendered with a second `cookie_session` authenticator that asks Jinbe when the request carries the impersonation cookie. Turning it on or off re-renders every site (the rule names change).

| Variable | Default | Notes |
|---|---|---|
| `IMPERSONATION_ENABLED` | `false` | Off: the start route answers 404 and nothing is rendered for it. |
| `IMPERSONATION_CHECK_URL` | unset | Required when enabled: the in-cluster URL the gateway asks, Jinbe's own service followed by `/api/oathkeeper/impersonation/session`. |
| `IMPERSONATION_COOKIE_NAME` | `platform_impersonation` | Must not start with `ory_kratos_session`. Set on `SITES_COOKIE_DOMAIN`, `HttpOnly; Secure; SameSite=Lax`. |
| `IMPERSONATION_MAX_MINUTES` | `30` | The longest (and default) duration of one impersonation; 5 to 60. |

Site front ends that ask the auth host who is signed in follow it too: the edge sends the auth host's `GET /sessions/whoami` to `GET /api/public/impersonation/whoami` when the request carries the impersonation cookie. A page of a published site (by its `Origin`) is told the impersonated user while the impersonation is valid; every other caller — the console, the login UI, a request without an `Origin` — gets Kratos' own answer, relayed unchanged. CORS on that route is the edge's.

#### Dev / debugging (never enable in production)

| Variable | Default | Notes |
|---|---|---|
| `DEV_BYPASS_AUTH` | `false` | Skip Kratos session check; injects a fake user. Only effective when `NODE_ENV=development`. |
| `DEV_USER_EMAIL` | unset | Email used for the dev fake user. |

#### Bootstrap reset (DANGEROUS — CLI only, never used at runtime)

| Variable | Default | Notes |
|---|---|---|
| `JINBE_BOOTSTRAP_DANGEROUS_RESET` | `false` | Set `true` to wipe-and-reseed via the CLI. |
| `JINBE_BOOTSTRAP_RESET_CONFIRM` | unset | Must equal the running image SHA. Guard against accidental fat-fingered resets. |

### Full example

```yaml
global:
  domain: mycorp.com

jinbe:
  enabled: true
  image:
    repository: ghcr.io/<your-org>/jinbe
    tag: ""                          # defaults to Chart.AppVersion
  env:
    ENCRYPTION_KEY: ""               # REQUIRED — ≥ 32 chars
    ADMIN_EMAIL: admin@mycorp.com    # optional — bootstrap admin
    ADMIN_PASSWORD: ""               # ≥ 16 chars, no weak prefix (changeme/password/admin/123)
    ADMIN_NAME: Admin
    LOG_LEVEL: info
    ENABLE_SWAGGER: "false"
  extraEnv:
    DISABLE_CORS: "true"             # leave CORS to ingress-nginx
```

Everything else is auto-derived. Override any `auto-computed` value via `jinbe.env.<NAME>` if your topology differs.

---

## Development

```bash
npm install
npm run dev          # hot reload via tsx watch
npm test             # vitest, ~450 tests
npm run typecheck    # tsc --noEmit
npm run lint
```

See [`CONTRIBUTING.md`](./CONTRIBUTING.md) for branch naming, commit format, and the release flow (`develop` → `main` → tag).

---

## License

MIT
