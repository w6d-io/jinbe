import type { OathkeeperRule, BootstrapDomains, BootstrapMcp, BootstrapUrls } from './types.js'

/**
 * Build the full set of built-in Oathkeeper access rules from environment-derived inputs.
 *
 * Each rule has a stable `id`. The `upstream-rules` upserter preserves
 * any custom rules (rules whose id is not in this list) while overwriting
 * built-in rules with the latest version from this builder.
 *
 * Rule IDs (in evaluation order):
 *   1. selfservice-ui    — login UI static + Kratos flow pages (no auth)
 *   2. kratos-public     — Kratos public API (no auth)
 *   3. kuma-api-preflight — CORS OPTIONS for kuma /api (no auth)
 *   4. kuma-api          — Jinbe API via kuma subdomain (cookie + OPA)
 *   5. kuma-settings     — Kratos settings flow on kuma subdomain (cookie)
 *   6. kuma-app          — Admin UI SPA on kuma subdomain (cookie + allow)
 *   7. jinbe-preflight   — CORS OPTIONS on jinbe subdomain (no auth)
 *   8. jinbe-public      — /api/health, /api/whoami, /docs (no auth)
 *   9. jinbe-api         — Authenticated API via jinbe subdomain (cookie + OPA)
 *
 * With the sign-in gate on (`signInGate`), kratos-public keeps every method but POST, and POSTs are
 * split between two more rules on the auth domain:
 *   - selfservice-gate        — POST /self-service/{login,registration,recovery,verification,settings}:
 *                               through jinbe's gate (sign-in-protection/gate.ts), which passes it on to Kratos
 *   - selfservice-kratos-post — the other POSTs Kratos serves (social callbacks, FedCM, sessions):
 *                               straight to Kratos. Any other POST matches no rule (404).
 *
 * With impersonation on (`impersonation`: IMPERSONATION_ENABLED), one more rule on the auth domain:
 *   - impersonation-whoami — GET /sessions/whoami, exactly, to jinbe (impersonation/whoami.ts), which
 *                            relays Kratos' own answer or, for a site's page during an impersonation,
 *                            answers as the user. kratos-public then leaves that one path out.
 *
 * With the MCP server deployed (`mcp`: MCP_PUBLIC_URL + MCP_UPSTREAM_URL), one more rule on its host:
 *   - mcp — the MCP endpoint and its protected-resource metadata, passed through untouched. auth-mcp
 *           checks every token itself (with jinbe) and answers 401 with resource_metadata, which an
 *           Oathkeeper authenticator in front would replace with a login redirect.
 *
 * With browser sign-in for MCP clients (`mcpOAuthIssuer`: MCP_OAUTH_ISSUER, Hydra's issuer), one more
 * rule on the Hydra host:
 *   - mcp-oauth-as — RFC 8414 metadata and the locked-down client registration, to jinbe with the Host
 *                    preserved (jinbe answers them for that Host only). Everything else on the host is
 *                    Hydra's, routed to it directly by the gateway.
 *
 * With aliases (`domains.authAliases` / `domains.appAliases`: AUTH_DOMAIN_ALIASES / APP_DOMAIN_ALIASES, a
 * rename served under both names for a while), the auth and console rules match the domain or any alias
 * (hostPattern), and the aliases count as served hosts, so kratos-session leaves them out. Without an
 * alias the rules are exactly what they were.
 */

/** Built-in ids that exist only with some inputs: dropped from Redis when the builder stops emitting them. */
export const OPTIONAL_BUILT_IN_RULE_IDS: readonly string[] = ['selfservice-gate', 'selfservice-kratos-post', 'mcp', 'mcp-oauth-as', 'kratos-session', 'impersonation-whoami']

/** Every id the builders below produce: the platform's own rules, written again by the bootstrap on every start. */
export const BUILT_IN_RULE_IDS: readonly string[] = [
  'selfservice-root', 'selfservice-ui', 'kratos-public',
  'kuma-api-preflight', 'kuma-api', 'kuma-settings', 'kuma-app',
  'jinbe-preflight', 'jinbe-public', 'jinbe-api',
  ...OPTIONAL_BUILT_IN_RULE_IDS,
]

export function buildBuiltInRules(input: { domains: BootstrapDomains; urls: BootstrapUrls; signInGate?: boolean; mcp?: BootstrapMcp | null; mcpOAuthIssuer?: string | null; sessionZones?: readonly string[]; impersonation?: boolean }): OathkeeperRule[] {
  const { domains, urls } = input
  const rules: OathkeeperRule[] = []
  const authAliases = aliasesOf(domains.auth, domains.authAliases)
  const appAliases = aliasesOf(domains.app, domains.appAliases)

  if (domains.auth) {
    const auth = hostPattern(domains.auth, authAliases)
    rules.push(buildSelfserviceRootRule(auth, urls.loginUi))
    rules.push(buildSelfserviceUiRule(auth, urls.loginUi))
    const whoami = input.impersonation === true
    if (input.signInGate) {
      rules.push(buildKratosPublicRule(auth, urls.kratosPublic, { post: false, whoami: !whoami }))
      rules.push(buildSelfserviceGateRule(auth, urls.jinbeInternal))
      rules.push(buildKratosPublicPostRule(auth, urls.kratosPublic))
    } else {
      rules.push(buildKratosPublicRule(auth, urls.kratosPublic, { whoami: !whoami }))
    }
    if (whoami) rules.push(buildImpersonationWhoamiRule(auth, urls.jinbeInternal))
  }

  if (domains.app) {
    const app = hostPattern(domains.app, appAliases)
    rules.push(buildKumaApiPreflightRule(app, urls.jinbeInternal))
    rules.push(buildKumaApiRule(app, urls.jinbeInternal))
    rules.push(buildKumaSettingsRule(app, urls.loginUi))
    rules.push(buildKumaAppRule(app, urls.adminUi))
  }

  // The jinbe-api rule is a catch-all (`/<.*>`) on the API domain. When the
  // deployer sets (or a chart default computes) API_DOMAIN equal to the APP
  // domain, that catch-all overlaps every kuma-* rule above and Oathkeeper
  // 500s the WHOLE host ("Expected exactly one rule but found multiple") —
  // this took the dev gateway down on 2026-08-24. The app-domain rules
  // already route /api to jinbe, so a same-domain jinbe rule set adds
  // nothing: skip it, fail-safe by construction.
  if (domains.api && domains.api !== domains.app) {
    rules.push(buildJinbePreflightRule(domains.api, urls.jinbeInternal))
    rules.push(buildJinbeApiRule(domains.api, urls.jinbeInternal))
  }

  const mcp = input.mcp ? buildMcpRule(input.mcp) : null
  // A host another rule already serves would make Oathkeeper refuse both ("found multiple").
  const served = [domains.auth, domains.app, domains.api, ...authAliases, ...appAliases]
  if (mcp && !served.includes(new URL(input.mcp!.publicUrl).host)) rules.push(mcp)

  const as = input.mcpOAuthIssuer ? buildMcpOAuthAsRule(input.mcpOAuthIssuer, urls.jinbeInternal) : null
  if (as) {
    const host = new URL(input.mcpOAuthIssuer!).host
    const mcpHost = mcp ? new URL(input.mcp!.publicUrl).host : null
    if (!served.includes(host) && host !== mcpHost) rules.push(as)
  }

  // Every host the rules above serve keeps its own (kratos-public already answers the auth domain).
  const platformHosts = [...served, ...(mcp ? [new URL(input.mcp!.publicUrl).host] : []), ...(as ? [new URL(input.mcpOAuthIssuer!).host] : [])]
  const session = buildKratosSessionRule(input.sessionZones ?? [], platformHosts, urls.kratosPublic)
  if (session) rules.push(session)

  return rules
}

/** What a single-page app behind a site asks Kratos on its own origin: who is signed in, and a logout link. */
export const SESSION_PATHS: readonly string[] = ['/sessions/whoami', '/self-service/logout/browser']

/**
 * The session check on the site hosts of `zones` (SITES_SESSION_ZONES): GET of SESSION_PATHS on any host
 * exactly one label under a zone, straight to Kratos, cookie untouched. A site gate's header mutator
 * strips the Kratos cookie before its upstream, and the operator refuses an upstream in the platform
 * namespace, so no site can serve these itself; a site at the root of such a host leaves them to this
 * rule (render.ts). GET only: every self-service submit stays on the auth domain, behind the sign-in gate.
 * Null without zones.
 */
export function buildKratosSessionRule(zones: readonly string[], platformHosts: readonly string[], kratosPublicUrl: string): OathkeeperRule | null {
  if (zones.length === 0) return null
  const hosts = [...new Set(platformHosts.filter(Boolean).map((h) => h.toLowerCase()))].sort().map(escapeRegex)
  const notPlatform = hosts.length > 0 ? `(?!(?:${hosts.join('|')})/)` : ''
  const suffixes = [...zones].sort().map(escapeRegex).join('|')
  const paths = SESSION_PATHS.map((p) => escapeRegex(p.slice(1))).join('|')
  return {
    id: 'kratos-session',
    upstream: { url: kratosPublicUrl, preserve_host: true },
    match: {
      url: `http<(s?)>://<${notPlatform}[a-z0-9-]+\\.(?:${suffixes})/(?:${paths})>`,
      methods: ['GET'],
    },
    authenticators: [{ handler: 'noop' }],
    authorizer: { handler: 'allow' },
    mutators: [{ handler: 'noop' }],
  }
}

/**
 * The Hydra host's two jinbe paths: the RFC 8414 document and the MCP client registration
 * (src/oauth/). No authenticator: MCP clients call both before anyone has signed in; jinbe brakes and
 * validates registration itself. Null when the issuer is not an https URL.
 */
export function buildMcpOAuthAsRule(issuer: string, jinbeInternalUrl: string): OathkeeperRule | null {
  let u: URL
  try {
    u = new URL(issuer)
  } catch {
    return null
  }
  if (u.protocol !== 'https:' || u.search || u.hash) return null
  return {
    id: 'mcp-oauth-as',
    upstream: { url: jinbeInternalUrl.replace(/\/+$/, ''), preserve_host: true },
    match: {
      url: `http<(s?)>://${u.host}/<(\\.well-known/oauth-authorization-server|oauth2/register)>`,
      methods: ['GET', 'POST'],
    },
    authenticators: [{ handler: 'noop' }],
    authorizer: { handler: 'allow' },
    mutators: [{ handler: 'noop' }],
  }
}

const escapeRegex = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

/** A host's other names (AUTH_DOMAIN_ALIASES / APP_DOMAIN_ALIASES): trimmed, lowercased, once each, never the host itself. */
function aliasesOf(domain: string, aliases: readonly string[] | undefined): string[] {
  const self = (domain ?? '').toLowerCase()
  return [...new Set((aliases ?? []).map((a) => a.trim().toLowerCase()).filter((a) => a !== '' && a !== self))]
}

/**
 * The host part of a built-in rule's URL: the domain itself without an alias (a literal, exactly as
 * before aliases existed, so the rules and their hash do not change), else one group matching the
 * domain or any alias.
 */
export function hostPattern(domain: string, aliases: readonly string[] = []): string {
  const extra = aliasesOf(domain, aliases)
  if (extra.length === 0) return domain
  return `<(?:${[domain, ...extra].map(escapeRegex).join('|')})>`
}

/**
 * auth-mcp's host: the MCP endpoint (the path of MCP_PUBLIC_URL) and the RFC 9728 metadata, at the
 * root and suffixed with that path. No authenticator, no mutator: the Authorization header reaches
 * auth-mcp as sent, and its 401 (WWW-Authenticate: Bearer resource_metadata=…) reaches the client.
 * Null when either URL is unusable.
 */
export function buildMcpRule(mcp: BootstrapMcp): OathkeeperRule | null {
  let pub: URL
  try {
    pub = new URL(mcp.publicUrl)
    new URL(mcp.upstream)
  } catch {
    return null
  }
  if (pub.protocol !== 'https:' || pub.search || pub.hash) return null
  const path = pub.pathname.replace(/^\/+|\/+$/g, '')
  if (!path) return null
  const p = escapeRegex(path)
  return {
    id: 'mcp',
    upstream: { url: mcp.upstream.replace(/\/+$/, ''), preserve_host: true },
    match: {
      url: `http<(s?)>://${pub.host}/<(${p}|\\.well-known/oauth-protected-resource(/${p})?)>`,
      methods: ['GET', 'POST', 'DELETE'],
    },
    authenticators: [{ handler: 'noop' }],
    authorizer: { handler: 'allow' },
    mutators: [{ handler: 'noop' }],
  }
}

export function buildSelfserviceUiRule(authDomain: string, loginUiUrl: string): OathkeeperRule {
  return {
    id: 'selfservice-ui',
    upstream: { url: loginUiUrl, preserve_host: true },
    match: {
      url: `http<(s?)>://${authDomain}/<(app|error|register|settings|logout|_next|static|assets|logos|login|recovery|verify|verification|access|two-step|welcome|account|invitation|captcha|oauth2|api|public|favicon\\.ico|robots\\.txt|logo\\.svg|manifest\\.json|index\\.html)(.*)>`,
      methods: ['GET', 'POST', 'OPTIONS'],
    },
    authenticators: [{ handler: 'noop' }],
    authorizer: { handler: 'allow' },
    mutators: [{ handler: 'noop' }],
  }
}

export function buildSelfserviceRootRule(authDomain: string, loginUiUrl: string): OathkeeperRule {
  return {
    id: 'selfservice-root',
    upstream: { url: loginUiUrl, preserve_host: true },
    match: {
      // Bare authDomain root — login UI's index page (typically redirects to /login).
      // Anchored to `/` only, so it doesn't overlap with kratos-public or selfservice-ui.
      url: `http<(s?)>://${authDomain}/`,
      methods: ['GET'],
    },
    authenticators: [{ handler: 'noop' }],
    authorizer: { handler: 'allow' },
    mutators: [{ handler: 'noop' }],
  }
}

/**
 * `whoami: false` (impersonation on): /sessions/whoami — that path exactly, nothing under or beside
 * it — is left to the impersonation-whoami rule, because two rules matching one request is a 500 for
 * every such request. The path is left out for EVERY method of this rule, which is what makes the
 * two rules disjoint whatever their method lists become: GET goes to jinbe, and OPTIONS, PUT and
 * DELETE on exactly /sessions/whoami match no rule (404). Nothing sends those: a browser's CORS
 * pre-flight is answered by the edge before the gateway. POST is not this rule's with the sign-in
 * gate on (selfservice-kratos-post keeps POST /sessions/whoami).
 */
export function buildKratosPublicRule(authDomain: string, kratosPublicUrl: string, opts: { post?: boolean; whoami?: boolean } = {}): OathkeeperRule {
  const notWhoami = opts.whoami === false ? `(?!${escapeRegex(WHOAMI_PATH.slice(1))}$)` : ''
  return {
    id: 'kratos-public',
    upstream: { url: kratosPublicUrl, preserve_host: true },
    match: {
      url: `http<(s?)>://${authDomain}/<${notWhoami}(\\.well-known|self-service|sessions|schemas)(.*)>`,
      methods: opts.post === false ? ['GET', 'PUT', 'DELETE', 'OPTIONS'] : ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    },
    authenticators: [{ handler: 'noop' }],
    authorizer: { handler: 'allow' },
    mutators: [{ handler: 'noop' }],
  }
}

const WHOAMI_PATH = '/sessions/whoami'

/**
 * Who is signed in, asked of the auth domain by a browser: through jinbe, which relays Kratos' own
 * answer unless a site's page asks during a valid impersonation (impersonation/whoami.ts). Oathkeeper
 * puts the upstream's path in front of the request's and then removes the first `strip_path` from the
 * result: /api/public/impersonation/whoami + /sessions/whoami, minus /sessions/whoami — jinbe
 * receives exactly /api/public/impersonation/whoami, with the query string as sent. GET only, and
 * only that path: everything else under /sessions stays Kratos' (kratos-public leaves this path out).
 * Client headers (Cookie, Origin) pass through untouched: nothing here authenticates or mutates.
 */
export function buildImpersonationWhoamiRule(authDomain: string, jinbeInternalUrl: string): OathkeeperRule {
  return {
    id: 'impersonation-whoami',
    upstream: { url: `${jinbeInternalUrl.replace(/\/+$/, '')}/api/public/impersonation/whoami`, preserve_host: true, strip_path: WHOAMI_PATH },
    match: {
      url: `http<(s?)>://${authDomain}${WHOAMI_PATH}`,
      methods: ['GET'],
    },
    authenticators: [{ handler: 'noop' }],
    authorizer: { handler: 'allow' },
    mutators: [{ handler: 'noop' }],
  }
}

/**
 * The submits that can make Kratos look an address up or send an email, through jinbe's gate. Oathkeeper appends the
 * original path to the upstream's, so jinbe receives /api/public/sign-in-protection/gate/self-service/<flow>.
 * Oathkeeper matches the path without the query, so `?flow=` never changes which rule applies.
 */
export function buildSelfserviceGateRule(authDomain: string, jinbeInternalUrl: string): OathkeeperRule {
  return {
    id: 'selfservice-gate',
    upstream: { url: `${jinbeInternalUrl.replace(/\/+$/, '')}/api/public/sign-in-protection/gate`, preserve_host: true },
    match: {
      url: `http<(s?)>://${authDomain}/<self-service/(login|registration|recovery|verification|settings)(.*)>`,
      methods: ['POST'],
    },
    authenticators: [{ handler: 'noop' }],
    authorizer: { handler: 'allow' },
    mutators: [{ handler: 'noop' }],
  }
}

/** Every other POST Kratos public serves, straight to it. */
export function buildKratosPublicPostRule(authDomain: string, kratosPublicUrl: string): OathkeeperRule {
  return {
    id: 'selfservice-kratos-post',
    upstream: { url: kratosPublicUrl, preserve_host: true },
    match: {
      url: `http<(s?)>://${authDomain}/<(\\.well-known|sessions|schemas|self-service/(methods|fed-cm))(.*)>`,
      methods: ['POST'],
    },
    authenticators: [{ handler: 'noop' }],
    authorizer: { handler: 'allow' },
    mutators: [{ handler: 'noop' }],
  }
}

export function buildKumaApiPreflightRule(kumaDomain: string, jinbeInternalUrl: string): OathkeeperRule {
  return {
    id: 'kuma-api-preflight',
    upstream: { url: jinbeInternalUrl },
    match: {
      url: `http<(s?)>://${kumaDomain}/api/<.*>`,
      methods: ['OPTIONS'],
    },
    authenticators: [{ handler: 'noop' }],
    authorizer: { handler: 'allow' },
    mutators: [{ handler: 'noop' }],
  }
}

export function buildKumaApiRule(kumaDomain: string, jinbeInternalUrl: string): OathkeeperRule {
  return {
    id: 'kuma-api',
    upstream: { url: jinbeInternalUrl },
    match: {
      url: `http<(s?)>://${kumaDomain}/api/<.*>`,
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
    },
    authenticators: [{ handler: 'cookie_session' }],
    authorizer: { handler: 'remote_json' },
    mutators: [{ handler: 'header' }],
  }
}

export function buildKumaSettingsRule(kumaDomain: string, loginUiUrl: string): OathkeeperRule {
  return {
    id: 'kuma-settings',
    upstream: { url: loginUiUrl },
    match: {
      url: `http<(s?)>://${kumaDomain}/<(settings)(.*)>`,
      methods: ['GET', 'POST', 'OPTIONS'],
    },
    authenticators: [{ handler: 'cookie_session' }],
    authorizer: { handler: 'allow' },
    mutators: [{ handler: 'header' }],
  }
}

export function buildKumaAppRule(kumaDomain: string, adminUiUrl: string): OathkeeperRule {
  // Explicit non-`/api` enumeration. Oathkeeper requires a unique rule
  // match, and a generic `/<.*>` overlaps `kuma-api` (`/api/<.*>`) →
  // "multiple rules" 500. Kuma is a HashRouter SPA, so all client-side
  // routes live after `#` and the server only ever sees these top-level
  // paths. RE2 (Go regexp) doesn't support negative lookahead, so we
  // enumerate. Nested `<...>` is not supported inside the oathkeeper
  // url syntax; use raw regex like `assets/.*` without inner brackets.
  const allowed = [
    'index\\.html',
    'assets/.*',
    'logos/.*',
    'favicon\\.ico',
    'manifest\\.json',
    'robots\\.txt',
    // Branded static assets at the web root, prefixed with letters/digits/underscore
    // (e.g. `acme_logo.svg`). Branding files belong under `logos/` for new projects;
    // this entry exists for compatibility with apps that ship loose root-level images.
    '[a-z0-9_-]+\\.(svg|png|ico)',
  ].join('|')
  return {
    id: 'kuma-app',
    upstream: { url: adminUiUrl },
    match: {
      // Optional group `?` matches the bare `/` (index.html serving) too.
      url: `http<(s?)>://${kumaDomain}/<(${allowed})?>`,
      methods: ['GET', 'POST', 'OPTIONS', 'PUT', 'PATCH', 'DELETE'],
    },
    authenticators: [{ handler: 'cookie_session' }],
    authorizer: { handler: 'allow' },
    mutators: [{ handler: 'noop' }],
  }
}

export function buildJinbePreflightRule(jinbeDomain: string, jinbeInternalUrl: string): OathkeeperRule {
  return {
    id: 'jinbe-preflight',
    upstream: { url: jinbeInternalUrl },
    match: {
      url: `http<(s?)>://${jinbeDomain}/<.*>`,
      methods: ['OPTIONS'],
    },
    authenticators: [{ handler: 'noop' }],
    authorizer: { handler: 'allow' },
    mutators: [{ handler: 'noop' }],
  }
}

export function buildJinbePublicRule(jinbeDomain: string, jinbeInternalUrl: string): OathkeeperRule {
  return {
    id: 'jinbe-public',
    upstream: { url: jinbeInternalUrl },
    match: {
      url: `http<(s?)>://${jinbeDomain}/<(api/health|api/whoami|docs)(.*)>`,
      methods: ['GET'],
    },
    authenticators: [{ handler: 'noop' }],
    authorizer: { handler: 'allow' },
    mutators: [{ handler: 'noop' }],
  }
}

export function buildJinbeApiRule(jinbeDomain: string, jinbeInternalUrl: string): OathkeeperRule {
  return {
    id: 'jinbe-api',
    upstream: { url: jinbeInternalUrl },
    match: {
      url: `http<(s?)>://${jinbeDomain}/<.*>`,
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
    },
    // cookie_session validates the session if present; noop is a fallback so
    // requests without a session still flow to the OPA authorizer with an
    // anonymous subject. OPA's policy (rbac.rego) allows route_map entries
    // that have no `permission` field for any caller — that's how /api/health,
    // /api/whoami, /docs stay public.
    authenticators: [{ handler: 'cookie_session' }, { handler: 'noop' }],
    authorizer: { handler: 'remote_json' },
    mutators: [{ handler: 'header' }],
  }
}
