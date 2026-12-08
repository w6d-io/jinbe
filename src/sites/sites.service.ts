import { redisRbacRepository } from '../services/redis-rbac.repository.js'
import { routeSpecificity } from '../policy/route-ties.js'
import type { RouteRule } from '../services/redis-rbac.repository.js'
import { siteSchema, type Site } from './schemas.js'
import { render, type Platform, type Rendered } from './render.js'
import { enclosingSites, nestingContext, renderEnclosing, renderNested, rulesOverride } from './nesting.js'
import { DELETED_TTL_SECONDS, draftEtagOf, sitesRepository, type SiteRecord, type SiteDraft } from './repository.js'
import { sitesConfig } from './config.js'
import { loadPlatform, loadZones } from './platform.js'
import { assertGatesAuthenticated, assertNotSystem, contextChecks, errorsOf, gatekitChecks, hostOwner, liveRules, siteError } from './checks.js'
import { blockingFindings, publishState, securityFindings, type Finding } from './findings.js'
import { diffArtefacts, riskOf } from './diff.js'
import { gatekit, type RenderSample } from './gatekit.client.js'
import { placeHost, zonesView, type Zone } from './host.js'
import { cachedGateways } from './gateways.service.js'
import { protectionFor, type ProtectionStatus } from './protection.js'
import { auditSite, type Actor } from './audit.js'
import { suggestFor } from './zones.service.js'
import { clusterGatewayObjects, clusterIngresses, collisionChecks, routeCollisions } from './host-collisions.js'
import { siteSecondFactor } from '../second-factor/requirements.js'
import { ephemeralStore, ephemeralView } from './lifecycle-store.js'
import { EPHEMERAL_TTL } from './schemas.js'
import { addressChecks, addressUrl, hostsOf, liveAddresses, sameAddress, swapChecks } from './address.js'
import { handlerDefaults } from '../gateway/service.js'
import { resolveGates, type ResolvedGate } from './resolved-gates.js'
import { organisationsById } from '../services/organisation-store.js'
import { signUpStore } from './signup/store.js'

/**
 * Reading and editing Sites: list, get, drafts, preview, diff, save, and the editor's helpers
 * (check-host, match, render). Nothing here reaches the gateway — apply.service.ts does.
 */

export type SiteStatus = 'draft' | 'live' | 'attention' | 'paused'

export function statusOf(r: SiteRecord): SiteStatus {
  if (r.site.state === 'paused') return 'paused'
  if (!r.applied) return 'draft'
  return r.applied.version === r.version ? 'live' : 'attention'
}

/**
 * Whether each host is behind the WAF, from the zones and the Gateways discovered (cached 30 s).
 * Null when the cluster cannot say: a listing never fails for it.
 */
export async function protectionLookup(): Promise<(host: string | null) => ProtectionStatus | null> {
  try {
    const [zones, gateways] = await Promise.all([loadZones(), cachedGateways()])
    const cookie = sitesConfig().SITES_COOKIE_DOMAIN
    return (host) => {
      if (!host) return null
      const placed = placeHost(host, zones, cookie).zone
      return protectionFor(placed ? zones.find((z) => z.suffix === placed) : null, gateways)
    }
  } catch {
    return () => null
  }
}

export async function listSites() {
  // Two reads for the whole list (it was one draft read per site), and the zones + Gateways once.
  const [records, drafts, protectionOf, ephemeral] = await Promise.all([sitesRepository.list(), sitesRepository.drafts(), protectionLookup(), ephemeralStore.all()])
  const draftOf = new Map(drafts.map((d) => [d.name, d.draft]))
  const saved = records.map((r) => {
    const kept = draftOf.get(r.site.name)
    const draft = kept && !draftChangesNothing(kept, r) ? kept : undefined
    return {
      name: r.site.name,
      displayName: r.site.displayName,
      host: r.site.address.host,
      status: statusOf(r),
      version: r.version,
      appliedVersion: r.applied?.version ?? null,
      appliedAt: r.applied?.at ?? null,
      appliedBy: r.applied?.by ?? null,
      orgs: r.site.orgs.length,
      protection: protectionOf(r.site.address.host),
      // The saved version's two-step sign-in bar; `status: attention` says the applied one differs.
      secondFactor: siteSecondFactor(r.site),
      ephemeral: ephemeralView(ephemeral.get(r.site.name)),
      ...(draft ? { draft: { by: draft.updatedBy, at: draft.updatedAt } } : {}),
    }
  })
  // A site being plugged has only a draft until its first save: list it too, at version 0.
  const known = new Set(records.map((r) => r.site.name))
  const draftOnly = drafts.filter((d) => !known.has(d.name)).map(({ name, draft }) => {
    const site = (draft.site ?? {}) as { displayName?: unknown; address?: { host?: unknown } }
    return {
      name,
      displayName: typeof site.displayName === 'string' && site.displayName ? site.displayName : name,
      host: typeof site.address?.host === 'string' ? site.address.host : null,
      status: 'draft' as const,
      version: 0,
      appliedVersion: null,
      appliedAt: null,
      appliedBy: null,
      orgs: 0,
      protection: protectionOf(typeof site.address?.host === 'string' ? site.address.host : null),
      ephemeral: null,
      draft: { by: draft.updatedBy, at: draft.updatedAt },
    }
  })
  return [...saved, ...draftOnly].sort((a, b) => a.name.localeCompare(b.name))
}

/** What the editor needs to know about this environment before anything is typed. */
export async function platformView() {
  const cfg = sitesConfig()
  return {
    env: cfg.SITES_ENV ?? process.env.NODE_ENV ?? 'unknown',
    production: cfg.SITES_PRODUCTION,
    fourEyes: cfg.SITES_FOUR_EYES,
    rulesLoadExpectedSec: cfg.SITES_RULES_LOAD_EXPECTED_SEC,
    rulesLoadedTimeoutSec: Math.round(cfg.SITES_RULES_LOADED_TIMEOUT_MS / 1000),
    zones: zonesView(await loadZones(), cfg.SITES_COOKIE_DOMAIN),
    reserved: cfg.SITES_RESERVED_HOSTS,
    login: { accessUrlConfigured: !!cfg.SITES_ACCESS_URL },
    ephemeral: EPHEMERAL_TTL,
  }
}

/** Deleted sites whose snapshot is still kept (30 days), newest first. */
export async function deletedSites() {
  return (await sitesRepository.deleted()).map((s) => ({
    name: s.record.site.name,
    displayName: s.record.site.displayName,
    host: s.record.site.address.host,
    version: s.record.version,
    deletedAt: s.deletedAt,
    deletedBy: s.deletedBy,
    expiresAt: new Date(new Date(s.deletedAt).getTime() + DELETED_TTL_SECONDS * 1000).toISOString(),
  }))
}

export async function getRecord(name: string): Promise<SiteRecord> {
  const record = await sitesRepository.get(name)
  if (!record) throw siteError(404, 'not_found', `Site not found: ${name}`)
  return record
}

export async function getSite(name: string) {
  const [r, ephemeral] = await Promise.all([getRecord(name), ephemeralStore.get(name)])
  return {
    site: r.site, secondFactor: siteSecondFactor(r.site), version: r.version, etag: r.etag, status: statusOf(r), savedAt: r.savedAt, savedBy: r.savedBy,
    ephemeral: ephemeralView(ephemeral),
    applied: r.applied ? { version: r.applied.version, at: r.applied.at, by: r.applied.by, rules: r.applied.rules.map((x) => x.id) } : null,
    resolvedGates: await resolvedGatesOf(r.site),
  }
}

/**
 * Each gate handler's effective config — the rule's over the platform's handler defaults, with
 * explicit|default per field (resolved-gates.ts). Null when the platform or its gateway config
 * cannot be read: the site itself is still answered.
 */
async function resolvedGatesOf(site: Site, rendered?: Rendered): Promise<ResolvedGate[] | null> {
  try {
    const [gates, spec] = await Promise.all([
      rendered ? rendered.siteCr.spec.gates : loadPlatform().then((platform) => render(site, platform).siteCr.spec.gates),
      handlerDefaults(),
    ])
    return resolveGates(gates, spec)
  } catch {
    return null
  }
}

// ── drafts ────────────────────────────────────────────────────

/** The same JSON, key order aside. */
function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`
  if (v && typeof v === 'object') {
    return `{${Object.keys(v).filter((k) => (v as Record<string, unknown>)[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`).join(',')}}`
  }
  return JSON.stringify(v) ?? 'null'
}

/**
 * A draft holding exactly the saved version changes nothing, so it is no draft at all. An autosave
 * landing just after a save (which deletes the draft) wrote the saved content back as a "draft", and
 * the list said "Draft · unapplied changes" on a site that had just been published.
 */
export function draftChangesNothing(draft: SiteDraft, record: SiteRecord | null): boolean {
  return !!record && canonical(draft.site) === canonical(record.site)
}

/** A draft's size cap: 256 KiB, more when SITES_MAX_ROUTES lets a site hold more routes (an import). */
export const draftMaxBytes = () => Math.max(256 * 1024, sitesConfig().SITES_MAX_ROUTES * 512)

export async function getDraft(name: string): Promise<SiteDraft> {
  const [draft, record] = await Promise.all([sitesRepository.getDraft(name), sitesRepository.get(name)])
  if (!draft || draftChangesNothing(draft, record)) throw siteError(404, 'not_found', `No draft for ${name}`)
  return draft
}

/**
 * Autosave the draft. `ifMatch`: the draft etag the editor loaded (GET/PUT answer it); a stale one is
 * 412 stale_draft. `ifNoneMatch`: the editor loaded no draft; one written since is 412 stale_draft. Callers inside jinbe (bulk, drift) pass none and overwrite, as before.
 */
export async function putDraft(name: string, body: { site?: unknown; baseVersion?: number }, actor: Actor, opts: { ifMatch?: string; ifNoneMatch?: boolean; requireIfMatch?: boolean } = {}): Promise<SiteDraft> {
  assertNotSystem(name)
  // A draft may be incomplete — it is autosaved while typing — but it must be about this site.
  const site = body.site as { name?: unknown } | null
  if (!site || typeof site !== 'object' || Array.isArray(site)) throw siteError(400, 'invalid_draft', 'draft.site must be an object')
  if (site.name !== undefined && site.name !== name) throw siteError(400, 'name_mismatch', `draft names '${String(site.name)}', not '${name}'`)
  assertGatesAuthenticated(site)
  if (JSON.stringify(site).length > draftMaxBytes()) throw siteError(413, 'draft_too_large', `draft exceeds ${Math.round(draftMaxBytes() / 1024)} KiB`)
  const current = await sitesRepository.get(name)
  const draft: SiteDraft = { site, baseVersion: body.baseVersion ?? current?.version ?? 0, updatedBy: actor.email ?? 'unknown' }
  // Edited back to what is saved: nothing left to review, so no draft is kept.
  if (draftChangesNothing(draft, current)) {
    await sitesRepository.deleteDraft(name)
    return { ...draft, updatedAt: new Date().toISOString(), etag: draftEtagOf(site) }
  }
  const saved = await sitesRepository.putDraft(name, draft, opts)
  auditSite('draft', name, actor, current ? `draft saved over version ${current.version}` : 'draft saved (new site)', { baseVersion: draft.baseVersion })
  return saved
}

export async function deleteDraft(name: string, actor: Actor): Promise<void> {
  assertNotSystem(name)
  await sitesRepository.deleteDraft(name)
  auditSite('discard', name, actor, 'draft discarded')
}

// ── preview, diff, save ───────────────────────────────────────

/** The render of the version the gateway has now, or null when nothing was applied. */
export async function appliedRender(record: SiteRecord | null): Promise<{ site: Site; rendered: Rendered } | null> {
  if (!record?.applied) return null
  const v = await sitesRepository.version(record.site.name, record.applied.version)
  if (!v) return null
  return { site: v.site, rendered: await renderNested(v.site, await loadPlatform()) }
}

/** The security findings on a site (findings.ts), with the groups and the WAF state of the platform now. */
export async function findingsFor(site: Site, rendered: Pick<Rendered, 'roles'>, platform?: Pick<Platform, 'roleHeaders' | 'decisionUrl'>): Promise<Finding[]> {
  const [groups, protectionOf, orgsRemoved, p, enclosedBy] = await Promise.all([redisRbacRepository.getGroups(), protectionLookup(), orgsLeaving(site), platform ?? loadPlatform(), enclosingNames(site)])
  const aliases = site.address.aliases ?? []
  return securityFindings(site, rendered, {
    groups, protection: protectionOf(site.address.host), orgsRemoved, roleHeaders: !!p.roleHeaders && !!p.decisionUrl, enclosedBy,
    ...(aliases.length > 0 ? { aliasProtection: aliases.map((a) => protectionOf(a)) } : {}),
  })
}

/** The applied sites enclosing the site's address on its host (nesting.ts); none when the store cannot say. */
async function enclosingNames(site: Site): Promise<string[]> {
  try {
    const records = await sitesRepository.list()
    return enclosingSites(site.address, site.name, records, await liveAddresses(records)).map((r) => r.site.name).sort()
  } catch {
    return []
  }
}

/**
 * The orgs publishing would take the site from (publish.ts reconcileOrgs): those entitled to it
 * (rbac:org_sites) now but that the intent's `orgs` does not list. Named when the directory answers; never fails.
 */
async function orgsLeaving(site: Site): Promise<Array<{ id: string; name?: string }>> {
  try {
    const map = await redisRbacRepository.getOrgSites()
    const signUpOrgs = new Set(await signUpStore.orgsOf(site.name))
    const ids = Object.entries(map).filter(([org, bundle]) => bundle.includes(site.name) && !site.orgs.includes(org) && !signUpOrgs.has(org)).map(([org]) => org).sort()
    if (ids.length === 0) return []
    const named = new Map((await organisationsById(ids).catch(() => [])).map((o) => [o.id, o.name]))
    return ids.map((id) => (named.get(id) ? { id, name: named.get(id) } : { id }))
  } catch {
    return []
  }
}

/**
 * What a site gets when it is created (its first save) and the field is left out: the upstream keeps
 * the public Host. Never applied to a stored intent, whose render keeps `preserveHost ?? false`, so
 * no existing site changes the Host its service sees on its next apply.
 */
export function withCreateDefaults(site: Site): Site {
  if (site.upstream.preserveHost !== undefined) return site
  return { ...site, upstream: { ...site.upstream, preserveHost: true } }
}

export async function preview(candidate: Site) {
  assertNotSystem(candidate.name)
  const records = await sitesRepository.list()
  // A site not saved yet previews as its first save will store it.
  const site = records.some((r) => r.site.name === candidate.name) ? candidate : withCreateDefaults(candidate)
  const platform = await loadPlatform()
  const rendered = render(site, platform, await nestingContext(site, records))
  // The sites enclosing it as they will be written once it is applied: they leave its prefix out.
  const served = (await liveAddresses(records)).get(site.name)
  const around = [site.address, ...(served ? [served] : [])]
  const enclosing = await renderEnclosing(site.name, around, platform, records, around)
  const override = rulesOverride(enclosing)
  const nesting = enclosing.flatMap((e) => errorsOf(e.rendered.checks).map((c) => ({ ...c, message: `site '${e.record.site.name}': ${c.message}`, path: c.path ?? 'address' })))
  // gatekit first: when it cannot answer there is no preview at all (no JS approximation).
  const gk = await gatekitChecks(site, rendered, records, override)
  const ctx = await contextChecks(site, rendered, records)
  const record = records.find((r) => r.site.name === site.name) ?? null
  const before = await appliedRender(record)
  const risk = riskOf(before?.site ?? null, site)
  // A move of a live site: what the move costs (old URL, landing page, zone, certificate) and the
  // moment the operator rewrites the Rules one by one, asked of gatekit on both addresses.
  const moved = addressChecks(before?.site ?? null, site, platform.zones ?? [], { allowedParents: sitesConfig().SITES_ZONE_ALLOWED_PARENTS })
  const swap = before && record?.applied ? await swapChecks({ site: before.site, rules: record.applied.rules }, site, rendered, await liveRules(site.name, records, override)) : []
  const { checks, ...artefacts } = rendered
  // The landing page left on the old host: said once, by the address check that carries the fix.
  const own = moved.some((c) => c.code === 'return_url_old_address') ? checks.filter((c) => c.code !== 'return_url_host') : checks
  const ingresses = await clusterIngresses()
  const gatewayObjects = await clusterGatewayObjects()
  const routes = routeCollisions(site.address.host, gatewayOfHost(site.address.host, platform.zones ?? []), gatewayObjects)
  // Each alias meets the cluster's Ingresses and routes like the host.
  const aliasCollisions = (site.address.aliases ?? []).flatMap((alias, i) =>
    [...collisionChecks(alias, site.name, ingresses), ...routeCollisions(alias, gatewayOfHost(alias, platform.zones ?? []), gatewayObjects)]
      .map((c) => ({ ...c, path: `address.aliases.${i}` })))
  const suggested = await suggestFor(site.address.host, platform.zones ?? [], { ingresses })
  // What apply refuses on (render, context, gatekit, swap), then the security findings.
  const findings = [...blockingFindings([...checks, ...nesting, ...ctx, ...gk, ...swap]), ...(await findingsFor(site, rendered, platform))]
  const resolvedGates = await resolvedGatesOf(site, rendered)
  return {
    resolvedGates,
    artefacts, checks: [...moved, ...own, ...nesting, ...ctx, ...collisionChecks(site.address.host, site.name, ingresses), ...routes, ...aliasCollisions, ...gk, ...swap], risk, words: risk.flags.map((f) => f.message),
    // Security findings: what publishing it needs fixed (error) or acknowledged (confirm).
    findings, publish: publishState(findings),
    // Outside every zone: the zone the wizard can offer to create.
    ...(suggested.covered ? {} : { suggestedZone: suggested }),
  }
}

export async function diff(name: string, candidate?: Site) {
  const record = await sitesRepository.get(name)
  let site = candidate
  if (!site) {
    const draft = await sitesRepository.getDraft(name)
    const parsed = draft ? siteSchema.safeParse(draft.site) : null
    site = parsed?.success ? parsed.data : record?.site
  }
  if (!site) throw siteError(404, 'not_found', `Site not found: ${name}`)
  if (site.name !== name) throw siteError(400, 'name_mismatch', `body names '${site.name}', not '${name}'`)
  const before = await appliedRender(record)
  const after = await renderNested(site, await loadPlatform())
  const risk = riskOf(before?.site ?? null, site)
  return { artefacts: diffArtefacts(name, before?.rendered ?? null, after), risk, words: risk.flags.map((f) => f.message) }
}

export async function save(name: string, candidate: Site, opts: { note?: string; ifMatch?: string; actor: Actor; kind?: 'save' | 'rollback' }): Promise<SiteRecord> {
  assertNotSystem(name)
  if (candidate.name !== name) throw siteError(400, 'name_mismatch', `body names '${candidate.name}', not '${name}'`)
  assertGatesAuthenticated(candidate)
  const current = await sitesRepository.get(name)
  const site = current ? candidate : withCreateDefaults(candidate)
  const rendered = await renderNested(site, await loadPlatform())
  const errors = errorsOf(rendered.checks)
  if (errors.length > 0) throw siteError(422, 'invalid_site', 'This version cannot be saved as it is', rendered.checks)
  if (!current?.applied && (await redisRbacRepository.serviceExists(name))) {
    throw siteError(409, 'service_exists', `'${name}' is already a service not managed as a site; adopt it through the migration instead`)
  }
  const record = await sitesRepository.save(site, { by: opts.actor.email ?? 'unknown', note: opts.note, ifMatch: opts.ifMatch, kind: opts.kind })
  await sitesRepository.deleteDraft(name)
  const moved = current && !sameAddress(current.site.address, site.address) ? { address: { from: current.site.address, to: site.address } } : {}
  auditSite('update', name, opts.actor, `saved version ${record.version}${moved.address ? ` (address ${addressUrl(moved.address.from)} → ${addressUrl(moved.address.to)})` : ''}`, { version: record.version, kind: opts.kind ?? 'save', ...moved })
  return record
}

export async function versions(name: string) {
  await getRecord(name)
  return (await sitesRepository.versions(name)).map(({ site: _site, ...v }) => v)
}

export async function version(name: string, v: number) {
  const entry = await sitesRepository.version(name, v)
  if (!entry) throw siteError(404, 'not_found', `No version ${v} of ${name}`)
  return entry
}

// ── editor helpers ────────────────────────────────────────────

/** The Gateway (namespace/name) of the zone a host is placed in, if that zone has one. */
function gatewayOfHost(host: string, zones: readonly Zone[]): string | undefined {
  const placed = placeHost(host, zones, undefined).zone
  return placed ? zones.find((z) => z.suffix === placed)?.gateway : undefined
}

/** Resolve a host against the admin-defined zones: which zone, SSO coverage, which exposures, who owns it. */
export async function checkHost(body: { host: string; pathPrefix?: string; site?: string }) {
  const cfg = sitesConfig()
  const zones = await loadZones()
  const placement = placeHost(body.host, zones, cfg.SITES_COOKIE_DOMAIN)
  const reserved = cfg.SITES_RESERVED_HOSTS.includes(body.host)
  const records = await sitesRepository.list()
  const { owner, sharedWith, moving } = hostOwner(body.host, body.pathPrefix, body.site, records, await liveAddresses(records))
  // Another Ingress anywhere in the cluster already answering this host (the operator's HostTaken).
  const ingresses = await clusterIngresses()
  const taken = [
    ...collisionChecks(body.host, body.site, ingresses),
    ...routeCollisions(body.host, gatewayOfHost(body.host, zones), await clusterGatewayObjects()),
  ].map(({ path: _p, ...c }) => c)
  const legacy = (await redisRbacRepository.getAccessRules()).some((r) => r.match.url.includes(`://${body.host}/`) || r.match.url.includes(`://${body.host}<`))
  const checks = [
    ...(placement.tooDeep ? [{ level: 'error', code: 'host_too_deep', message: 'A site host must be exactly one label under a zone' }] : []),
    ...(placement.zone || placement.tooDeep ? [] : [{ level: 'error', code: 'host_outside_zones', message: `None of this environment's zones covers this host (${zones.map((z) => z.suffix).join(', ') || 'none configured'}); sites are mapped under its own wildcard zones only` }]),
    ...(reserved ? [{ level: 'error', code: 'host_reserved', message: 'This is a platform host' }] : []),
    ...(owner ? [{ level: 'error', code: 'host_taken', message: moving ? `Still served by site '${owner}' until its address change is applied` : `Already served by site '${owner}'` }] : []),
    ...taken,
    ...(legacy ? [{ level: 'warn', code: 'legacy_rules', message: 'Legacy gateway rules already serve this host; overlaps are checked at preview' }] : []),
    ...(placement.zone && !placement.sso ? [{ level: 'warn', code: 'no_sso', message: 'The login cookie does not reach this zone; browser sign-in will not work there' }] : []),
  ]
  return {
    available: !!placement.zone && !reserved && !owner && !taken.some((c) => c.level === 'error'),
    ...(owner ? { owner } : {}),
    sharedWith,
    zone: placement.zone,
    sso: placement.sso,
    cookieDomain: placement.cookieDomain,
    modes: placement.modes,
    tls: placement.tls,
    reserved,
    checks,
    // Outside every zone (or too deep for one): the zone that would cover the host, to offer creating it.
    ...(placement.zone ? {} : { suggestedZone: await suggestFor(body.host, zones, { ingresses }) }),
  }
}

export async function zones() {
  const [zones, gateways] = await Promise.all([loadZones(), cachedGateways().catch(() => [])])
  return zonesView(zones, sitesConfig().SITES_COOKIE_DOMAIN, (z) => (z.source === 'zone' ? protectionFor(z, gateways) : null))
}

/** Best route-map row for a path, by the policy's specificity (rbac.rego `route_specificity`). */
function bestRoute(rows: RouteRule[], method: string, path: string): RouteRule | undefined {
  const matches = (pattern: string) => {
    const p = pattern.split('/')
    const u = path.split('/')
    if (p.at(-1) === ':any*') {
      const fixed = p.slice(0, -1)
      const trimmed = fixed.at(-1) === '' ? fixed.slice(0, -1) : fixed
      return u.length >= trimmed.length && trimmed.every((s, i) => s.startsWith(':') || s === u[i])
    }
    return p.length === u.length && p.every((s, i) => s.startsWith(':') || s === u[i])
  }
  return rows
    .filter((r) => r.method === method && matches(r.path))
    .sort((a, b) => routeSpecificity(b.path) - routeSpecificity(a.path))[0]
}

export async function match(body: { method: string; url: string; against: 'draft' | 'live'; site?: Site }) {
  const records = await sitesRepository.list()
  const url = new URL(body.url)
  const host = url.hostname.toLowerCase()
  const draft = body.against === 'draft' && body.site ? body.site : null
  const platform = await loadPlatform()
  const enclosing = draft ? await renderEnclosing(draft.name, [draft.address], platform, records, [draft.address]) : []
  const rules = [...(await liveRules(draft?.name, records, rulesOverride(enclosing))), ...(draft ? render(draft, platform, await nestingContext(draft, records)).rules : [])]
  const result = await gatekit.match(rules, body.method, body.url)
  const site = draft && hostsOf(draft.address).includes(host) ? draft : records.find((r) => hostsOf(r.site.address).includes(host))?.site
  const rows = site ? (draft === site ? render(site, platform).routeMap : (await redisRbacRepository.getRouteMap(site.name))?.rules ?? render(site, platform).routeMap) : []
  const route = bestRoute(rows, body.method, url.pathname)
  const org = route?.org_param ? url.pathname.split('/')[route.path.split('/').indexOf(`:${route.org_param}`)] : undefined
  return {
    gateway: { rules: result.matched, verdict: result.verdict, ...(result.errors?.length ? { errors: result.errors } : {}) },
    site: site?.name ?? null,
    ...(route ? { route, needs: route.permission ?? 'signed-in' } : { needs: 'no route: refused' }),
    ...(org ? { org } : {}),
  }
}

export async function renderTemplate(body: { template: string; kind: string; name?: string; sample: RenderSample }) {
  return gatekit.render(body)
}

export type { Actor }
