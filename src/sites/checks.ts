import { redisRbacRepository, type OathkeeperRule } from '../services/redis-rbac.repository.js'
import { findRouteTies, loadPublishedRouteRules, describeRouteTie, type PinnedHosts } from '../policy/route-ties.js'
import { SYSTEM_SITES, signUpGroupName, type Site } from './schemas.js'
import type { Check, Rendered } from './render.js'
import { sitesRepository, type SiteRecord } from './repository.js'
import { gatekit, type Probe } from './gatekit.client.js'
import { examplePath } from './patterns.js'
import { sitesConfig } from './config.js'
import { hostsOf, liveAddresses } from './address.js'
import { organisationsById, organisationStoreConfigured } from '../services/organisation-store.js'

/**
 * The checks render cannot make alone because they need the rest of the platform: other services'
 * routes, existing groups, other sites' hosts, and gatekit's verdict on the live rule set.
 */

export type SiteError = Error & { statusCode: number; code: string; checks?: Check[] }

export const siteError = (statusCode: number, code: string, message: string, checks?: Check[]): SiteError =>
  Object.assign(new Error(message), { statusCode, code, ...(checks ? { checks } : {}) })

export function assertNotSystem(name: string): void {
  if ((SYSTEM_SITES as readonly string[]).includes(name)) {
    throw siteError(403, 'system_site', `'${name}' is a system service; it cannot be changed through the Sites API`)
  }
}

export const errorsOf = (checks: Check[]) => checks.filter((c) => c.level === 'error')

/**
 * Every write of a site — a draft (however incomplete), a save, a bulk mapping — refuses a gate that
 * lets nobody in: 422 `gate_without_authenticator`. Read from the raw body, before the intent's own
 * validation, so an autosaved draft is held to it too.
 */
export function assertGatesAuthenticated(site: unknown): void {
  const gates = site && typeof site === 'object' ? (site as { gates?: unknown }).gates : undefined
  if (!Array.isArray(gates)) return
  const checks: Check[] = gates.flatMap((g, i) => {
    if (!g || typeof g !== 'object') return []
    const authenticators = (g as { authenticators?: unknown }).authenticators
    if (Array.isArray(authenticators) && authenticators.length > 0) return []
    const id = typeof (g as { id?: unknown }).id === 'string' ? `'${(g as { id: string }).id}'` : `#${i + 1}`
    return [{ level: 'error' as const, code: 'gate_without_authenticator', message: `gate ${id} has no authenticator: say who may come in (a preset such as cookie_session, or oauth2_introspection for API tokens)`, path: `gates.${i}.authenticators` }]
  })
  if (checks.length > 0) throw siteError(422, 'gate_without_authenticator', checks.map((c) => c.message).join('; '), checks)
}

/** Every rule the gateway serves today: the legacy/system rules and each applied site's rules. */
export async function liveRules(except?: string, records?: readonly SiteRecord[], override?: ReadonlyMap<string, OathkeeperRule[]>): Promise<OathkeeperRule[]> {
  const legacy = await redisRbacRepository.getAccessRules()
  const sites = (records ?? (await sitesRepository.list())).filter((r) => r.site.name !== except && r.applied)
  // `override`: an enclosing site as it will be applied again around the candidate (nesting.ts).
  return [...legacy, ...sites.flatMap((r) => override?.get(r.site.name) ?? r.applied!.rules)]
}

/**
 * Hosts of every app-pinned service: applied sites, plus the candidate. An applied site is pinned to
 * the host it serves now (`live`, its applied version's), which a later saved move may not share yet.
 */
export function pinnedHostsOf(records: SiteRecord[], candidate: Site, live?: Map<string, Site['address']>): PinnedHosts {
  const hosts: PinnedHosts = Object.fromEntries(records.filter((r) => r.applied).map((r) => [r.site.name, hostsOf(live?.get(r.site.name) ?? r.site.address)]))
  hosts[candidate.name] = hostsOf(candidate.address)
  return hosts
}

// Nested prefixes share a host (the longest prefix wins, nesting.ts); only the same prefix collides.
const samePrefix = (a?: string, b?: string) => (a ?? '') === (b ?? '')

/**
 * The other site already serving this host at this very path prefix, if any. A site holds both its
 * saved address and, until a move is applied, the one it still serves (`live`): neither may be taken.
 * An alias is held like the host. A prefix nested in another site's (or the root) is not taken: the
 * enclosing site leaves it out.
 */
export function hostOwner(host: string, prefix: string | undefined, except: string | undefined, records: SiteRecord[], live?: Map<string, Site['address']>): { owner?: string; sharedWith: string[]; moving?: boolean } {
  const h = host.toLowerCase()
  const claims = records.filter((r) => r.site.name !== except).flatMap((r) => {
    const saved = r.site.address
    const held = live?.get(r.site.name)
    const savedHolds = hostsOf(saved).includes(h)
    return [
      ...(savedHolds ? [{ name: r.site.name, prefix: saved.pathPrefix, moving: false }] : []),
      ...(held && hostsOf(held).includes(h) && !(savedHolds && held.pathPrefix === saved.pathPrefix) ? [{ name: r.site.name, prefix: held.pathPrefix, moving: true }] : []),
    ]
  })
  const owner = claims.find((c) => samePrefix(prefix, c.prefix))
  const sharedWith = [...new Set(claims.filter((c) => c.name !== owner?.name).map((c) => c.name))]
  return { owner: owner?.name, sharedWith, ...(owner?.moving ? { moving: true } : {}) }
}

export async function contextChecks(site: Site, rendered: Rendered, records?: SiteRecord[]): Promise<Check[]> {
  const checks: Check[] = []
  const all = records ?? (await sitesRepository.list())
  const mine = all.find((r) => r.site.name === site.name)
  if ((await redisRbacRepository.serviceExists(site.name)) && !mine?.applied) {
    checks.push({ level: 'error', code: 'service_exists', message: `'${site.name}' is already a service not managed as a site; adopt it through the migration instead`, path: 'name' })
  }

  const live = await liveAddresses(all)
  const ties = findRouteTies(site.name, rendered.routeMap, await loadPublishedRouteRules(), pinnedHostsOf(all, site, live))
  for (const tie of ties) checks.push({ level: 'error', code: 'route_tie', message: describeRouteTie(tie), path: 'routes' })

  const groups = await redisRbacRepository.getGroups()
  for (const group of Object.keys(rendered.groups.platform)) {
    // The site's own groups (<site>-…, the sign-up group included) are made by its publish
    // (publish.ts reconcileGroups) and managed from the site (sites/members.ts).
    if (group.startsWith(`${site.name}-`) || (site.signUp && group === signUpGroupName(site.name))) continue
    if (!groups[group]) checks.push({ level: 'error', code: 'unknown_group', message: `platform group '${group}' does not exist`, path: `groups.platform.${group}` })
  }

  // The orgs a site serves must exist: a deleted or mistyped one would entitle nothing anybody can see.
  if (site.orgs.length && organisationStoreConfigured()) {
    try {
      const held = new Set((await organisationsById(site.orgs)).map((o) => o.id))
      site.orgs.forEach((org, i) => {
        if (!held.has(org)) checks.push({ level: 'error', code: 'unknown_org', message: `organization ${org} does not exist (deleted, or never created)`, path: `orgs.${i}` })
      })
    } catch {
      checks.push({ level: 'warn', code: 'orgs_unchecked', message: 'the organization directory could not be read: the orgs listed were not checked', path: 'orgs' })
    }
  }

  const cfg = sitesConfig()
  const host = site.address.host
  if (cfg.SITES_RESERVED_HOSTS.includes(host)) checks.push({ level: 'error', code: 'host_reserved', message: `${host} is a platform host`, path: 'address.host' })
  const { owner, moving } = hostOwner(host, site.address.pathPrefix, site.name, all, live)
  if (owner) checks.push({ level: 'error', code: 'host_taken', message: moving ? `${host} is still served by site '${owner}' until its address change is applied` : `${host} is already served by site '${owner}'`, path: 'address.host' })
  site.address.aliases?.forEach((alias, i) => {
    const at = `address.aliases.${i}`
    if (cfg.SITES_RESERVED_HOSTS.includes(alias)) checks.push({ level: 'error', code: 'host_reserved', message: `${alias} is a platform host`, path: at })
    const held = hostOwner(alias, site.address.pathPrefix, site.name, all, live)
    if (held.owner) checks.push({ level: 'error', code: 'host_taken', message: held.moving ? `${alias} is still served by site '${held.owner}' until its address change is applied` : `${alias} is already served by site '${held.owner}'`, path: at })
  })
  // Zone, depth and SSO are render's checks (the zones are part of the platform it is given).
  return checks
}

/** gatekit: every generated pattern compiles, and no request matches two rules gateway-wide. Throws 503 when gatekit cannot answer. */
export async function gatekitChecks(site: Site, rendered: Rendered, records?: SiteRecord[], override?: ReadonlyMap<string, OathkeeperRule[]>): Promise<Check[]> {
  const checks: Check[] = []
  const compiled = await gatekit.compile(rendered.rules.map((r) => ({ id: r.id, url: r.match.url, methods: r.match.methods })))
  for (const result of compiled.filter((c) => !c.ok)) {
    checks.push({ level: 'error', code: 'pattern_invalid', message: `rule ${result.id} does not compile: ${result.error ?? 'invalid'}`, path: 'gates' })
  }
  const candidate = new Set(rendered.rules.map((r) => r.id))
  const hosts = hostsOf(site.address)
  const probes: Probe[] = []
  for (const host of hosts) {
    for (const row of rendered.routeMap) probes.push({ method: row.method, url: `https://${host}${examplePath(row.path)}` })
    if (rendered.rules.some((r) => r.match.methods.includes('OPTIONS'))) {
      probes.push({ method: 'OPTIONS', url: `https://${host}${site.address.pathPrefix ?? ''}/` })
    }
  }
  const result = await gatekit.overlap([...(await liveRules(site.name, records, override)), ...rendered.rules], dedupe(probes), hosts)
  for (const o of result.overlaps.filter((x) => candidate.has(x.a) || candidate.has(x.b))) {
    checks.push({ level: 'error', code: 'rule_overlap', message: `${o.method} ${o.exampleUrl} is matched by both ${o.a} and ${o.b}`, path: 'routes' })
  }
  for (const bad of (result.invalid ?? []).filter((x) => candidate.has(x.id))) {
    checks.push({ level: 'error', code: 'pattern_invalid', message: `rule ${bad.id} is refused by the matcher: ${bad.error}`, path: 'gates' })
  }
  return checks
}

function dedupe(probes: Probe[]): Probe[] {
  const seen = new Set<string>()
  return probes.filter((p) => (seen.has(`${p.method} ${p.url}`) ? false : (seen.add(`${p.method} ${p.url}`), true)))
}
