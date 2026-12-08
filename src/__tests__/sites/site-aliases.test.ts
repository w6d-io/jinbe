import { describe, it, expect, beforeAll, beforeEach, afterAll, vi } from 'vitest'
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify'
import { payrollSite, platform, ACK, oathkeeperRegex } from './fixtures.js'
import { fakeGatekit } from './mocks.js'
import type { Site } from '../../sites/schemas.js'

// A site answering on more than one host: address.aliases. The main host keeps everything it had (the
// same gates, rule ids and match URLs) and each alias gets a copy of every gate on its own host, named
// <gate>-h<4 hex of the alias>: the operator takes one literal Site host per gate. Every alias goes
// through the host checks the main host goes through, and no two sites may hold one host.

const h = vi.hoisted(() => ({
  emit: vi.fn(),
  gatekit: {
    compile: (patterns: Array<{ id: string }>) => ({ results: patterns.map((p) => ({ id: p.id, ok: true })) }) as unknown,
    overlap: (_b: unknown) => ({ overlaps: [] }) as unknown,
    status: 200,
    calls: [] as Array<{ path: string; body: Record<string, unknown> }>,
  },
}))

vi.mock('../../services/redis-client.service.js', async () => {
  const { InlineRedisMock } = await import('./mocks.js')
  const redis = new InlineRedisMock()
  return { getRedisClient: () => redis, __redis: redis }
})
vi.mock('../../services/redis-lock.js', () => ({ withRedisLock: (_n: string, fn: () => Promise<unknown>) => fn() }))
vi.mock('../../services/redis-rbac.repository.js', async () => {
  const { makeRbacStore } = await import('./mocks.js')
  const store = makeRbacStore()
  return { redisRbacRepository: store.repo, __store: store }
})
vi.mock('../../services/rbac.service.js', () => ({ rbacService: { invalidateBundle: vi.fn() } }))
vi.mock('../../services/org-grants.repository.js', () => ({ orgGrantsRepository: { getAll: vi.fn(async () => ({})) } }))
vi.mock('../../services/audit-event.service.js', () => ({ auditEventService: { emit: h.emit } }))
vi.mock('../../services/kratos-session.service.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../services/kratos-session.service.js')>()
  const signedIn = Object.create(actual.kratosSessionService) as typeof actual.kratosSessionService
  signedIn.validateSession = async () => ({ session: { email: 'sam@x.test', aal: 'aal1' } }) as never
  return { ...actual, kratosSessionService: signedIn }
})
vi.mock('../../middleware/require-admin.js', async () => {
  const { enforcing } = await import('../../policy/declared-routes.js')
  const pass = () => async (request: FastifyRequest, reply: FastifyReply) => {
    if (!request.headers['x-test-write']) return reply.status(403).send({ error: 'Forbidden' })
  }
  return { requireSuperAdmin: enforcing(pass(), 'admin:write'), requireSitesApply: enforcing(pass(), 'sites:apply'), requireRecentMfa: async () => {} }
})

import { sitesRoutes } from '../../sites/routes.js'
import { setKubeSites, type ZoneCrObject } from '../../sites/kube-sites.js'
import { setKubeGateway, type KubeGateway } from '../../gateway/kube-gateway.js'
import { resetSitesConfig } from '../../sites/config.js'
import { accessReason, publicLoginByHost } from '../../sites/login.js'
import { hostOwner } from '../../sites/checks.js'
import { render, type Platform, type Rendered, type SiteCrGate } from '../../sites/render.js'
import { siteSchema } from '../../sites/schemas.js'
import { enclosingSites, nestedPrefixes } from '../../sites/nesting.js'
import { riskOf } from '../../sites/diff.js'
import { securityFindings } from '../../sites/findings.js'
import { listHosts } from '../../sites/hosts.js'
import type { ProtectionStatus } from '../../sites/protection.js'
import type { IngressHosts } from '../../sites/kube-sites.js'
import type { SiteRecord } from '../../sites/repository.js'
import * as redisClient from '../../services/redis-client.service.js'
import * as rbacRepo from '../../services/redis-rbac.repository.js'

type Store = ReturnType<typeof import('./mocks.js').makeRbacStore>
const store = (rbacRepo as unknown as { __store: Store }).__store
const redis = (redisClient as unknown as { __redis: import('./mocks.js').InlineRedisMock }).__redis

const HOST = 'payroll.dev.example.com'
const A = 'payroll.authdev.dev.example.com'
const B = 'pay.dev.example.com'

const two: Platform = { ...platform, zones: [{ suffix: 'dev.example.com', wildcardTls: true }, { suffix: 'authdev.dev.example.com', wildcardTls: true }] }
const aliased = (aliases: string[], overrides: Partial<Site> = {}): Site => payrollSite({ address: { host: HOST, aliases }, ...overrides })
const errors = (r: Rendered) => r.checks.filter((c) => c.level === 'error')
const onHost = (r: Rendered, host: string) => r.siteCr.spec.gates.filter((g) => g.match.url.includes(`://${host}/`))
const suffixOf = (name: string) => /-h[0-9a-f]{4}$/.exec(name)?.[0]
const body = (g: SiteCrGate) => ({ ...g, name: '', match: { ...g.match, url: '' } })
const catchAllOn = (r: Rendered, host: string) => onHost(r, host).find((g) => g.name === 'web' || /^web-h[0-9a-f]{4}$/.test(g.name))!.match.url
const withGate = (s: Site, id: string, patch: Partial<Site['gates'][number]>): Site => ({ ...s, gates: s.gates.map((g) => (g.id === id ? { ...g, ...patch } : g)) })
const renameGate = (s: Site, from: string, to: string): Site => ({
  ...s,
  gates: s.gates.map((g) => (g.id === from ? { ...g, id: to } : g)),
  routes: {
    items: s.routes.items.map((r) => (r.gate === from ? { ...r, gate: to } : r)),
    catchAll: s.routes.catchAll.gate === from ? { ...s.routes.catchAll, gate: to } : s.routes.catchAll,
  },
})
const rec = (s: Site, applied = true) =>
  ({ site: s, version: 1, etag: 'e', savedAt: 't', savedBy: 's', ...(applied ? { applied: { version: 1, at: 't', by: 's', rules: [] } } : {}) }) as SiteRecord

describe('address.aliases in the intent', () => {
  const parse = (address: unknown) => siteSchema.safeParse({ ...payrollSite(), address })

  it('takes host names, lower-cased', () => {
    const out = parse({ host: HOST, aliases: ['Payroll.AuthDev.Dev.Example.com'] })
    expect(out.success && out.data.address.aliases).toEqual([A])
  })

  it('leaves an intent without aliases as it was', () => {
    const out = parse({ host: HOST })
    expect(out.success).toBe(true)
    expect(out.success && 'aliases' in out.data.address).toBe(false)
  })

  it('refuses an alias repeating the host or another alias', () => {
    expect(parse({ host: HOST, aliases: [HOST.toUpperCase()] }).success).toBe(false)
    expect(parse({ host: HOST, aliases: [A, A.toUpperCase()] }).success).toBe(false)
  })

  it('refuses what is not a host name, and more than 15 aliases', () => {
    expect(parse({ host: HOST, aliases: ['https://x.dev.example.com'] }).success).toBe(false)
    expect(parse({ host: HOST, aliases: Array.from({ length: 16 }, (_, i) => `a${i}.dev.example.com`) }).success).toBe(false)
    expect(parse({ host: HOST, aliases: Array.from({ length: 15 }, (_, i) => `a${i}.dev.example.com`) }).success).toBe(true)
  })
})

describe('render, a site with aliases', () => {
  const plain = render(payrollSite(), two)

  it('lists every host on the Site CR, the main host first', () => {
    expect(render(aliased([A, B]), two).siteCr.spec.hosts).toEqual([HOST, A, B])
  })

  it('keeps the gates and rules of the main host as they were', () => {
    const r = render(aliased([A, B]), two)
    expect(r.siteCr.spec.gates.slice(0, plain.siteCr.spec.gates.length)).toEqual(plain.siteCr.spec.gates)
    expect(r.rules.slice(0, plain.rules.length)).toEqual(plain.rules)
  })

  it('copies every gate onto each alias, on the alias host', () => {
    const r = render(aliased([A, B]), two)
    expect(errors(r)).toEqual([])
    for (const alias of [A, B]) {
      const copies = onHost(r, alias)
      expect(copies.map((g) => g.match.url)).toEqual(plain.siteCr.spec.gates.map((g) => g.match.url.replace(`://${HOST}/`, `://${alias}/`)))
      expect(copies.map((g) => g.match.methods)).toEqual(plain.siteCr.spec.gates.map((g) => g.match.methods))
      expect(copies.map(body)).toEqual(plain.siteCr.spec.gates.map(body))
      const suffix = suffixOf(copies[0].name)
      expect(suffix).toBeDefined()
      expect(copies.map((g) => g.name)).toEqual(plain.siteCr.spec.gates.map((g) => `${g.name}${suffix}`))
    }
    expect(r.siteCr.spec.gates).toHaveLength(plain.siteCr.spec.gates.length * 3)
    expect(new Set(r.rules.map((x) => x.id)).size).toBe(r.rules.length)
    expect(r.rules.filter((x) => x.match.url.includes(`://${A}/`))).toHaveLength(plain.rules.length)
  })

  it('names the copies after the alias, whatever the order and the other aliases', () => {
    const names = (aliases: string[]) => render(aliased(aliases), two).siteCr.spec.gates.map((g) => g.name).sort()
    expect(names([A, B])).toEqual(names([B, A]))
    const alone = onHost(render(aliased([A]), two), A).map((g) => g.name)
    expect(onHost(render(aliased([B, A]), two), A).map((g) => g.name)).toEqual(alone)
    expect(suffixOf(alone[0])).not.toEqual(suffixOf(onHost(render(aliased([B]), two), B)[0].name))
  })

  it('renders an empty alias list like none', () => {
    expect(render(aliased([]), two)).toEqual(plain)
  })

  it('checks the zone and the depth of each alias', () => {
    const r = render(aliased([A, 'payroll.elsewhere.test', `a.${B}`]), two)
    expect(errors(r).map((c) => [c.code, c.path])).toEqual([
      ['host_outside_zones', 'address.aliases.1'],
      ['host_too_deep', 'address.aliases.2'],
    ])
    expect(errors(r).map((c) => c.message).join(' ')).toContain('payroll.elsewhere.test')
  })

  it('warns when the login cookie does not reach the zone of an alias', () => {
    const p: Platform = { ...two, zones: [...two.zones!, { suffix: 'apps.example.org', wildcardTls: true }] }
    const r = render(aliased(['payroll.apps.example.org']), p)
    expect(r.checks.filter((c) => c.code === 'no_sso').map((c) => c.path)).toEqual(['address.aliases.0'])
  })

  it('leaves the session paths to the platform on an alias in a session zone, and only there', () => {
    const p: Platform = { ...two, sessionZones: ['authdev.dev.example.com'] }
    const r = render(aliased([A]), p)
    expect(errors(r)).toEqual([])
    expect(oathkeeperRegex(catchAllOn(r, A)).test(`https://${A}/sessions/whoami`)).toBe(false)
    expect(oathkeeperRegex(catchAllOn(r, A)).test(`https://${A}/anything`)).toBe(true)
    expect(oathkeeperRegex(catchAllOn(r, HOST)).test(`https://${HOST}/sessions/whoami`)).toBe(true)
  })

  it('refuses a route taking a session path of an alias', () => {
    const p: Platform = { ...two, sessionZones: ['authdev.dev.example.com'] }
    const s = aliased([A])
    s.routes.items.push({ id: 'who', methods: ['GET'], path: '/sessions/whoami', gate: 'public', access: { kind: 'public' }, source: 'manual' })
    const found = errors(render(s, p)).filter((c) => c.code === 'route_on_session_path')
    expect(found).toHaveLength(1)
    expect(found[0].message).toContain(A)
    expect(errors(render({ ...s, address: { host: HOST } }, p))).toEqual([])
  })

  it('leaves out, on each host, the prefixes other sites serve under it there', () => {
    const r = render(aliased([A]), two, { nested: ['/old'], nestedByAlias: { [A]: ['/cab'] } })
    expect(errors(r)).toEqual([])
    const on = (host: string, path: string) => oathkeeperRegex(catchAllOn(r, host)).test(`https://${host}${path}`)
    expect([on(HOST, '/old/x'), on(HOST, '/cab/x'), on(A, '/old/x'), on(A, '/cab/x')]).toEqual([false, true, true, false])
  })

  it('refuses a route reaching into a site nested under an alias', () => {
    const r = render(aliased([A]), two, { nestedByAlias: { [A]: ['/api'] } })
    const found = errors(r).filter((c) => c.code === 'route_in_nested_site')
    expect(found.length).toBeGreaterThan(0)
    expect(found[0].message).toContain(A)
  })

  it('moves an expert match URL onto the alias host', () => {
    const s = withGate(aliased([A]), 'public', { expert: { matchUrl: `<https?>://${HOST}/<health>` } })
    const r = render(s, two)
    expect(errors(r)).toEqual([])
    expect(onHost(r, A).find((g) => g.name.startsWith('public-h'))!.match.url).toBe(`<https?>://${A}/<health>`)
  })

  it('refuses to copy an expert match URL onto an alias with a nested site or session paths its host does not have', () => {
    const s = withGate(aliased([A]), 'web', { expert: { matchUrl: `<https?>://${HOST}/<.*>` } })
    const refusals = (r: ReturnType<typeof render>) => errors(r).filter((c) => c.code === 'alias_expert_match_url').map((c) => c.path)
    expect(refusals(render(s, { ...two, sessionZones: ['authdev.dev.example.com'] }))).toEqual(['address.aliases.0'])
    expect(refusals(render(s, two, { nestedByAlias: { [A]: ['/cab'] } }))).toEqual(['address.aliases.0'])
    expect(refusals(render(s, two, { nested: ['/cab'], nestedByAlias: { [A]: ['/cab'] } }))).toEqual([])
    expect(refusals(render(s, two))).toEqual([])
  })

  it('refuses to copy an expert match URL that is not on the site host', () => {
    const s = withGate(aliased([A]), 'public', { expert: { matchUrl: '<https?>://other.dev.example.com/<health>' } })
    expect(errors(render(s, two)).map((c) => c.code)).toContain('alias_expert_match_url')
  })

  it('refuses a copy whose name would pass the 32 characters of a gate name', () => {
    const s = renameGate(aliased([A]), 'web', 'a'.repeat(22))
    expect(errors(render({ ...s, address: { host: HOST } }, two))).toEqual([])
    const found = errors(render(s, two)).filter((c) => c.code === 'alias_gate_name_too_long')
    expect(found).toHaveLength(1)
    expect(found[0].message).toContain(A)
  })

  it('refuses a copy named like another gate of the site', () => {
    const suffix = suffixOf(onHost(render(aliased([A]), two), A)[0].name)!
    const s = aliased([A])
    s.gates.push({ ...s.gates.find((g) => g.id === 'public')!, id: `public${suffix}` })
    s.routes.items.push({ id: 'status', methods: ['GET'], path: '/status', gate: `public${suffix}`, access: { kind: 'public' }, source: 'manual' })
    expect(errors(render({ ...s, address: { host: HOST } }, two))).toEqual([])
    expect(errors(render(s, two)).map((c) => c.code)).toContain('alias_gate_name_taken')
  })

  it('counts the copies against the 32 gateway rules a Site holds', () => {
    const many = Array.from({ length: 10 }, (_, i) => `p${i}.dev.example.com`)
    expect(errors(render(aliased(many), two)).map((c) => c.code)).toContain('too_many_gates')
    expect(errors(render(aliased(many.slice(0, 9)), two)).map((c) => c.code)).not.toContain('too_many_gates')
  })

  it('gives a vanity site its own certificate when the zone of an alias has no wildcard one', () => {
    const p: Platform = { ...two, zones: [{ suffix: 'dev.example.com', wildcardTls: true }, { suffix: 'authdev.dev.example.com', wildcardTls: false }] }
    expect(render(aliased([A], { exposure: { mode: 'vanity' } }), p).siteCr.spec.exposure).toEqual({ mode: 'vanity', tls: 'per-site' })
    expect(render(payrollSite({ exposure: { mode: 'vanity' } }), p).siteCr.spec.exposure).toEqual({ mode: 'vanity', tls: 'wildcard' })
  })
})

describe('reviewing and publishing a site with aliases', () => {
  const codes = (before: Site, after: Site) => riskOf(before, after).flags.map((f) => f.code)
  const wafOn: ProtectionStatus = { state: 'waf', reason: 'gateway', gateway: 'edge/eg', waf: 'edge/coraza', message: 'behind the WAF' }
  const wafOff: ProtectionStatus = { state: 'none', reason: 'ingress_bypass', gateway: null, waf: null, message: 'served by an Ingress' }
  const waf = (s: Site, aliasProtection?: Array<ProtectionStatus | null>) =>
    securityFindings(s, render(s, two), { groups: {}, protection: wafOn, ...(aliasProtection ? { aliasProtection } : {}) }).filter((f) => f.code.startsWith('waf_'))

  it('flags an alias added or dropped, and not a host swapped with its alias', () => {
    expect(codes(payrollSite(), aliased([A]))).toContain('alias_added')
    expect(codes(aliased([A]), payrollSite())).toContain('alias_removed')
    expect(codes(aliased([A]), aliased([A]))).toEqual(expect.not.arrayContaining(['alias_added', 'alias_removed']))
    const swapped = codes(aliased([A]), payrollSite({ address: { host: A, aliases: [HOST] } }))
    expect(swapped).toContain('host_changed')
    expect(swapped).toEqual(expect.not.arrayContaining(['alias_added', 'alias_removed']))
  })

  it('says when an alias is not behind the WAF, or nobody can tell', () => {
    expect(waf(payrollSite())).toEqual([])
    expect(waf(aliased([A, B]), [wafOn, wafOn])).toEqual([])
    expect(waf(aliased([A, B]), [wafOff, null]).map((f) => [f.code, f.path])).toEqual([['waf_off', 'address.aliases.0'], ['waf_unknown', 'address.aliases.1']])
  })
})

describe('other sites and an alias', () => {
  const shell = (name: string, host: string, pathPrefix?: string, aliases?: string[]) =>
    payrollSite({ name, address: { host, ...(pathPrefix ? { pathPrefix } : {}), ...(aliases ? { aliases } : {}) } })

  it('a host held as an alias is taken, at the same prefix only', () => {
    const records = [rec(shell('payroll', HOST, undefined, [A]))]
    expect(hostOwner(A, undefined, 'other', records).owner).toBe('payroll')
    expect(hostOwner(A.toUpperCase(), undefined, 'other', records).owner).toBe('payroll')
    expect(hostOwner(A, '/cab', 'other', records).owner).toBeUndefined()
    expect(hostOwner(A, '/cab', 'other', records).sharedWith).toEqual(['payroll'])
    expect(hostOwner(A, undefined, 'payroll', records).owner).toBeUndefined()
  })

  it('an alias the gateway still serves stays taken until the change is applied', () => {
    const records = [rec(shell('payroll', HOST))]
    const live = new Map([['payroll', { host: HOST, aliases: [A] }]])
    expect(hostOwner(A, undefined, 'other', records, live)).toMatchObject({ owner: 'payroll', moving: true })
    expect(hostOwner(HOST, undefined, 'other', records, live)).toEqual({ owner: 'payroll', sharedWith: [] })
  })

  it('a site nested under an alias is left out there, and its enclosing site found', () => {
    const records = [rec(shell('payroll', HOST, undefined, [A])), rec(shell('cab', A, '/cab')), rec(shell('elsewhere', B, '/old'))]
    const live = new Map<string, Site['address']>()
    expect(nestedPrefixes({ host: A }, 'payroll', records, live)).toEqual(['/cab'])
    expect(nestedPrefixes({ host: HOST }, 'payroll', records, live)).toEqual([])
    expect(enclosingSites({ host: A, pathPrefix: '/cab' }, 'cab', records, live).map((r) => r.site.name)).toEqual(['payroll'])
    // And the other way round: a site whose alias sits under another site's host.
    const under = [rec(shell('root', B)), rec(shell('payroll', HOST, '/pay', [B]))]
    expect(nestedPrefixes({ host: B }, 'root', under, live)).toEqual(['/pay'])
    expect(enclosingSites({ host: HOST, pathPrefix: '/pay', aliases: [B] }, 'payroll', under, live).map((r) => r.site.name)).toEqual(['root'])
  })
})

describe('aliases through save, preview, apply and the public lookups', () => {
  const W = { 'x-test-write': '1' }
  const cond = (type: string, status: string) => ({ type, status, reason: status === 'True' ? 'Ok' : 'Pending', message: '', observedGeneration: 1 })
  const zone = (name: string, domain: string): ZoneCrObject => ({
    metadata: { name, generation: 1, labels: { 'auth.w6d.io/zone-owner': 'auth' } }, spec: { domain }, status: { observedGeneration: 1, conditions: [cond('Ready', 'True')] },
  })
  type Cr = { metadata: { name: string }; spec: { hosts: string[]; gates: Array<{ name: string; match: { url: string } }> } }
  const cluster = { zones: [] as ZoneCrObject[], ingresses: [] as IngressHosts[], applied: [] as Cr[], deleted: [] as string[] }
  const kube = {
    ping: async () => {},
    get: async () => null,
    apply: async (cr: Cr) => { cluster.applied.push(structuredClone(cr)) },
    delete: async (name: string) => { cluster.deleted.push(name) },
    listZones: async () => structuredClone(cluster.zones),
    getZone: async (name: string) => structuredClone(cluster.zones.find((z) => z.metadata.name === name) ?? null),
    listIngresses: async () => structuredClone(cluster.ingresses),
  }
  let app: FastifyInstance
  beforeAll(async () => {
    app = Fastify()
    app.addHook('onRequest', async (request) => { request.userContext = { id: 'sam-id', email: 'sam@x.test', name: 'Sam' } })
    await app.register(sitesRoutes, { prefix: '/sites' })
    await app.ready()
  })
  afterAll(() => app.close())
  beforeEach(() => {
    redis.clear()
    store.reset()
    h.emit.mockClear()
    h.gatekit.status = 200
    h.gatekit.calls = []
    h.gatekit.overlap = () => ({ overlaps: [] })
    cluster.zones = [zone('dev', 'dev.example.com'), zone('authdev', 'authdev.dev.example.com')]
    cluster.ingresses = []
    cluster.applied = []
    cluster.deleted = []
    process.env.GATEKIT_URL = 'http://gatekit:8080'
    process.env.SITES_NAMESPACE = 'auth'
    process.env.SITES_KUBE = 'in-cluster'
    process.env.SITES_ZONES = '[]'
    process.env.SITES_COOKIE_DOMAIN = '.dev.example.com'
    process.env.SITES_RESERVED_HOSTS = 'kuma.dev.example.com'
    process.env.SITES_ZONE_ALLOWED_PARENTS = 'example.com'
    resetSitesConfig()
    setKubeSites(kube as never)
    setKubeGateway({ get: async () => null, liveOathkeeperConfig: async () => null } as unknown as KubeGateway)
    vi.stubGlobal('fetch', fakeGatekit(h.gatekit))
  })

  const site = (name: string, host: string, aliases?: string[]) =>
    payrollSite({ name, address: { host, ...(aliases ? { aliases } : {}) }, groups: { platform: {}, orgGrantable: {} } })
  const etags = new Map<string, string>()
  beforeEach(() => etags.clear())
  const save = async (s: Site) => {
    const etag = etags.get(s.name)
    const res = await app.inject({ method: 'PUT', url: `/sites/${s.name}`, headers: { ...W, ...(etag ? { 'if-match': etag } : {}) }, payload: { site: s } })
    if (res.statusCode === 200) etags.set(s.name, res.headers.etag as string)
    return res
  }
  const applyVersion = (name: string, version: number) =>
    app.inject({ method: 'POST', url: `/sites/${name}/apply`, headers: W, payload: { version, acknowledge: ACK } })
  const preview = (s: Site) => app.inject({ method: 'POST', url: '/sites/preview', headers: W, payload: { site: s } })
  const errorChecks = (res: { json: () => { checks?: Array<{ code: string; level: string; path?: string }> } }) =>
    (res.json().checks ?? []).filter((c) => c.level === 'error').map((c) => [c.code, c.path])
  async function apply(s: Site) {
    expect((await save(s)).statusCode).toBe(200)
    const res = await applyVersion(s.name, 1)
    expect(res.statusCode, res.body).toBe(200)
  }

  it('a prefix move checks the old and new rules side by side on each alias too', async () => {
    const at = (pathPrefix: string) => payrollSite({
      name: 'payroll', address: { host: HOST, pathPrefix, aliases: [A] }, groups: { platform: {}, orgGrantable: {} },
      routes: { items: [], catchAll: { gate: 'web', access: { kind: 'signed-in' } } },
    })
    await apply(at('/pay'))
    h.gatekit.calls = []
    const moved = await preview(at('/pay/v2'))
    expect(moved.statusCode, moved.body).toBe(200)
    const urls = (c: { body: Record<string, unknown> }) => (c.body.probes as Array<{ url: string }>).map((p) => p.url)
    const swap = h.gatekit.calls.find((c) => c.path === '/overlap' && urls(c).includes(`https://${HOST}/pay/`))
    expect(swap, 'no swap check ran').toBeDefined()
    expect(urls(swap!)).toEqual(expect.arrayContaining([`https://${A}/pay/`, `https://${A}/pay/v2/`]))
    expect(swap!.body.hosts).toEqual(expect.arrayContaining([HOST, A]))
  })

  it('applies a Site CR holding every host, and its rules on each', async () => {
    await apply(site('payroll', HOST, [A]))
    const cr = cluster.applied.at(-1)!
    expect(cr.spec.hosts).toEqual([HOST, A])
    expect(cr.spec.gates.some((g) => oathkeeperRegex(g.match.url).test(`https://${A}/anything`))).toBe(true)
  })

  it('an alias another site serves is host_taken at preview, on that alias', async () => {
    await apply(site('backend-dev', A))
    const res = await preview(site('payroll', HOST, [A]))
    expect(errorChecks(res)).toContainEqual(['host_taken', 'address.aliases.0'])
  })

  it('a host another site serves as an alias is host_taken at preview', async () => {
    await apply(site('payroll', HOST, [A]))
    expect(errorChecks(await preview(site('backend-dev', A)))).toContainEqual(['host_taken', 'address.host'])
  })

  it('an Ingress of the cluster serving an alias is host_taken at preview, on that alias', async () => {
    cluster.ingresses = [{ namespace: 'legacy', name: 'old-payroll', hosts: [A], labels: {}, paths: { [A]: ['/'] } }]
    expect(errorChecks(await preview(site('payroll', HOST, [A])))).toContainEqual(['host_taken', 'address.aliases.0'])
    expect(errorChecks(await preview(site('payroll', HOST)))).toEqual([])
  })

  it('the request explorer finds the site on an alias', async () => {
    await apply(site('payroll', HOST, [A]))
    const res = await app.inject({ method: 'POST', url: '/sites/match', headers: W, payload: { method: 'GET', url: `https://${A}/health`, against: 'live' } })
    expect(res.statusCode, res.body).toBe(200)
    expect(res.json().site).toBe('payroll')
  })

  it('the sites-by-address view lists the site under each alias too', async () => {
    await save(site('payroll', HOST, [A]))
    const hosts = await listHosts()
    expect(hosts.find((x) => x.host === A)?.services.map((s) => [s.site, s.viaAlias])).toEqual([['payroll', true]])
    expect(hosts.find((x) => x.host === HOST)?.services.map((s) => [s.site, s.viaAlias])).toEqual([['payroll', undefined]])
  })

  it('a platform host is refused as an alias', async () => {
    expect(errorChecks(await preview(site('payroll', HOST, ['kuma.dev.example.com'])))).toContainEqual(['host_reserved', 'address.aliases.0'])
  })

  it('the alias of a copy can be saved while the copy serves it, and applied once the copy is gone', async () => {
    await apply(site('payroll-dev', A))
    expect((await save(site('payroll', HOST))).statusCode).toBe(200)
    expect((await applyVersion('payroll', 1)).statusCode).toBe(200)
    expect((await save(site('payroll', HOST, [A]))).statusCode).toBe(200)
    const refused = await applyVersion('payroll', 2)
    expect(refused.statusCode).toBe(409)
    expect(refused.body).toContain('host_taken')
    const gone = await app.inject({ method: 'DELETE', url: '/sites/payroll-dev', headers: W })
    expect(gone.statusCode, gone.body).toBeLessThan(300)
    const res = await applyVersion('payroll', 2)
    expect(res.statusCode, res.body).toBe(200)
    expect(cluster.applied.at(-1)!.spec.hosts).toEqual([HOST, A])
  })

  it('a site applied on an alias host re-applies the enclosing site with its prefix left out there', async () => {
    await apply(site('payroll', HOST, [A]))
    cluster.applied = []
    await apply(payrollSite({ name: 'cab', address: { host: A, pathPrefix: '/cab' }, groups: { platform: {}, orgGrantable: {} }, routes: { items: [], catchAll: { gate: 'web', access: { kind: 'signed-in' } } } }))
    expect(cluster.applied.map((c) => c.metadata.name)).toEqual(['payroll', 'cab'])
    const payroll = cluster.applied[0]
    const matching = (url: string) => payroll.spec.gates.filter((g) => oathkeeperRegex(g.match.url).test(url)).map((g) => g.name)
    expect(matching(`https://${A}/cab/x`)).toEqual([])
    expect(matching(`https://${HOST}/cab/x`)).not.toEqual([])
  })

  describe('a site nested under a root site of its host', () => {
    const cab = (pathPrefix: string, aliases?: string[]) => payrollSite({
      name: 'cab', address: { host: HOST, pathPrefix, ...(aliases ? { aliases } : {}) }, groups: { platform: {}, orgGrantable: {} },
      routes: { items: [], catchAll: { gate: 'web', access: { kind: 'signed-in' } } },
    })
    const portalServes = (url: string) =>
      cluster.applied.filter((c) => c.metadata.name === 'portal').at(-1)!.spec.gates.some((g) => oathkeeperRegex(g.match.url).test(url))
    const applyNext = async (s: Site, version: number) => {
      expect((await save(s)).statusCode).toBe(200)
      const res = await applyVersion(s.name, version)
      expect(res.statusCode, res.body).toBe(200)
    }

    it('adding then dropping an alias leaves its prefix out of the root site on the host', async () => {
      await apply(site('portal', HOST))
      await apply(cab('/cab'))
      expect(portalServes(`https://${HOST}/cab/x`)).toBe(false)
      await applyNext(cab('/cab', [A]), 2)
      expect(portalServes(`https://${HOST}/cab/x`)).toBe(false)
      await applyNext(cab('/cab'), 3)
      expect(portalServes(`https://${HOST}/cab/x`)).toBe(false)
      expect(portalServes(`https://${HOST}/other`)).toBe(true)
    })

    it('a prefix move on the host gives the old prefix back and leaves the new one out', async () => {
      await apply(site('portal', HOST))
      await apply(cab('/cab'))
      await applyNext(cab('/cab2'), 2)
      expect(portalServes(`https://${HOST}/cab2/x`)).toBe(false)
      expect(portalServes(`https://${HOST}/cab/x`)).toBe(true)
    })
  })

  it('dropping an alias gives its prefix back to the site enclosing it on that host', async () => {
    const cab = (aliases?: string[]) => payrollSite({
      name: 'cab', address: { host: HOST, pathPrefix: '/cab', ...(aliases ? { aliases } : {}) }, groups: { platform: {}, orgGrantable: {} },
      routes: { items: [], catchAll: { gate: 'web', access: { kind: 'signed-in' } } },
    })
    await apply(site('shell', A))
    await apply(cab([A]))
    const shellCr = () => cluster.applied.filter((c) => c.metadata.name === 'shell').at(-1)!
    const serves = (url: string) => shellCr().spec.gates.some((g) => oathkeeperRegex(g.match.url).test(url))
    expect(serves(`https://${A}/cab/x`)).toBe(false)
    expect((await save(cab())).statusCode).toBe(200)
    const res = await applyVersion('cab', 2)
    expect(res.statusCode, res.body).toBe(200)
    expect(serves(`https://${A}/cab/x`)).toBe(true)
  })

  it('the login page finds the site on an alias, once applied', async () => {
    await save(site('payroll', HOST, [A]))
    await expect(publicLoginByHost(A)).rejects.toMatchObject({ statusCode: 404 })
    expect((await applyVersion('payroll', 1)).statusCode).toBe(200)
    expect((await publicLoginByHost(A)).name).toBe('payroll')
    expect((await publicLoginByHost(HOST)).name).toBe('payroll')
  })

  it('the access page takes a URL on an alias as on the site', async () => {
    await apply(site('payroll', HOST, [A]))
    const ask = (url: string) => accessReason('payroll', url, 'ory_kratos_session=abc').catch((e: { code?: string }) => e.code)
    expect(await ask(`https://${A}/x`)).not.toBe('invalid_url')
    expect(await ask('https://other.dev.example.com/x')).toBe('invalid_url')
  })

  it('a zone holding an alias of a saved site is not deleted', async () => {
    await save(site('payroll', HOST, [A]))
    const res = await app.inject({ method: 'DELETE', url: '/sites/zones/authdev', headers: W })
    expect(res.statusCode).toBe(409)
  })
})
