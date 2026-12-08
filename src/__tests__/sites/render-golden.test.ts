import { describe, it, expect } from 'vitest'
import { payrollSite, platform } from './fixtures.js'
import { render, type Platform, type RenderContext } from '../../sites/render.js'
import type { Site } from '../../sites/schemas.js'

// What render() makes of these sites is pinned in __golden__/render.json: the Site CR with its spec
// hash, every rule id and body, the route map and the checks. A change to the renderer that moves any
// of it shows up here as a diff, so a release that should not touch live Sites can prove it does not
// (the sync rewrites a Site CR, and the operator its Rules, as soon as a single byte changes).

const HOST = 'payroll.dev.example.com'
const base = payrollSite()

const rich: Platform = {
  ...platform,
  accessUrl: 'https://login.dev.example.com/access',
  roleHeaders: true,
  decisionUrl: 'http://oathkeeper-proxy.auth.svc.cluster.local:4456/decision',
  authorizerHeaders: { remote_json: ['X-User-Groups'] },
  templatedHeaders: ['X-User-Email'],
  upstreamPath: true,
  impersonation: { cookie: 'impersonation', checkUrl: 'http://jinbe.auth.svc.cluster.local:8080/api/impersonation/check' },
}

const underPrefix = (prefix: string): Partial<Site> => ({
  address: { host: HOST, pathPrefix: prefix },
  routes: { items: base.routes.items.map((r) => ({ ...r, path: `${prefix}${r.path}` })), catchAll: base.routes.catchAll },
})

const withDeny: Partial<Site> = {
  routes: {
    items: [...base.routes.items, { id: 'admin', methods: ['GET', 'POST'], path: '/admin/:any*', gate: 'web', access: { kind: 'deny' }, source: 'manual' }],
    catchAll: base.routes.catchAll,
  },
}

const withExpert: Partial<Site> = {
  gates: base.gates.map((g) => (g.id === 'public' ? { ...g, expert: { matchUrl: `<https?>://${HOST}/<health>` } } : g)),
}

const PINNED: Array<[string, Site, Platform, RenderContext]> = [
  ['payroll', payrollSite(), platform, {}],
  ['rich platform', payrollSite(), rich, {}],
  ['path prefix', payrollSite(underPrefix('/payroll')), platform, {}],
  ['nested sites', payrollSite(), platform, { nested: ['/cab', '/cab/api/pricing'] }],
  ['session zone', payrollSite(), { ...platform, sessionZones: ['dev.example.com'] }, {}],
  ['vanity, per-site certificate', payrollSite({ exposure: { mode: 'vanity' } }), { ...platform, zones: [{ suffix: 'dev.example.com', wildcardTls: false }] }, {}],
  ['vanity, wildcard certificate', payrollSite({ exposure: { mode: 'vanity' } }), platform, {}],
  ['deny route', payrollSite(withDeny), platform, {}],
  ['expert match url', payrollSite(withExpert), platform, {}],
  ['paused', payrollSite({ state: 'paused' }), platform, {}],
  ['outside the zones', payrollSite({ address: { host: 'payroll.elsewhere.test' } }), platform, {}],
  ['too deep', payrollSite({ address: { host: `a.${HOST}` } }), platform, {}],
  [
    'upstream path',
    payrollSite({ upstream: { service: 'payroll', namespace: 'payroll', port: 8443, scheme: 'https', preserveHost: true, stripPath: '/api', path: '/v1' } }),
    rich,
    {},
  ],
]

const renderPinned = (cases: typeof PINNED) =>
  `${JSON.stringify(Object.fromEntries(cases.map(([label, site, p, ctx]) => [label, render(site, p, ctx)])), null, 2)}\n`

describe('render, pinned output', () => {
  it('renders the pinned sites byte for byte as recorded', async () => {
    await expect(renderPinned(PINNED)).toMatchFileSnapshot('./__golden__/render.json')
  })

  it('renders them the same with an empty alias list', async () => {
    const empty = PINNED.map(([label, site, p, ctx]): (typeof PINNED)[number] => [label, { ...site, address: { ...site.address, aliases: [] } }, p, { ...ctx, nestedByAlias: {} }])
    await expect(renderPinned(empty)).toMatchFileSnapshot('./__golden__/render.json')
  })
})
