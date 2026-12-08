import { describe, it, expect } from 'vitest'
import { oathkeeperRegex } from '../sites/fixtures.js'
import { buildBuiltInRules } from '../../bootstrap/build-rules.js'
import { canonicalHash } from '../../bootstrap/hash.js'
import { envSchema } from '../../config/env.js'
import type { OathkeeperRule } from '../../bootstrap/types.js'

// AUTH_DOMAIN_ALIASES / APP_DOMAIN_ALIASES: the platform's auth and console hosts answer under more
// names than the canonical one (a rename served under both names for a while). The built-in rules of
// those hosts match every name; without an alias they are exactly what they were.

const URLS = {
  kratosPublic: 'http://kratos-public:80',
  kratosAdmin: 'http://kratos-admin:80',
  loginUi: 'http://kratos-login-ui:80',
  adminUi: 'http://admin-ui:80',
  jinbeInternal: 'http://jinbe:8080',
}

const AUTH = 'auth.authdev.dev.example.com'
const APP = 'kuma.authdev.dev.example.com'
const AUTH_ALIAS = 'auth.dev.example.com'
const APP_ALIAS = 'kuma.dev.example.com'

const FULL = {
  urls: URLS,
  signInGate: true,
  impersonation: true,
  mcp: { publicUrl: 'https://mcp.authdev.dev.example.com/mcp', upstream: 'http://auth-mcp:3100' },
  mcpOAuthIssuer: 'https://hydra.authdev.dev.example.com/',
  sessionZones: ['authdev.dev.example.com', 'dev.example.com'],
}

const withAliases = (authAliases: string[], appAliases: string[]) =>
  buildBuiltInRules({ ...FULL, domains: { auth: AUTH, app: APP, api: APP, authAliases, appAliases } })

const matching = (rules: OathkeeperRule[], method: string, url: string) =>
  rules.filter((r) => r.match.methods.includes(method) && oathkeeperRegex(r.match.url).test(url)).map((r) => r.id)

// One request each rule of the two hosts serves: [rule id, method, path].
const AUTH_REQUESTS: Array<[string, string, string]> = [
  ['selfservice-root', 'GET', '/'],
  ['selfservice-ui', 'GET', '/login'],
  ['kratos-public', 'GET', '/self-service/login/browser'],
  ['selfservice-gate', 'POST', '/self-service/login'],
  ['selfservice-kratos-post', 'POST', '/self-service/methods/oidc/callback/google'],
  ['impersonation-whoami', 'GET', '/sessions/whoami'],
]
const APP_REQUESTS: Array<[string, string, string]> = [
  ['kuma-api-preflight', 'OPTIONS', '/api/organizations'],
  ['kuma-api', 'GET', '/api/organizations'],
  ['kuma-settings', 'GET', '/settings'],
  ['kuma-app', 'GET', '/'],
  ['kuma-app', 'GET', '/assets/index.js'],
]

describe('bootstrap/build-rules: domain aliases', () => {
  it('without an alias, the rules are exactly the ones built without the fields', () => {
    const before = buildBuiltInRules({ ...FULL, domains: { auth: AUTH, app: APP, api: APP } })
    expect(withAliases([], [])).toEqual(before)
    // Same built-ins hash (bootstrap/index.ts): no rule rewrite on the next start.
    expect(canonicalHash(withAliases([], []))).toBe(canonicalHash(before))
    expect(canonicalHash(withAliases([AUTH_ALIAS], []))).not.toBe(canonicalHash(before))
    // An alias that is the canonical name itself (any case) adds nothing.
    expect(withAliases([AUTH.toUpperCase()], [APP])).toEqual(before)
    // The canonical host stays a literal, as before aliases existed.
    expect(before.find((r) => r.id === 'selfservice-root')!.match.url).toBe(`http<(s?)>://${AUTH}/`)
    expect(before.find((r) => r.id === 'kuma-api')!.match.url).toBe(`http<(s?)>://${APP}/api/<.*>`)
  })

  it('each auth and console rule serves the canonical host and every alias, nothing else', () => {
    const rules = withAliases([AUTH_ALIAS], [APP_ALIAS])
    for (const [id, method, path] of AUTH_REQUESTS) {
      for (const host of [AUTH, AUTH_ALIAS]) expect(matching(rules, method, `https://${host}${path}`), `${method} ${host}${path}`).toEqual([id])
      for (const host of ['authxdev.example.com', 'auth.dev.example.com.evil.io', 'xauth.dev.example.com']) {
        expect(matching(rules, method, `https://${host}${path}`).filter((x) => x === id), `${method} ${host}${path}`).toEqual([])
      }
    }
    for (const [id, method, path] of APP_REQUESTS) {
      for (const host of [APP, APP_ALIAS]) expect(matching(rules, method, `https://${host}${path}`), `${method} ${host}${path}`).toEqual([id])
      for (const host of ['kumaxdev.example.com', 'kuma.dev.example.com.evil.io']) {
        expect(matching(rules, method, `https://${host}${path}`).filter((x) => x === id), `${method} ${host}${path}`).toEqual([])
      }
    }
  })

  it('kratos-session leaves the aliases to their own rules (two matching rules are a 500)', () => {
    const rules = withAliases([AUTH_ALIAS], [APP_ALIAS])
    // The alias is one label under a session zone, like a site host: only impersonation-whoami answers.
    expect(matching(rules, 'GET', `https://${AUTH_ALIAS}/sessions/whoami`)).toEqual(['impersonation-whoami'])
    expect(matching(rules, 'GET', `https://${AUTH_ALIAS}/self-service/logout/browser`)).toEqual(['kratos-public'])
    // The console host answers no session path, under either name.
    expect(matching(rules, 'GET', `https://${APP}/sessions/whoami`)).toEqual([])
    expect(matching(rules, 'GET', `https://${APP_ALIAS}/sessions/whoami`)).toEqual([])
    // A site host in the same zone keeps the session check.
    expect(matching(rules, 'GET', 'https://payroll.dev.example.com/sessions/whoami')).toEqual(['kratos-session'])
  })

  it('several aliases, mixed case and spaces, all served', () => {
    const rules = withAliases([' Auth.Dev.Example.com ', 'login.example.org'], [])
    for (const host of [AUTH, 'auth.dev.example.com', 'login.example.org']) {
      expect(matching(rules, 'GET', `https://${host}/login`), host).toEqual(['selfservice-ui'])
    }
    expect(matching(rules, 'GET', 'https://kuma.dev.example.com/')).toEqual([])
  })
})

describe('env: AUTH_DOMAIN_ALIASES / APP_DOMAIN_ALIASES', () => {
  const auth = () => envSchema.shape.AUTH_DOMAIN_ALIASES
  const app = () => envSchema.shape.APP_DOMAIN_ALIASES

  it('defaults to no alias', () => {
    expect(auth().parse(undefined)).toEqual([])
    expect(app().parse(undefined)).toEqual([])
    expect(auth().parse('')).toEqual([])
  })

  it('reads a comma list, lowercased, deduplicated', () => {
    expect(auth().parse('Auth.Dev.Example.com, auth.dev.example.com,,login.example.org')).toEqual(['auth.dev.example.com', 'login.example.org'])
    expect(app().parse('kuma.dev.example.com')).toEqual(['kuma.dev.example.com'])
  })

  it('refuses what is not a host name', () => {
    for (const bad of ['https://auth.dev.example.com', 'auth.dev.example.com/x', 'auth dev', '*.dev.example.com']) {
      expect(auth().safeParse(bad).success, bad).toBe(false)
      expect(app().safeParse(bad).success, bad).toBe(false)
    }
  })
})
