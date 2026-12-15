import { describe, expect, it } from 'vitest'
import { STORED_RULE_GUARDED_HEADERS, guardStoredRule, guardStoredRules, matchHost, type StoredRulesGuard } from '../../sites/stored-rules-guard.js'

const none: StoredRulesGuard = { templated: [], forwarded: {}, skipHosts: [] }
const ALL_BLANK = Object.fromEntries(STORED_RULE_GUARDED_HEADERS.map((n) => [n, '']))

/** A legacy stored rule: session, allow, hydrator then the global header mutator (config null). */
const legacy = (over: Record<string, unknown> = {}) => ({
  id: 'subjects',
  match: { url: 'https://app.example.com/api/v1/subjects/<(.*)>', methods: ['GET'] },
  upstream: { url: 'http://document-manager.apps/api/v1', strip_path: '/api/v1/subjects' },
  authenticators: [{ handler: 'cookie_session', config: null }],
  authorizer: { handler: 'allow', config: null },
  mutators: [{ handler: 'hydrator', config: null }, { handler: 'header', config: null }],
  ...over,
})

describe('stored rules guard', () => {
  it('blanks every guarded header on a header rule that sets none of them', () => {
    const out = guardStoredRule(legacy(), none)
    expect(out.mutators).toEqual([{ handler: 'hydrator', config: null }, { handler: 'header', config: { headers: ALL_BLANK } }])
    expect({ ...out, mutators: undefined }).toEqual({ ...legacy(), mutators: undefined })
  })

  it('keeps the rule\'s own headers and its own value for a guarded name', () => {
    const rule = legacy({ mutators: [{ handler: 'header', config: { headers: { 'X-Org-Id': '{{ print .Extra.org }}', 'x-app': 'a' } } }] })
    const headers = (guardStoredRule(rule, none).mutators[0].config as { headers: Record<string, string> }).headers
    expect(headers['X-Org-Id']).toBe('{{ print .Extra.org }}')
    expect(headers['x-org-id']).toBeUndefined()
    expect(headers['x-app']).toBe('a')
    expect(headers['x-org-roles']).toBe('')
  })

  it('blanks the person, applicant and tenant headers where nothing sets them', () => {
    const headers = (guardStoredRule(legacy(), none).mutators[1].config as { headers: Record<string, string> }).headers
    expect(headers).toMatchObject({ 'x-person-uuid': '', 'x-applicant-uuid': '', 'x-tenant-id': '' })
  })

  it('keeps a person or tenant header the rule itself sets', () => {
    const own = { 'X-Person-UUID': '{{ print .Extra.identity.traits.person_uuid }}', 'x-tenant-id': '{{ print .Extra.identity.organization_id }}' }
    const rule = legacy({ mutators: [{ handler: 'header', config: { headers: own } }] })
    const headers = (guardStoredRule(rule, none).mutators[0].config as { headers: Record<string, string> }).headers
    expect(headers['X-Person-UUID']).toBe(own['X-Person-UUID'])
    expect(headers['x-person-uuid']).toBeUndefined()
    expect(headers['x-tenant-id']).toBe(own['x-tenant-id'])
    expect(headers['x-applicant-uuid']).toBe('')
  })

  it('does not blank a name a later header mutator of the rule sets', () => {
    const rule = legacy({ mutators: [{ handler: 'header', config: null }, { handler: 'header', config: { headers: { 'X-Person-UUID': 'v' } } }] })
    const out = guardStoredRule(rule, none)
    const first = (out.mutators[0].config as { headers: Record<string, string> }).headers
    expect(first).not.toHaveProperty('x-person-uuid')
    expect(first['x-applicant-uuid']).toBe('')
    expect(out.mutators[1]).toEqual(rule.mutators[1])
  })

  it('guards only the names it is given', () => {
    const headers = (guardStoredRule(legacy(), { ...none, names: ['x-org-id'] }).mutators[1].config as { headers: Record<string, string> }).headers
    expect(headers).toEqual({ 'x-org-id': '' })
  })

  it('serves a rule that already blanks them (the Sites-style blanks) unchanged on those names', () => {
    const blanks = { 'x-person-uuid': '', 'x-applicant-uuid': '', 'x-tenant-id': '' }
    const rule = legacy({ mutators: [{ handler: 'header', config: { headers: { ...ALL_BLANK } } }] })
    expect(guardStoredRule(rule, none)).toEqual(rule)
    expect((guardStoredRule(rule, none).mutators[0].config as { headers: Record<string, string> }).headers).toMatchObject(blanks)
  })

  it('leaves to the decision what the rule\'s authorizer forwards', () => {
    const rule = legacy({ authorizer: { handler: 'remote_json', config: { forward_response_headers_to_upstream: ['X-Org-Id', 'X-Org-Roles'] } } })
    const headers = (guardStoredRule(rule, none).mutators[1].config as { headers: Record<string, string> }).headers
    expect(Object.keys(headers).sort()).toEqual(['x-applicant-uuid', 'x-person-uuid', 'x-tenant-id', 'x-user-organizations', 'x-user-permissions', 'x-user-roles'])
  })

  it('uses the gateway forward list when the authorizer has no config of its own', () => {
    const rule = legacy({ authorizer: { handler: 'remote_json', config: null } })
    const headers = (guardStoredRule(rule, { ...none, forwarded: { remote_json: ['X-User-Roles'] } }).mutators[1].config as { headers: Record<string, string> }).headers
    expect(headers['x-user-roles']).toBeUndefined()
    expect(headers['x-org-id']).toBe('')
  })

  it('leaves a globally templated name to the template', () => {
    const headers = (guardStoredRule(legacy(), { ...none, templated: ['X-User-Roles'] }).mutators[1].config as { headers: Record<string, string> }).headers
    expect(headers['x-user-roles']).toBeUndefined()
  })

  it('never touches x-user-groups, x-client-id or Cookie', () => {
    const headers = (guardStoredRule(legacy(), none).mutators[1].config as { headers: Record<string, string> }).headers
    expect(Object.keys(headers).map((k) => k.toLowerCase())).not.toEqual(expect.arrayContaining(['x-user-groups']))
    expect(Object.keys(headers).map((k) => k.toLowerCase())).not.toContain('x-client-id')
    expect(Object.keys(headers).map((k) => k.toLowerCase())).not.toContain('cookie')
  })

  it('returns a noop rule as it is', () => {
    const rule = legacy({ mutators: [{ handler: 'noop', config: null }] })
    expect(guardStoredRule(rule, none)).toBe(rule)
  })

  it('returns a rule of a skipped host as it is', () => {
    const rule = legacy({ match: { url: 'https://api.example.com/<(?!self\\-service)><(.*)>' } })
    expect(guardStoredRule(rule, { ...none, skipHosts: ['api.example.com'] })).toBe(rule)
    expect(guardStoredRule(legacy(), { ...none, skipHosts: ['api.example.com'] })).not.toBe(legacy())
  })

  it('reads the host of plain and regexp match URLs', () => {
    expect(matchHost('https://app.example.com/api/<(.*)>')).toBe('app.example.com')
    expect(matchHost('http<(s?)>://Kuma.Example.com/api/<.*>')).toBe('kuma.example.com')
    expect(matchHost('<https?>://persons.example.com/<(?:public)>')).toBe('persons.example.com')
    expect(matchHost(undefined)).toBe('')
  })

  it('guards only the first header mutator and keeps the order', () => {
    const rule = legacy({ mutators: [{ handler: 'header', config: { headers: { a: '1' } } }, { handler: 'hydrator' }, { handler: 'header', config: { headers: { b: '2' } } }] })
    const out = guardStoredRule(rule, none)
    expect(out.mutators.map((m) => m.handler)).toEqual(['header', 'hydrator', 'header'])
    expect(out.mutators[2]).toEqual({ handler: 'header', config: { headers: { b: '2' } } })
  })

  it('does not mutate the stored rules', () => {
    const rules = [legacy()]
    const copy = JSON.parse(JSON.stringify(rules))
    guardStoredRules(rules, none)
    expect(rules).toEqual(copy)
  })
})
