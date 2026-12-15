import { describe, expect, it } from 'vitest'
import { PLATFORM_IDENTITY_HEADERS, guardedMutators } from '../../sites/identity-headers.js'

// A header-mutator gate on a platform whose global header mutator does not template every platform
// identity name (prod: no x-person-uuid, no x-applicant-uuid): the client's copy must not pass.

const PROD_TEMPLATED = ['x-User-Email', 'x-User-Id', 'x-client-id', 'x-email', 'x-id', 'x-tenant-id', 'x-token-scope', 'x-type', 'x-user-email', 'x-user-groups', 'x-user-id']
const GKE_TEMPLATED = [...PROD_TEMPLATED, 'x-person-uuid', 'x-applicant-uuid']
const names = [...PLATFORM_IDENTITY_HEADERS]
const remote = { handler: 'remote_json', config: { forward_response_headers_to_upstream: ['X-User-Groups'] } }
const headerGate = (headers: Record<string, string> = { 'x-app': 'a' }) => ({ mutators: [{ handler: 'hydrator', config: {} }, { handler: 'header', config: { headers } }] })

const headersOf = (out: ReturnType<typeof guardedMutators>) => (out.find((m) => m.handler === 'header')!.config as { headers: Record<string, string> }).headers

describe('header-mutator gates and the platform identity names', () => {
  it('blank x-person-uuid and x-applicant-uuid where the global template does not set them (prod)', () => {
    const h = headersOf(guardedMutators(headerGate(), remote, names, {}, PROD_TEMPLATED))
    expect(h['x-person-uuid']).toBe('')
    expect(h['x-applicant-uuid']).toBe('')
  })

  it('leave every name the global template sets to it (prod: x-tenant-id, x-user-id …)', () => {
    const h = headersOf(guardedMutators(headerGate(), remote, names, {}, PROD_TEMPLATED))
    for (const n of PROD_TEMPLATED) expect(Object.keys(h).map((k) => k.toLowerCase())).not.toContain(n.toLowerCase())
  })

  it('change nothing on a platform that templates them (GKE dev/qualif)', () => {
    const h = headersOf(guardedMutators(headerGate(), remote, names, {}, GKE_TEMPLATED))
    expect(h).not.toHaveProperty('x-person-uuid')
    expect(h).not.toHaveProperty('x-applicant-uuid')
    expect(h).not.toHaveProperty('x-tenant-id')
  })

  it('keep the value a gate sets itself', () => {
    const own = '{{ print .Extra.identity.traits.person_uuid }}'
    const h = headersOf(guardedMutators(headerGate({ 'X-Person-UUID': own }), remote, [...names, 'X-Person-UUID'], {}, PROD_TEMPLATED))
    expect(h['X-Person-UUID']).toBe(own)
    expect(h).not.toHaveProperty('x-person-uuid')
  })

  it('keep a name its decision forwards', () => {
    const fwd = { handler: 'remote_json', config: { forward_response_headers_to_upstream: ['X-Person-UUID'] } }
    const h = headersOf(guardedMutators(headerGate(), fwd, names, {}, PROD_TEMPLATED))
    expect(h).not.toHaveProperty('x-person-uuid')
    expect(h['x-applicant-uuid']).toBe('')
  })

  it('blank only the decided names when the global template is unknown', () => {
    const h = headersOf(guardedMutators(headerGate(), remote, names, {}, undefined))
    expect(h).not.toHaveProperty('x-person-uuid')
    expect(h).not.toHaveProperty('x-user-id')
    expect(h['x-org-id']).toBe('')
  })
})
