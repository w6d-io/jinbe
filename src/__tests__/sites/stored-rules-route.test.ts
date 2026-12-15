import { beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  rules: [] as unknown[],
  spec: { mutators: { header: { enabled: true, config: { headers: { 'x-user-groups': '{{ print .Subject }}' } } } }, authorizers: {} } as unknown,
  fail: false,
  source: 'oathkeeper-config' as string,
  env: { STORED_RULES_GUARD: true, STORED_RULES_GUARD_SKIP_HOSTS: [] as string[] },
}))

vi.mock('../../services/redis-client.service.js', () => ({ getRedisClient: () => ({}) }))
vi.mock('../../services/redis-rbac.repository.js', () => ({
  redisRbacRepository: { getAccessRules: vi.fn(async () => h.rules), setAccessRules: vi.fn() },
}))
vi.mock('../../gateway/service.js', () => ({
  handlerDefaultsWithSource: vi.fn(async () => {
    if (h.fail) throw new Error('kube down')
    return { source: h.source, spec: h.source === 'env' ? { mutators: { header: { enabled: true } }, authorizers: {} } : h.spec }
  }),
}))
vi.mock('../../config/env.js', async (orig) => {
  const real = (await orig()) as { env: Record<string, unknown> }
  return { ...real, env: new Proxy(real.env, { get: (t, k) => (k in h.env ? h.env[k as keyof typeof h.env] : t[k as string]) }) }
})

import Fastify from 'fastify'
import { oathkeeperRoutes, resetStoredRulesGuard, storedRulesGuard } from '../../routes/oathkeeper.routes.js'
import { redisRbacRepository } from '../../services/redis-rbac.repository.js'

const rule = {
  id: 'subjects',
  match: { url: 'https://app.example.com/api/v1/subjects/<(.*)>', methods: ['GET'] },
  authorizer: { handler: 'allow', config: null },
  mutators: [{ handler: 'header', config: null }],
}

async function get() {
  const app = Fastify({ logger: false })
  await app.register(oathkeeperRoutes, { prefix: '/api/oathkeeper' })
  return app.inject({ method: 'GET', url: '/api/oathkeeper/rules' })
}

async function served(): Promise<Array<{ mutators: Array<{ config: { headers: Record<string, string> } | null }> }>> {
  const res = await get()
  expect(res.statusCode).toBe(200)
  return res.json()
}

const SPEC = h.spec

describe('GET /api/oathkeeper/rules with the stored rules guard', () => {
  beforeEach(() => {
    resetStoredRulesGuard()
    h.rules = [JSON.parse(JSON.stringify(rule))]
    h.fail = false
    h.env.STORED_RULES_GUARD = true
    h.env.STORED_RULES_GUARD_SKIP_HOSTS = []
    h.spec = SPEC
    h.source = 'oathkeeper-config'
  })

  it('serves the stored rules with the decided headers blanked and never writes Redis', async () => {
    const [r] = await served()
    expect(r.mutators[0].config!.headers).toEqual({
      'x-org-id': '', 'x-org-roles': '', 'x-user-organizations': '', 'x-user-roles': '', 'x-user-permissions': '',
      'x-person-uuid': '', 'x-applicant-uuid': '', 'x-tenant-id': '',
    })
    expect(redisRbacRepository.setAccessRules).not.toHaveBeenCalled()
    expect(h.rules).toEqual([rule])
  })

  it('serves them exactly as stored when the guard is off', async () => {
    h.env.STORED_RULES_GUARD = false
    expect(await served()).toEqual([rule])
  })

  it('skips the configured hosts', async () => {
    h.env.STORED_RULES_GUARD_SKIP_HOSTS = ['app.example.com']
    expect(await served()).toEqual([rule])
  })

  it('leaves the identity names the global header mutator templates (GKE dev/qualif) to it', async () => {
    const tpl = '{{ if .Extra.identity }}{{ with index .Extra.identity.traits "person_uuid" }}{{ . }}{{ end }}{{ end }}'
    h.spec = { mutators: { header: { enabled: true, config: { headers: { 'x-person-uuid': tpl, 'x-applicant-uuid': tpl, 'x-tenant-id': tpl } } } }, authorizers: {} }
    const [r] = await served()
    const names = Object.keys(r.mutators[0].config!.headers)
    expect(names).not.toContain('x-person-uuid')
    expect(names).not.toContain('x-applicant-uuid')
    expect(names).not.toContain('x-tenant-id')
    expect(names).toContain('x-org-id')
  })

  it('guards only the decided names when the gateway spec comes from the process settings', async () => {
    h.source = 'env'
    const [r] = await served()
    expect(r.mutators[0].config!.headers).toEqual({ 'x-org-id': '', 'x-org-roles': '', 'x-user-organizations': '', 'x-user-roles': '', 'x-user-permissions': '' })
  })

  it('leaves a name the global template sets under another case to it', async () => {
    h.spec = { mutators: { header: { enabled: true, config: { headers: { 'X-Tenant-Id': '{{ print .Extra.identity.organization_id }}', 'X-Person-UUID': '{{ print .Subject }}' } } } }, authorizers: {} }
    const [r] = await served()
    const names = Object.keys(r.mutators[0].config!.headers).map((k) => k.toLowerCase())
    expect(names).not.toContain('x-tenant-id')
    expect(names).not.toContain('x-person-uuid')
    expect(names).toContain('x-applicant-uuid')
  })

  it('serves the stored rules when the guard is off, even with the gateway config unreadable', async () => {
    h.env.STORED_RULES_GUARD = false
    h.fail = true
    expect(await served()).toEqual([rule])
  })

  it('answers 503 and serves nothing when the gateway config was never read', async () => {
    h.fail = true
    const res = await get()
    expect(res.statusCode).toBe(503)
    expect(res.body).not.toContain('subjects')
  })

  it('keeps the last gateway config it read when a later read fails', async () => {
    await served()
    h.fail = true
    const guard = await storedRulesGuard({ warn: () => {} } as never, Date.now() + 120_000)
    expect(guard).not.toBeNull()
    expect(guard!.templated).toContain('x-user-groups')
  })
})
