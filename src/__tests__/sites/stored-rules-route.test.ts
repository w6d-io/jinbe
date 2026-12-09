import { beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  rules: [] as unknown[],
  spec: { mutators: { header: { enabled: true, config: { headers: { 'x-user-groups': '{{ print .Subject }}' } } } }, authorizers: {} } as unknown,
  fail: false,
  env: { STORED_RULES_GUARD: true, STORED_RULES_GUARD_SKIP_HOSTS: [] as string[] },
}))

vi.mock('../../services/redis-client.service.js', () => ({ getRedisClient: () => ({}) }))
vi.mock('../../services/redis-rbac.repository.js', () => ({
  redisRbacRepository: { getAccessRules: vi.fn(async () => h.rules), setAccessRules: vi.fn() },
}))
vi.mock('../../gateway/service.js', () => ({
  handlerDefaults: vi.fn(async () => {
    if (h.fail) throw new Error('kube down')
    return h.spec
  }),
}))
vi.mock('../../config/env.js', async (orig) => {
  const real = (await orig()) as { env: Record<string, unknown> }
  return { ...real, env: new Proxy(real.env, { get: (t, k) => (k in h.env ? h.env[k as keyof typeof h.env] : t[k as string]) }) }
})

import Fastify from 'fastify'
import { oathkeeperRoutes, resetStoredRulesGuard } from '../../routes/oathkeeper.routes.js'
import { redisRbacRepository } from '../../services/redis-rbac.repository.js'

const rule = {
  id: 'subjects',
  match: { url: 'https://app.example.com/api/v1/subjects/<(.*)>', methods: ['GET'] },
  authorizer: { handler: 'allow', config: null },
  mutators: [{ handler: 'header', config: null }],
}

async function served(): Promise<Array<{ mutators: Array<{ config: { headers: Record<string, string> } | null }> }>> {
  const app = Fastify({ logger: false })
  await app.register(oathkeeperRoutes, { prefix: '/api/oathkeeper' })
  const res = await app.inject({ method: 'GET', url: '/api/oathkeeper/rules' })
  expect(res.statusCode).toBe(200)
  return res.json()
}

describe('GET /api/oathkeeper/rules with the stored rules guard', () => {
  beforeEach(() => {
    resetStoredRulesGuard()
    h.rules = [JSON.parse(JSON.stringify(rule))]
    h.fail = false
    h.env.STORED_RULES_GUARD = true
    h.env.STORED_RULES_GUARD_SKIP_HOSTS = []
  })

  it('serves the stored rules with the decided headers blanked and never writes Redis', async () => {
    const [r] = await served()
    expect(r.mutators[0].config!.headers).toEqual({ 'x-org-id': '', 'x-org-roles': '', 'x-user-organizations': '', 'x-user-roles': '', 'x-user-permissions': '' })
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

  it('still blanks every guarded name when the gateway config cannot be read', async () => {
    h.fail = true
    const [r] = await served()
    expect(Object.keys(r.mutators[0].config!.headers)).toHaveLength(5)
  })
})
