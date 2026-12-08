import { describe, expect, it, vi } from 'vitest'

// The auth and console hosts' aliases are platform hosts: never a site origin, so the console and the
// login UI see the administrator under every name they answer on.

const s = vi.hoisted(() => ({
  env: {
    AUTH_DOMAIN: 'auth.authdev.dev.example.com', APP_DOMAIN: 'kuma.authdev.dev.example.com',
    AUTH_DOMAIN_ALIASES: ['auth.dev.example.com'], APP_DOMAIN_ALIASES: ['kuma.dev.example.com'],
  } as Record<string, unknown>,
}))

vi.mock('../../config/env.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../config/env.js')>()
  return { ...real, env: new Proxy(real.env, { get: (t, k) => (k in s.env ? s.env[k as string] : t[k as keyof typeof t]) }) }
})
vi.mock('../../config/index.js', async () => ({ env: (await import('../../config/env.js')).env }))
vi.mock('../../sites/config.js', () => ({ sitesConfig: () => ({ SITES_RESERVED_HOSTS: [] }) }))
vi.mock('../../sites/repository.js', () => ({ sitesRepository: { list: async () => [], version: async () => null } }))

import { platformHosts, siteOriginHost } from '../../impersonation/site-origins.js'

describe('impersonation/site-origins: domain aliases', () => {
  it('counts the aliases among the platform hosts', () => {
    const hosts = platformHosts()
    for (const h of ['auth.authdev.dev.example.com', 'kuma.authdev.dev.example.com', 'auth.dev.example.com', 'kuma.dev.example.com']) expect(hosts.has(h), h).toBe(true)
  })

  it('never takes an alias for a site origin', async () => {
    expect(await siteOriginHost('https://auth.dev.example.com')).toBeNull()
    expect(await siteOriginHost('https://kuma.dev.example.com')).toBeNull()
  })
})
