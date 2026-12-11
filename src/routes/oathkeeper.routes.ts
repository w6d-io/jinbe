import type { FastifyInstance, FastifyBaseLogger } from 'fastify'
import { redisRbacRepository } from '../services/redis-rbac.repository.js'
import { rulesGenerated, ruleCompileErrors } from '../telemetry/metrics.js'
import { mirrorRulesServed } from '../home/runtime.js'
import { open } from '../policy/route-access.js'
import { env } from '../config/env.js'
import { handlerDefaultsWithSource } from '../gateway/service.js'
import { gatewayIdentity } from '../sites/identity-headers.js'
import { STORED_RULE_DECIDED_HEADERS, guardStoredRules, type StoredRulesGuard } from '../sites/stored-rules-guard.js'

const GUARD_TTL_MS = 60_000
let guardCache: { at: number; value: Pick<StoredRulesGuard, 'templated' | 'forwarded' | 'names'> } | null = null

/**
 * The gateway config the guard reads (global header templates, authorizer forward lists), re-read
 * once a minute: the endpoint is polled every few seconds. When it cannot be read, the last value
 * stands; with none yet, null: the route answers 503 and rules-sync keeps the rules it has. Blanking
 * every guarded name instead would drop headers the global mutator templates (x-tenant-id in prod).
 * A spec built from the process settings (no cluster, or no live Oathkeeper config) says nothing about
 * templates: only the names no platform templates are guarded then.
 */
export async function storedRulesGuard(log: FastifyBaseLogger, now = Date.now()): Promise<StoredRulesGuard | null> {
  if (!guardCache || now - guardCache.at > GUARD_TTL_MS) {
    try {
      const { source, spec } = await handlerDefaultsWithSource()
      const gw = gatewayIdentity(spec)
      guardCache = {
        at: now,
        value: source === 'env' ? { templated: [], forwarded: gw.forwarded, names: STORED_RULE_DECIDED_HEADERS } : { templated: gw.headers, forwarded: gw.forwarded },
      }
    } catch (err) {
      log.warn({ err }, 'stored rules guard: gateway config unreadable, keeping the last one')
      if (!guardCache) return null
    }
  }
  return { ...guardCache!.value, skipHosts: env.STORED_RULES_GUARD_SKIP_HOSTS }
}

/** For tests. */
export function resetStoredRulesGuard(): void {
  guardCache = null
}

/**
 * Oathkeeper Rules endpoint — polled by Oathkeeper
 *
 * GET /api/oathkeeper/rules → JSON array of access rules
 * Oathkeeper config: access_rules.repositories = ["http://jinbe:8080/api/oathkeeper/rules"]
 * Public — no auth required (internal cluster only)
 */
export async function oathkeeperRoutes(fastify: FastifyInstance) {
  fastify.get('/rules', {
    ...open('machine'),
    schema: {
      description: 'Get Oathkeeper access rules. Polled by Oathkeeper.',
      tags: ['oathkeeper'],
      // No response schema — Oathkeeper rules have dynamic structure
      // Fastify's default serialization strips unknown properties with strict schemas
    },
  }, async (request, reply) => {
    const stored = await redisRbacRepository.getAccessRules()
    let rules = stored
    if (env.STORED_RULES_GUARD) {
      const guard = await storedRulesGuard(request.log)
      if (!guard) return reply.code(503).send({ error: 'gateway config unreadable, rules not served' })
      rules = guardStoredRules(stored, guard)
    }
    recordRuleSet(rules as Array<{ id?: string; match?: { url?: string } }>, request.log)
    return reply.send(rules)
  })
}

/**
 * The ids of rules whose match URL would not compile under Oathkeeper's regexp strategy. Oathkeeper
 * refuses the WHOLE rule set when one rule fails, so a single `<**>` (glob syntax) takes every site
 * behind the gateway down. JavaScript's RegExp stands in for Go's RE2 here: close enough to catch
 * that class of mistake, not a proof of the reverse.
 */
export function uncompilableRules(rules: Array<{ id?: string; match?: { url?: string } }>): string[] {
  const bad: string[] = []
  for (const rule of rules) {
    for (const [, inner] of (rule.match?.url ?? '').matchAll(/<([^<>]*)>/g)) {
      try {
        new RegExp(`^${inner}$`)
      } catch {
        bad.push(rule.id ?? '?')
        break
      }
    }
  }
  return bad
}

let lastBad = ''

function recordRuleSet(rules: Array<{ id?: string; match?: { url?: string } }>, log: FastifyBaseLogger) {
  const bad = uncompilableRules(rules)
  rulesGenerated.set(rules.length)
  ruleCompileErrors.set(bad.length)
  mirrorRulesServed(rules.length, bad.length)
  // Polled every few seconds: say it when the set of broken rules changes, not on every poll.
  const key = bad.join(',')
  if (key !== lastBad) {
    lastBad = key
    if (bad.length > 0) log.warn({ rules: bad }, 'access rules that will not compile under the regexp strategy')
  }
}
