/**
 * Stored access rules (Redis `rbac:oathkeeper:rules`, served as they are on /api/oathkeeper/rules)
 * predate Sites: nothing blanks the decided headers on them. Oathkeeper forwards every client header
 * it does not overwrite, so `X-Org-Id: <another org>` sent through such a rule reaches the upstream as
 * if the gateway had decided it. Sites blank these names (identity-headers.ts, guardedMutators); this
 * gives stored rules the same guarantee when they are served, without rewriting Redis.
 *
 * The names a policy decision alone may fill (the organization context, the caller's roles and
 * permissions in an app), and the identity names some platforms template from the session and others
 * do not set at all (x-person-uuid, x-applicant-uuid, x-tenant-id): where nothing sets them, a client's
 * copy would reach the upstream. None is blanked where the global header mutator templates it.
 * x-user-groups and x-client-id stay out: a rule key with the same spelling would replace the template.
 */
/** The guarded names no platform templates: blanked even when the global template is unknown. */
export const STORED_RULE_DECIDED_HEADERS = ['x-org-id', 'x-org-roles', 'x-user-organizations', 'x-user-roles', 'x-user-permissions'] as const

export const STORED_RULE_GUARDED_HEADERS = [
  'x-org-id', 'x-org-roles', 'x-user-organizations', 'x-user-roles', 'x-user-permissions',
  'x-person-uuid', 'x-applicant-uuid', 'x-tenant-id',
] as const

export interface StoredRulesGuard {
  /** Header names the gateway's global header mutator fills from a template: left to it. */
  templated: readonly string[]
  /** forward_response_headers_to_upstream of each authorizer in the gateway config, by handler name. */
  forwarded: Record<string, string[]>
  /** Hosts whose rules are served untouched (exact host of the match URL). */
  skipHosts: readonly string[]
  /** The names to guard; STORED_RULE_GUARDED_HEADERS when absent. */
  names?: readonly string[]
}

interface StoredHandler { handler: string; config?: unknown }
interface StoredRule {
  id?: string
  match?: { url?: string }
  authorizer?: StoredHandler
  mutators?: StoredHandler[]
}

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
const lower = (xs: Iterable<string>) => new Set([...xs].map((x) => x.toLowerCase()))
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [])

/** The host part of a match URL (`https://host/…`, `http<(s?)>://host/<…>`), lowercased; '' when unreadable. */
export function matchHost(url: string | undefined): string {
  const m = /:\/\/([^/<>]+)(?:\/|$)/.exec(url ?? '')
  return m ? m[1].toLowerCase() : ''
}

/** What the rule's authorizer sets from its decision: its own list, else the gateway's for that handler. */
function decided(authorizer: StoredHandler | undefined, forwarded: Record<string, string[]>): string[] {
  if (!authorizer) return []
  const own = isObject(authorizer.config) ? (authorizer.config as Record<string, unknown>).forward_response_headers_to_upstream : undefined
  return own !== undefined ? strings(own) : forwarded[authorizer.handler] ?? []
}

/**
 * The rule with every guarded header it, its authorizer and the global template leave unset blanked
 * on its first header mutator. A rule with no header mutator (noop) is returned as it is: turning it
 * into a header rule would start sending the global identity headers to its upstream.
 */
export function guardStoredRule<T extends StoredRule>(rule: T, guard: StoredRulesGuard): T {
  const mutators = rule.mutators ?? []
  const first = mutators.findIndex((m) => m.handler === 'header')
  if (first < 0) return rule
  if (guard.skipHosts.includes(matchHost(rule.match?.url))) return rule
  const m = mutators[first]
  const config = isObject(m.config) ? (m.config as Record<string, unknown>) : {}
  const own = isObject(config.headers) ? (config.headers as Record<string, unknown>) : {}
  const later = mutators.slice(first + 1).filter((x) => x.handler === 'header' && isObject(x.config) && isObject((x.config as Record<string, unknown>).headers))
  const laterNames = later.flatMap((x) => Object.keys((x.config as Record<string, Record<string, unknown>>).headers))
  const taken = new Set([...lower(Object.keys(own)), ...lower(laterNames), ...lower(decided(rule.authorizer, guard.forwarded)), ...lower(guard.templated)])
  const blanks = (guard.names ?? STORED_RULE_GUARDED_HEADERS).filter((n) => !taken.has(n.toLowerCase()))
  if (blanks.length === 0) return rule
  const guarded: StoredHandler = { ...m, config: { ...config, headers: { ...own, ...Object.fromEntries(blanks.map((n) => [n, ''])) } } }
  return { ...rule, mutators: mutators.map((x, i) => (i === first ? guarded : x)) }
}

export function guardStoredRules<T extends StoredRule>(rules: T[], guard: StoredRulesGuard): T[] {
  return rules.map((r) => guardStoredRule(r, guard))
}
