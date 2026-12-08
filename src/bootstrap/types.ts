import type { OathkeeperRule, RouteRule } from '../services/redis-rbac.repository.js'

export interface BootstrapLogger {
  info(obj: unknown, msg?: string): void
  info(msg: string): void
  warn(obj: unknown, msg?: string): void
  warn(msg: string): void
  error(obj: unknown, msg?: string): void
  error(msg: string): void
  debug(obj: unknown, msg?: string): void
  debug(msg: string): void
}

export interface BootstrapDomains {
  auth: string
  app: string
  api: string
  /** More names of the auth host (AUTH_DOMAIN_ALIASES): its built-in rules match each of them too. */
  authAliases?: readonly string[]
  /** More names of the console host (APP_DOMAIN_ALIASES): its built-in rules match each of them too. */
  appAliases?: readonly string[]
}

export interface BootstrapUrls {
  kratosPublic: string
  kratosAdmin: string
  loginUi: string
  adminUi: string
  jinbeInternal: string
}

/** The MCP server (auth-mcp): its public endpoint (MCP_PUBLIC_URL) and in-cluster address (MCP_UPSTREAM_URL). */
export interface BootstrapMcp {
  publicUrl: string
  upstream: string
}

export interface BootstrapAdmin {
  email: string
  password: string
  name: string
}

export interface BootstrapConfig {
  domains: BootstrapDomains
  urls: BootstrapUrls
  /** Self-service submits go through jinbe's sign-in gate (SIGN_IN_GATE_ENABLED). */
  signInGate?: boolean
  /** The auth domain's GET /sessions/whoami goes through jinbe (IMPERSONATION_ENABLED): rule `impersonation-whoami`. */
  impersonation?: boolean
  /** Route auth-mcp's host through Oathkeeper (rule `mcp`). */
  mcp?: BootstrapMcp | null
  /** Site hosts that answer the session check on their own origin (SITES_SESSION_ZONES): rule `kratos-session`. */
  sessionZones?: readonly string[]
  /** Browser sign-in for MCP clients: Hydra's issuer (MCP_OAUTH_ISSUER) — rule `mcp-oauth-as` on its host. */
  mcpOAuthIssuer?: string | null
  admin: BootstrapAdmin | null
}

export interface RunBootstrapOptions {
  logger: BootstrapLogger
  config: BootstrapConfig
  /** Image git SHA — recorded in the marker for forensic audit. */
  gitSha: string
  /** Application version (e.g. v0.3.0) — informational, recorded in marker. */
  version: string
  /**
   * Reset path. When true, clears the existing marker and re-runs full
   * bootstrap. Caller is responsible for enforcing the
   * JINBE_BOOTSTRAP_DANGEROUS_RESET + JINBE_BOOTSTRAP_RESET_CONFIRM guards.
   */
  force?: boolean
  /**
   * The planHash an upgrade from the previous model may apply (the reviewed `--plan`). Without it, an
   * install the previous model wrote is left untouched and the run fails (MigrationNotApprovedError).
   */
  expectPlan?: string | null
  /** Where the mandatory pre-apply snapshot goes (and S3 when backup is configured). */
  snapshotDir?: string
  /** The snapshot dir is declared a persistent volume (JINBE_SNAPSHOT_DIR_DURABLE). */
  snapshotDirDurable?: boolean
  /** `--allow-ephemeral-snapshot`: the only override of the durable-snapshot rule. */
  allowEphemeralSnapshot?: boolean
  /**
   * First init and the S3 backup (BACKUP_RESTORE_ON_FIRST_INIT): `auto` (default) restores latest.json
   * when backup is on and keeps the seeded model when it is missing or fails; `false` never restores;
   * `true` must restore — no backup, no latest.json or a failed import fails the run (RestoreRequiredError).
   */
  restoreOnFirstInit?: RestoreOnFirstInit
}

export type RestoreOnFirstInit = 'auto' | 'true' | 'false'

export type { OathkeeperRule, RouteRule }
