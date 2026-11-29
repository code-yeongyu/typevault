import { z } from 'zod'

import { machineKeys } from './access/keys'
import { adminCall, type Env, unlockHuman } from './cli/context'
import { passwords } from './cli/password'
import { sign } from './core/crypto'
import { readIdentity } from './core/identity'
import { ownerWindowMessage } from './daemon/owner-window'
import { PresenceStateSchema } from './daemon/protocol'

export const IssuedSchema = z.object({ token: z.string() })
export const GrantInfoSchema = z.object({
  id: z.string(),
  label: z.string(),
  tiers: z.array(z.string()),
  only: z.array(z.string()),
  exp: z.string(),
})
const RevokedSchema = z.object({ revoked: z.array(z.string()) })

export type GrantInfo = z.infer<typeof GrantInfoSchema>

export type GrantRequest = {
  readonly tiers: readonly string[]
  /** Names or globs the grant is narrowed to. Empty means everything in `tiers`. */
  readonly only?: readonly string[]
  /** e.g. `30m`, `1h`. Defaults to `1h`. */
  readonly ttl?: string
  /** Who this is for, e.g. `session:abc`. Shows up in the audit trail. */
  readonly label?: string
  /** An offline bundle: no daemon needed to read, no revocation. */
  readonly sealed?: boolean
}

export type AdminOptions = {
  /** The global vault's directory. Defaults to `TYPEVAULT_DIR`; without one the vault is chosen like the CLI's. */
  readonly dir?: string
  /** Use the global vault instead of the project's, like the CLI's `-g`. Defaults to `TYPEVAULT_GLOBAL`. */
  readonly global?: boolean
  /** Which admin socket to use (`admin-<ceiling>.sock`). Defaults to `TYPEVAULT_CEILING`, else `default`. */
  readonly ceiling?: string
  /** The vault's private state (trust pin, audit, run). Defaults to `TYPEVAULT_STATE_DIR`, else this user's config. */
  readonly stateDir?: string
  /** Where the daemon's sockets live, for a `stateDir` too deep for one. Defaults to `TYPEVAULT_RUN_DIR`. */
  readonly runDir?: string
  /** Where the defaults above are read from. Defaults to `process.env`. */
  readonly env?: Env
}

export type AdminClient = {
  /** Issues a grant within this socket's ceiling and returns its token. */
  grant(request: GrantRequest): Promise<string>
  /** The grants this socket may see: all of them on an uncapped socket, its own otherwise. */
  list(): Promise<readonly GrantInfo[]>
  /** Revokes by id or label, along with grants derived from them. Returns the revoked ids. */
  revoke(target: { readonly id: string } | { readonly label: string }): Promise<readonly string[]>
  /**
   * Presence per direct read: while on, a value read through the unlocked session (not through a grant) needs a
   * Touch ID touch on macOS and is refused with `locked` elsewhere. On needs nothing; off needs the owner's password or
   * Touch ID at a terminal (or a machine member's own key), so it fails with `locked` where no one can be asked.
   * Owner socket only. Returns the mode now in force.
   */
  presence(setting: { readonly on: boolean }): Promise<boolean>
  /** Whether presence per direct read is on. */
  presenceState(): Promise<boolean>
}

/** Grant management over an admin socket, the same calls `typevault grant` makes. Starts the daemon if needed. */
export function createAdmin(options: AdminOptions = {}): AdminClient {
  const env: Env = {
    ...(options.env ?? process.env),
    ...(options.dir === undefined ? {} : { TYPEVAULT_DIR: options.dir }),
    ...(options.global === undefined ? {} : { TYPEVAULT_GLOBAL: options.global ? '1' : '' }),
    ...(options.ceiling === undefined ? {} : { TYPEVAULT_CEILING: options.ceiling }),
    ...(options.stateDir === undefined ? {} : { TYPEVAULT_STATE_DIR: options.stateDir }),
    ...(options.runDir === undefined ? {} : { TYPEVAULT_RUN_DIR: options.runDir }),
  }
  return {
    grant: async (request) => (await adminCall(env, '/v1/grant', request, IssuedSchema)).token,
    list: () => adminCall(env, '/v1/grants', {}, z.array(GrantInfoSchema)),
    revoke: async (target) => (await adminCall(env, '/v1/revoke', target, RevokedSchema)).revoked,
    presence: async ({ on }) => {
      const proof = on ? undefined : await presenceProof(env)
      const body = { on, ...(proof === undefined ? {} : { proof }) }
      return (await adminCall(env, '/v1/presence', body, PresenceStateSchema)).on
    },
    presenceState: async () => (await adminCall(env, '/v1/presence/state', {}, PresenceStateSchema)).on,
  }
}

const NonceSchema = z.object({ nonce: z.string() })

/** The owner's proof for turning presence off: the daemon's challenge signed with the member key an unlock opens. */
async function presenceProof(env: Env): Promise<{ readonly nonce: string; readonly signature: string }> {
  const { nonce } = await adminCall(env, '/v1/presence/challenge', {}, NonceSchema)
  const [machine] = machineKeys(env)
  const key = machine ?? (await unlockHuman(env, readIdentity(env), passwords(), 'turn off presence for direct reads'))
  return { nonce, signature: sign(key.signSecret, ownerWindowMessage(nonce)) }
}
