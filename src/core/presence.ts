import { TypeVaultError } from './errors'
import { sealToEnclave, openWithTouchId } from './touch-id'

type Env = Readonly<Record<string, string | undefined>>

/**
 * Asks the owner to be present for one read: resolves when they are, throws `locked` when they aren't or can't be
 * asked. `reason` completes the macOS dialog's "typevault is trying to <reason>."
 */
export type PresenceCheck = (reason: string) => Promise<void>

const SHOWN_LENGTH = 80

/** One line of printable text: control, format and line-separator characters could redraw or fake a prompt. */
export function oneLine(text: string): string {
  const line = text.replaceAll(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, ' ').trim()
  return line.length > SHOWN_LENGTH ? `${line.slice(0, SHOWN_LENGTH - 1)}…` : line
}

/**
 * Who asks, as the asking client says: its own account, never verified by the daemon (its sockets expose no peer
 * credentials). The touch is the guarantee; the name tells the owner whether they started this read.
 */
export const askerShown = (asker: string | undefined): string => {
  const shown = asker === undefined ? '' : oneLine(asker)
  return shown === '' ? 'a program running as you' : shown
}

/** The dialog's reason: "typevault is trying to let your Dori (dori:ada) read github/bot." */
export const presenceReason = (asker: string | undefined, what: string): string =>
  `let ${askerShown(asker)} read ${oneLine(what)}`

/** The same request as a sentence of its own, for errors and logs: "your Dori (dori:ada) wants to read github/bot". */
export const presenceRequest = (asker: string | undefined, what: string): string =>
  `${askerShown(asker)} wants to read ${oneLine(what)}`

const DORI_PROFILE = /\/\.doribot\/profiles\/([a-z0-9][a-z0-9-]{0,62})\/agent\/?$/

/**
 * The asker a client names for itself: a local Dori's engine runs with its agent directory inside the Dori's profile,
 * which names the Dori; otherwise the program that ran this one (see `cli/requester`).
 */
export function askerOf(env: Env, program: string | undefined): string | undefined {
  const dori = DORI_PROFILE.exec(env['OMO_CODING_AGENT_DIR'] ?? '')?.[1]
  if (dori !== undefined) return `your Dori (dori:${dori})`
  return program
}

/** Linux and Windows have no presence sensor typevault can ask: while the mode is on, a direct read is locked. */
export const refusePresence: PresenceCheck = async () => {
  throw new TypeVaultError('locked', 'no presence sensor here')
}

/**
 * macOS: one touch per read through a Secure Enclave key that needs Touch ID for every use. A throwaway secret is
 * sealed to the key and opened, which only a touch allows; the key itself is made once per daemon and never stored.
 * Only a Mac with an enrolled finger proves this path; tests replace the whole check.
 */
export function touchIdPresence(env: Env): PresenceCheck {
  let key: Promise<{ readonly handle: Uint8Array; readonly publicKey: Uint8Array }> | undefined
  return async (reason) => {
    const { createEnclaveKey, hasTouchId } = await import('./secure-enclave')
    if (!hasTouchId()) throw new TypeVaultError('locked', 'this Mac has no Touch ID finger enrolled')
    key ??= Promise.resolve().then(createEnclaveKey)
    const { handle, publicKey } = await key
    const secret = crypto.getRandomValues(new Uint8Array(32))
    try {
      const opened = await openWithTouchId(env, await sealToEnclave(secret, handle, publicKey), reason)
      if (Buffer.compare(Buffer.from(opened), Buffer.from(secret)) !== 0) {
        throw new TypeVaultError('denied', 'Touch ID opened something else than what was sealed')
      }
    } catch (error) {
      if (error instanceof TypeVaultError) throw new TypeVaultError('locked', error.message, { cause: error })
      throw error
    }
  }
}

export const platformPresence = (env: Env, platform: NodeJS.Platform = process.platform): PresenceCheck =>
  platform === 'darwin' ? touchIdPresence(env) : refusePresence
