import { existsSync } from 'node:fs'
import { join } from 'node:path'

import { z } from 'zod'

import { randomToken, verifySignature } from '../core/crypto'
import { TypeVaultError } from '../core/errors'
import { atomicWrite } from '../core/fsx'
import { readJsonFile } from '../core/json-file'
import type { Layout } from '../core/layout'
import { type PresenceCheck, presenceReason, presenceRequest } from '../core/presence'
import type { ResolvedGrant } from './grants'
import { SESSION_CEILING } from './grants'
import { ownerWindowMessage } from './owner-window'

/** The header a client names itself in when it reads under presence: its own claim, shown in the prompt. */
export const ASKER_HEADER = 'x-typevault-asker'

const CHALLENGE_TTL_MS = 5 * 60_000
const PresenceFile = z.object({ v: z.literal(1), on: z.boolean() })

export const presenceFile = (layout: Layout): string => join(layout.root, 'presence.json')

/**
 * Presence per direct read. While it is on, a value read through the unlocked session, or a grant derived from it,
 * needs the owner's presence; grants issued on an admin socket read as before. The mode is kept in the vault's private
 * state, so it outlives the daemon. Turning it on needs nothing; turning it off needs the owner's proof, a challenge
 * signed with their key, so a process of the same user can't turn it off.
 */
export class Presence {
  readonly #file: string
  readonly #check: PresenceCheck
  readonly #challenges = new Map<string, number>()
  #on: boolean

  constructor(file: string, check: PresenceCheck) {
    this.#file = file
    this.#check = check
    // A state file that doesn't parse fails closed: the owner turned the mode on at some point.
    this.#on = existsSync(file) ? readOn(file) : false
  }

  get on(): boolean {
    return this.#on
  }

  challenge(): string {
    const now = Date.now()
    for (const [nonce, exp] of this.#challenges) if (exp <= now) this.#challenges.delete(nonce)
    const nonce = randomToken(16)
    this.#challenges.set(nonce, now + CHALLENGE_TTL_MS)
    return nonce
  }

  /** `signPublic` are the keys whose signature counts as the owner's proof: the member's and the vault owner's. */
  set(
    on: boolean,
    proof: { readonly nonce: string; readonly signature: string } | undefined,
    signPublic: readonly string[],
  ): void {
    if (!on && this.#on) {
      if (proof === undefined) {
        throw new TypeVaultError('locked', 'turning presence off needs your password or Touch ID')
      }
      // Each challenge works once, so a captured proof can't turn the mode off again later.
      const exp = this.#challenges.get(proof.nonce)
      this.#challenges.delete(proof.nonce)
      const message = ownerWindowMessage(proof.nonce)
      const signed = signPublic.some((key) => verifySignature(key, message, proof.signature))
      if (exp === undefined || exp <= Date.now() || !signed) {
        throw new TypeVaultError('denied', 'that proof does not allow turning presence off')
      }
    }
    atomicWrite(this.#file, `${JSON.stringify({ v: 1, on })}\n`, 0o600)
    this.#on = on
  }

  /** Before a value goes out under `grant`: asks for presence when the mode is on and the grant roots in the session. */
  async confirm(grant: ResolvedGrant, request: Request, what: string): Promise<void> {
    if (!this.#on || grant.record.ceiling !== SESSION_CEILING) return
    const asker = askerFrom(request)
    try {
      await this.#check(presenceReason(asker, what))
    } catch (error) {
      if (!(error instanceof TypeVaultError)) throw error
      throw new TypeVaultError(
        'locked',
        `presence is on for direct reads and was not given (${error.message}): ${presenceRequest(asker, what)}; read through a grant instead`,
        { cause: error },
      )
    }
  }
}

function readOn(file: string): boolean {
  try {
    return readJsonFile(file, PresenceFile).on
  } catch (error) {
    if (error instanceof TypeVaultError) return true
    throw error
  }
}

function askerFrom(request: Request): string | undefined {
  const header = request.headers.get(ASKER_HEADER)
  if (header === null) return undefined
  try {
    return decodeURIComponent(header)
  } catch (error) {
    if (error instanceof URIError) return undefined
    throw error
  }
}
