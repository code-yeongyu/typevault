import { allowsEntry, type ScopeChain } from '../access/scope'
import { type Access, type EntryValue, toValue } from '../access/types'
import { appendAudit } from '../audit/log'
import { randomToken } from '../core/crypto'
import { unseal } from '../core/crypto'
import { TypeVaultError } from '../core/errors'
import { type EntryName, type Field, fieldValue, type Preset, presetShape } from '../core/naming'
import { decodePayload } from '../core/payload'
import type { Vault } from '../core/vault'
import { parseTotpSeed } from '../otp/totp'
import { type PromptServer, startPromptServer } from '../prompt'
import { MIN_REDACTED_LENGTH } from '../redact'
import type { GrantRecord } from './grants'

const TTL_MS = 10 * 60_000
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'

export type PromptOptions = { readonly port?: number; readonly publicUrl?: string }
/** The requesting grant: its scope, a scoped access that stores and audits, and a liveness check. */
export type RequestSession = {
  readonly chain: ScopeChain
  readonly grant: GrantRecord
  readonly access: Access
  readonly isLive: () => boolean
}

export type RequestInput = {
  readonly name: EntryName
  readonly preset?: Preset | undefined
  readonly tier?: string | undefined
  readonly reason: string
  /** Hand the value to the requesting grant once instead of storing it. */
  readonly ephemeral?: boolean | undefined
}

/** How a request settled: stored as an entry, or (ephemeral) held for one `take`. */
export type RequestOutcome = { readonly stored: EntryName } | { readonly ready: EntryName }

export const matchCode = (): string =>
  [...crypto.getRandomValues(new Uint8Array(6))].map((byte) => CODE_ALPHABET[byte % CODE_ALPHABET.length]).join('')

type Pending = { readonly owner: string; readonly outcome: Promise<RequestOutcome> }
/** `taking`: a take is recording the delivery, so no other take may claim the value meanwhile. */
type Delivery = { readonly owner: string; readonly value: EntryValue; taking: boolean }

/**
 * Refuses an ephemeral value the command could not take as asked, before the human is told it was accepted: a value
 * with a NUL byte the env can't carry, fields the
 * requested preset doesn't have (`request` checked only its fields' variables), no value for the field it can't do
 * without, a value too short (or empty) for the command's redacted output to hide, or a TOTP seed that yields no code.
 * Optional fields left out are fine.
 */
function checkEphemeral(fields: Readonly<Record<string, Field>>, preset: Preset | undefined): void {
  const shape = presetShape(preset)
  for (const [name, field] of Object.entries(fields)) {
    const expected = Object.hasOwn(shape.fields, name) ? shape.fields[name] : undefined
    if (field.type !== expected) throw new TypeVaultError('invalid', `${name} is not a field this request asked for`)
    if (field.type === 'totp') parseTotpSeed(field.value)
    // What `run` puts in the env verbatim: a secret's or a text's value, an OAuth field's access token.
    if (field.type !== 'secret' && field.type !== 'text' && field.type !== 'oauth') continue
    // An environment variable can't carry a NUL byte: the command would get a cut-off value.
    if (fieldValue(field).includes('\0')) {
      throw new TypeVaultError('invalid', `${name} contains a NUL byte, which no environment variable can carry`)
    }
    // Text is public, so only the others must be long enough to hide.
    if (field.type === 'text') continue
    if (Array.from(fieldValue(field)).length < MIN_REDACTED_LENGTH) {
      throw new TypeVaultError(
        'invalid',
        `${name} needs at least ${MIN_REDACTED_LENGTH} characters, so output can hide it`,
      )
    }
  }
  if (!Object.hasOwn(fields, shape.input)) throw new TypeVaultError('invalid', `the submission has no ${shape.input}`)
}

/**
 * Secret prompts: a human fills a one-time page, the browser encrypts, the daemon signs and stores. An ephemeral
 * request is never stored: the daemon holds the value in memory until its grant takes it once.
 */
export class PromptRequests {
  readonly #vault: Vault
  readonly #options: PromptOptions
  readonly #pending = new Map<string, Pending>()
  readonly #deliveries = new Map<string, Delivery>()
  /** Set when stopping, so a submission still being decrypted then can't put a value back after the map is cleared. */
  #stopped = false
  #server: Promise<PromptServer> | undefined

  constructor(vault: Vault, options: PromptOptions) {
    this.#vault = vault
    this.#options = options
  }

  #prompt(): Promise<PromptServer> {
    this.#server ??= startPromptServer(this.#options).catch((error: unknown) => {
      this.#server = undefined
      throw error
    })
    return this.#server
  }

  async open(
    session: RequestSession,
    input: RequestInput,
  ): Promise<{ id: string; url: string; code: string; expiresAt: number }> {
    const { chain, grant } = session
    const state = this.#vault.state
    const tier = input.tier ?? grant.tiers[0]
    const meta = tier === undefined ? undefined : state.tiers[tier]
    if (tier === undefined || meta === undefined || !allowsEntry(chain, state, tier, input.name)) {
      throw new TypeVaultError('denied', `this grant cannot store ${input.name} in tier "${tier ?? '?'}"`)
    }
    // An ephemeral value never takes the name over, so whatever the name holds now doesn't matter.
    if (input.ephemeral !== true) {
      const existing = await this.#vault.find(input.name)
      if (existing !== undefined && !allowsEntry(chain, state, existing.envelope.tier, input.name)) {
        throw new TypeVaultError('denied', `the name ${input.name} is not available to this grant`)
      }
    }
    const code = matchCode()
    const expiresAt = Date.now() + TTL_MS
    const handle = (await this.#prompt()).open(
      {
        name: input.name,
        ...(input.preset === undefined ? {} : { preset: input.preset }),
        tier,
        reason: input.reason,
        requester: grant.label,
        code,
        recipients: [meta.recipient, state.owner.recipient],
        expiresAt: new Date(expiresAt),
        ...(input.ephemeral === true ? { ephemeral: true, minSecretLength: MIN_REDACTED_LENGTH } : {}),
      },
      { validate: true },
    )
    // Whoever holds the URL can submit, the requesting agent included, so the daemon checks what it got instead
    // of signing it blind: it must be exactly the requested entry, and the grant must still be live.
    const outcome = handle.done.then(async (ciphertext): Promise<RequestOutcome> => {
      try {
        const key = (await this.#vault.keyring.unlock(tier)) ?? this.#vault.keyring.owner
        if (key === undefined) throw new TypeVaultError('denied', `no key here can read tier "${tier}"`)
        const payload = decodePayload(await unseal([key.identity], ciphertext))
        if (payload.name !== input.name || payload.env !== undefined || payload.needsRotation !== undefined) {
          throw new TypeVaultError('tampered', 'the submitted secret does not match the request')
        }
        if (!session.isLive()) throw new TypeVaultError('denied', 'the requesting grant is no longer live')
        if (input.ephemeral === true) {
          // The page asks for this length already; a submission posted around it is refused, not shown in output.
          checkEphemeral(payload.fields, input.preset)
          if (this.#stopped) throw new TypeVaultError('unavailable', 'the daemon stopped, so the value is not kept')
          this.#deliveries.set(handle.id, {
            owner: grant.id,
            value: toValue(tier, handle.id, 0, payload),
            taking: false,
          })
          await handle.accept()
          return { ready: input.name }
        }
        await session.access.set({ name: input.name, fields: payload.fields, tier })
        await appendAudit(
          this.#vault.layout,
          {
            action: 'request.stored',
            mode: 'live',
            grant: grant.id,
            label: grant.label,
            entries: [input.name],
          },
          this.#vault.anchorsFile,
        )
        await handle.accept()
        return { stored: input.name }
      } catch (error) {
        const rejected =
          error instanceof TypeVaultError
            ? error
            : new TypeVaultError('unavailable', 'the submitted secret could not be stored')
        try {
          await appendAudit(
            this.#vault.layout,
            {
              action: 'request.rejected',
              mode: 'live',
              grant: grant.id,
              label: grant.label,
              entries: [input.name],
            },
            this.#vault.anchorsFile,
          )
        } finally {
          await handle.reject(rejected)
        }
        throw error
      }
    })
    // Forget the request a while after it settles, whether or not anyone waits for it.
    // An ephemeral value nobody took goes with it.
    const forget = (): void => {
      setTimeout(() => {
        this.#pending.delete(handle.id)
        this.#deliveries.delete(handle.id)
      }, TTL_MS).unref()
    }
    outcome.then(forget, forget)
    // Keep a rejected prompt (expired, cancelled) from surfacing as an unhandled rejection before anyone waits.
    outcome.then(undefined, (error: unknown) => {
      if (!(error instanceof TypeVaultError)) console.error('typevault daemon: storing a prompted secret failed', error)
    })
    this.#pending.set(handle.id, { owner: grant.id, outcome })
    await appendAudit(
      this.#vault.layout,
      {
        action: 'request.open',
        mode: 'live',
        grant: grant.id,
        label: grant.label,
        entries: [input.name],
        tiers: [tier],
        reason: input.reason,
        ...(input.ephemeral === true ? { ephemeral: true } : {}),
      },
      this.#vault.anchorsFile,
    )
    return { id: handle.id, url: handle.url, code, expiresAt }
  }

  async wait(grantId: string, id: string): Promise<RequestOutcome> {
    const pending = this.#pending.get(id)
    if (pending === undefined || pending.owner !== grantId) throw new TypeVaultError('not_found', 'no such request')
    return pending.outcome
  }

  /**
   * Hands an ephemeral request's value to its grant, once, recording the delivery first as every read does. Waiting
   * only says it is ready: a waiter that timed out while the daemon still answered it would otherwise use up the value
   * on a reply nobody reads.
   */
  async take(grant: GrantRecord, id: string): Promise<EntryValue> {
    const delivery = this.#deliveries.get(id)
    if (delivery === undefined || delivery.owner !== grant.id) {
      throw new TypeVaultError(
        'not_found',
        'no value to take: the request is unknown, unfinished, expired or already taken',
      )
    }
    // `conflict` tells the caller the value is still here and a later take may get it; nothing else does.
    if (delivery.taking) throw new TypeVaultError('conflict', 'another call is taking this value: take it again')
    delivery.taking = true
    try {
      await appendAudit(
        this.#vault.layout,
        {
          action: 'request.delivered',
          mode: 'live',
          grant: grant.id,
          label: grant.label,
          entries: [delivery.value.name],
        },
        this.#vault.anchorsFile,
      )
    } catch (error) {
      // As for any read, a value whose delivery can't be recorded isn't handed out: it stays for another take.
      delivery.taking = false
      throw new TypeVaultError('conflict', 'recording the delivery failed; the value is kept: take it again', {
        cause: error,
      })
    }
    this.#deliveries.delete(id)
    return delivery.value
  }

  async stop(): Promise<void> {
    this.#stopped = true
    this.#deliveries.clear()
    // A failed startup has no listener to stop, including one still settling when shutdown begins.
    await this.#server?.then(
      (server) => server.stop(),
      () => undefined,
    )
  }
}

export const requestToken = (): string => randomToken(16)
