import { z } from 'zod'

import { EntrySummarySchema, EntryValueSchema, toEntryValue, toSummaryValue } from '../access/schemas'
import type { Access, EntrySummary, EntryValue, SetInput } from '../access/types'
import type { EntryName } from '../core/naming'
import { callDaemon } from './client'

const Ok = z.object({ ok: z.literal(true) })
const Staged = z.object({ upload: z.string() })
/** Keeps each staged chunk, once base64-encoded, well under the daemon's 1 MiB request limit. */
const IMPORT_CHUNK_BYTES = 512 * 1024

/** Access through a live grant: every call goes to the daemon, which checks, audits and decrypts. */
export class LiveAccess implements Access {
  readonly #socket: string
  readonly #token: string
  readonly #asker: (() => Promise<string | undefined>) | undefined

  /** `asker` names this client to the owner when a value read needs their presence; asked only for value reads. */
  constructor(socket: string, token: string, asker?: () => Promise<string | undefined>) {
    this.#socket = socket
    this.#token = token
    this.#asker = asker
  }

  call<T>(path: string, body: unknown, schema: z.ZodType<T>, timeoutMs?: number): Promise<T> {
    return callDaemon(this.#socket, path, body, schema, {
      token: this.#token,
      ...(timeoutMs === undefined ? {} : { timeoutMs }),
    })
  }

  async #read<T>(path: string, body: unknown, schema: z.ZodType<T>): Promise<T> {
    const asker = await this.#asker?.()
    return callDaemon(this.#socket, path, body, schema, {
      token: this.#token,
      ...(asker === undefined ? {} : { asker }),
    })
  }

  async list(): Promise<readonly EntrySummary[]> {
    return (await this.call('/v1/list', {}, z.array(EntrySummarySchema))).map(toSummaryValue)
  }

  async unreadableEntries(): Promise<number> {
    return (await this.call('/v1/unreadable', {}, z.object({ count: z.number().int() }))).count
  }

  async get(name: EntryName, reason?: string): Promise<EntryValue> {
    return toEntryValue(await this.#read('/v1/get', { name, reason }, EntryValueSchema))
  }

  async values(only: readonly string[], reason?: string): Promise<readonly EntryValue[]> {
    return (await this.#read('/v1/values', { only, reason }, z.array(EntryValueSchema))).map(toEntryValue)
  }

  async set(input: SetInput): Promise<EntrySummary> {
    return toSummaryValue(await this.call('/v1/set', input, EntrySummarySchema))
  }

  /** Stages the serialized inputs in chunks, so no entry has to fit in one request, then writes them in one transaction. */
  async importEntries(inputs: readonly SetInput[], tier: string): Promise<readonly EntrySummary[]> {
    const serialized = Buffer.from(JSON.stringify(inputs))
    let upload: string | undefined
    for (let at = 0; at < serialized.byteLength; at += IMPORT_CHUNK_BYTES) {
      const chunk = serialized.subarray(at, at + IMPORT_CHUNK_BYTES).toString('base64')
      upload = (await this.call('/v1/import/stage', { ...(upload === undefined ? {} : { upload }), chunk }, Staged))
        .upload
    }
    return (await this.call('/v1/import', { upload, tier }, z.array(EntrySummarySchema))).map(toSummaryValue)
  }

  async remove(name: EntryName, tier?: string): Promise<void> {
    await this.call('/v1/remove', { name, ...(tier === undefined ? {} : { tier }) }, Ok)
  }

  async move(from: EntryName, to: EntryName): Promise<void> {
    await this.call('/v1/move', { from, to }, Ok)
  }

  async ownTiers(): Promise<readonly string[]> {
    return (await this.call('/v1/whoami', {}, z.object({ ownTiers: z.array(z.string()) }))).ownTiers
  }

  async readValues(): Promise<readonly string[]> {
    return this.#read('/v1/read-values', {}, z.array(z.string()))
  }
}
