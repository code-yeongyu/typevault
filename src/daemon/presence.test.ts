import { afterEach, beforeEach, describe, expect, it } from 'bun:test'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, parse } from 'node:path'

import { z } from 'zod'

import { createAdmin } from '../admin'
import { Admin } from '../core/admin'
import { decodeSecretKey, type SecretKey, sign } from '../core/crypto'
import { signerOf } from '../core/entries'
import { TypeVaultError } from '../core/errors'
import { createIdentity } from '../core/identity'
import { founderOf, initGlobalVault } from '../core/init'
import { globalLayout, type Layout } from '../core/layout'
import { parseEntryName } from '../core/naming'
import { refusePresence } from '../core/presence'
import { Vault } from '../core/vault'
import { callDaemon } from './client'
import { type RunningDaemon, startDaemon } from './daemon'
import { LiveAccess } from './live-access'
import { ownerWindowMessage } from './owner-window'
import { presenceFile } from './presence'

const SHORT_TMP = process.platform === 'win32' ? join(parse(tmpdir()).root, 'tmp') : '/tmp'
mkdirSync(SHORT_TMP, { recursive: true })

const n = parseEntryName
const State = z.object({ on: z.boolean() })
const Nonce = z.object({ nonce: z.string() })
const Token = z.object({ token: z.string() })

let base: string
let env: Record<string, string>
let layout: Layout
let owner: SecretKey
let daemon: RunningDaemon
let asked: string[]
let answer: () => Promise<void>

const fakePresence = async (reason: string): Promise<void> => {
  asked.push(reason)
  await answer()
}
const start = (presence = fakePresence) =>
  startDaemon({ layout, env, keys: [owner], session: { ttlMs: 60_000 }, presence })
const sessionAccess = (asker?: string) =>
  new LiveAccess(
    layout.agentSocket,
    readFileSync(layout.sessionFile, 'utf8').trim(),
    asker === undefined ? undefined : async () => asker,
  )
const setPresence = (body: Record<string, unknown>, socket = 'default') =>
  callDaemon(layout.adminSocket(socket), '/v1/presence', body, State)
const presenceState = () => callDaemon(layout.adminSocket('default'), '/v1/presence/state', {}, State)
const ownerProof = async (key: SecretKey = owner) => {
  const { nonce } = await callDaemon(layout.adminSocket('default'), '/v1/presence/challenge', {}, Nonce)
  return { nonce, signature: sign(key.signSecret, ownerWindowMessage(nonce)) }
}
const failure = async (promise: Promise<unknown>): Promise<TypeVaultError> => {
  const error: unknown = await promise.then(
    () => undefined,
    (thrown: unknown) => thrown,
  )
  if (!(error instanceof TypeVaultError)) throw new Error(`expected a TypeVaultError, got ${String(error)}`)
  return error
}

beforeEach(async () => {
  base = mkdtempSync(join(SHORT_TMP, 'tvp-'))
  env = { TYPEVAULT_DIR: join(base, 'vault'), XDG_CONFIG_HOME: base }
  layout = globalLayout(env)
  owner = (await initGlobalVault(founderOf((await createIdentity('owner', 'machine')).identity), env)).owner
  const vault = await Vault.open(layout, [owner], {})
  const admin = new Admin(vault)
  await admin.addTier('member')
  await admin.setCeiling('bot', 'member')
  for (const [name, value] of [
    ['github/bot', 'fake-bot-value'],
    ['openai', 'fake-openai-value'],
  ] as const) {
    await vault.put(
      { name: n(name), fields: { key: { type: 'secret' as const, value } }, tier: 'member' },
      signerOf(owner),
    )
  }
  asked = []
  answer = async () => undefined
  daemon = await start()
})

afterEach(async () => {
  try {
    await daemon.stop()
  } finally {
    rmSync(base, { recursive: true, force: true })
  }
})

describe('presence per direct read', () => {
  it('is off by default: a session read asks nothing', async () => {
    expect(await presenceState()).toEqual({ on: false })
    expect((await sessionAccess().get(n('openai'))).fields['key']?.value).toBe('fake-openai-value')
    expect(asked).toEqual([])
  })

  it('asks once per session read while on, naming who asks and what', async () => {
    expect(await setPresence({ on: true })).toEqual({ on: true })
    expect(await presenceState()).toEqual({ on: true })

    const value = await sessionAccess('your Dori (dori:ada)').get(n('openai'))

    expect(value.fields['key']?.value).toBe('fake-openai-value')
    expect(asked).toEqual(['let your Dori (dori:ada) read openai'])
  })

  it('answers locked, naming the asker, when presence is not given', async () => {
    await setPresence({ on: true })
    answer = async () => {
      throw new TypeVaultError('locked', 'no presence sensor here')
    }

    const error = await failure(sessionAccess('your Dori (dori:ada)').get(n('openai')))

    expect(error.code).toBe('locked')
    expect(error.message).toContain('your Dori (dori:ada) wants to read openai')
    expect(error.message).not.toContain('fake-openai-value')
  })

  it('gates bulk reads, read-back values and grants derived from the session', async () => {
    await setPresence({ on: true })
    answer = async () => {
      throw new TypeVaultError('locked', 'refused')
    }
    const session = sessionAccess()
    const derived = await session.call('/v1/derive', { label: 'agent' }, Token)

    const codes = []
    codes.push((await failure(session.values([]))).code)
    codes.push((await failure(session.readValues())).code)
    codes.push((await failure(new LiveAccess(layout.agentSocket, derived.token).get(n('openai')))).code)

    expect(codes).toEqual(['locked', 'locked', 'locked'])
    expect(asked).toEqual([
      'let a program running as you read every entry it reaches',
      'let a program running as you read the values it read before',
      'let a program running as you read openai',
    ])
  })

  it('keeps a grant issued on an admin socket reading with no prompt', async () => {
    await setPresence({ on: true })
    answer = async () => {
      throw new TypeVaultError('locked', 'refused')
    }
    const { token } = await callDaemon(
      layout.adminSocket('bot'),
      '/v1/grant',
      { tiers: ['member'], only: ['openai'], label: 'dori:ada' },
      Token,
    )

    const value = await new LiveAccess(layout.agentSocket, token).get(n('openai'))

    expect(value.fields['key']?.value).toBe('fake-openai-value')
    expect(asked).toEqual([])
  })

  it('turns off only with a fresh owner proof', async () => {
    await setPresence({ on: true })
    expect((await failure(setPresence({ on: false }))).code).toBe('locked')
    const stranger = (await createIdentity('stranger', 'machine')).identity
    if (stranger.kind !== 'machine') throw new Error('expected a machine identity')
    const forged = await ownerProof(decodeSecretKey(stranger.key))
    expect((await failure(setPresence({ on: false, proof: forged }))).code).toBe('denied')

    const proof = await ownerProof()
    expect(await setPresence({ on: false, proof })).toEqual({ on: false })
    await setPresence({ on: true })
    expect((await failure(setPresence({ on: false, proof }))).code).toBe('denied')
    expect(await presenceState()).toEqual({ on: true })
  })

  it('is set on the owner socket only', async () => {
    expect((await failure(setPresence({ on: true }, 'bot'))).code).toBe('denied')
    expect(await presenceState()).toEqual({ on: false })
  })

  it('outlives the daemon, and refuses session reads where there is no sensor', async () => {
    await setPresence({ on: true })
    await daemon.stop()
    daemon = await start(refusePresence)

    expect(await presenceState()).toEqual({ on: true })
    const error = await failure(sessionAccess().get(n('openai')))
    expect(error.code).toBe('locked')
    expect(error.message).toContain('no presence sensor here')
  })

  it('fails closed on a state file that does not parse', async () => {
    await daemon.stop()
    writeFileSync(presenceFile(layout), 'not json')
    daemon = await start()

    expect(await presenceState()).toEqual({ on: true })
  })
})

describe('createAdmin().presence', () => {
  it('turns the mode on and reads it back; off without anyone to ask is refused', async () => {
    const admin = createAdmin({ env })

    expect(await admin.presence({ on: true })).toBe(true)
    expect(await admin.presenceState()).toBe(true)
    await failure(admin.presence({ on: false }))
    expect(await admin.presenceState()).toBe(true)
  })
})
