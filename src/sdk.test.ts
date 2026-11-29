import { afterEach, beforeEach, describe, expect, it } from 'bun:test'
import { mkdtempSync, rmSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, parse } from 'node:path'

import { createClient, parseEntryName } from 'typevault'
import { createAdmin } from 'typevault/admin'
import { createRedactor } from 'typevault/redact'

import { Admin } from './core/admin'
import type { SecretKey } from './core/crypto'
import { signerOf } from './core/entries'
import { createIdentity, writeIdentity } from './core/identity'
import { founderOf, initGlobalVault } from './core/init'
import { globalLayout } from './core/layout'
import { Vault } from './core/vault'
import { type RunningDaemon, startDaemon } from './daemon/daemon'
import { stopDaemon } from './daemon/spawn'

// Unix socket paths are limited to ~104 bytes (108 on Windows), too short under the default temp dir on macOS and
// Windows CI runners.
const SHORT_TMP = process.platform === 'win32' ? join(parse(tmpdir()).root, 'tmp') : '/tmp'
mkdirSync(SHORT_TMP, { recursive: true })

let root: string
let owner: SecretKey
let daemon: RunningDaemon
const n = parseEntryName

type Env = Record<string, string>

/** A global vault owned by a machine identity, the way a CI host or agent box holds its key. */
async function machineVault(env: Env): Promise<SecretKey> {
  const { identity } = await createIdentity('owner', 'machine')
  writeIdentity(env, identity)
  return (await initGlobalVault(founderOf(identity), env)).owner
}

const envIn = (root: string): Env => ({ TYPEVAULT_DIR: join(root, 'vault'), XDG_CONFIG_HOME: root })
const at = (root: string) => ({ dir: join(root, 'vault'), env: { XDG_CONFIG_HOME: root } })

beforeEach(async () => {
  root = mkdtempSync(join(SHORT_TMP, 'tvs-'))
  owner = await machineVault(envIn(root))
  const vault = await Vault.open(globalLayout(envIn(root)), [owner], {})
  const admin = new Admin(vault)
  await admin.addTier('member')
  await admin.addTier('trusted')
  await admin.include('trusted', 'member')
  await vault.put(
    { name: n('openai'), fields: { key: { type: 'secret' as const, value: 'sk-test-openai' } }, tier: 'member' },
    signerOf(owner),
  )
  await vault.put(
    { name: n('stripe'), fields: { key: { type: 'secret' as const, value: 'sk_live_x' } }, tier: 'trusted' },
    signerOf(owner),
  )
  daemon = await startDaemon({ layout: globalLayout(envIn(root)), env: envIn(root), keys: [owner] })
})

afterEach(async () => {
  await daemon.stop()
  rmSync(root, { recursive: true, force: true })
})

describe('sdk', () => {
  it('issues a live grant and reads through it', async () => {
    const admin = createAdmin(at(root))
    const grant = await admin.grant({ tiers: ['member'], label: 'sdk:test' })
    const client = await createClient({ grant, ...at(root) })
    expect((await client.list()).map((entry): string => entry.name)).toEqual(['openai'])
    expect((await client.get(n('openai'))).fields).toEqual({
      key: { type: 'secret' as const, value: 'sk-test-openai' },
    })
    const redactor = createRedactor(await client.readValues())
    expect(redactor.redact('key=sk-test-openai')).toBe('key=[redacted]')
  })

  it('reads a sealed grant without the daemon round trip', async () => {
    const grant = await createAdmin(at(root)).grant({ tiers: ['member'], sealed: true })
    expect(grant.startsWith('tvg1:')).toBe(true)
    const client = await createClient({ grant, ...at(root) })
    expect((await client.get(n('openai'))).fields).toEqual({
      key: { type: 'secret' as const, value: 'sk-test-openai' },
    })
  })

  it('lists and revokes grants by label', async () => {
    const admin = createAdmin(at(root))
    const grant = await admin.grant({ tiers: ['member'], label: 'sdk:revoke' })
    expect((await admin.list()).map((info) => info.label)).toContain('sdk:revoke')
    expect(await admin.revoke({ label: 'sdk:revoke' })).toHaveLength(1)
    const client = await createClient({ grant, ...at(root) })
    await expect(client.list()).rejects.toMatchObject({ code: 'denied' })
  })

  it('reaches the global vault only when global is asked for', async () => {
    // given a global vault in the home directory and no project vault around
    const home = mkdtempSync(join(SHORT_TMP, 'tvx-'))
    const env = { HOME: home, XDG_CONFIG_HOME: join(home, '.config') }
    const key = await machineVault(env)
    const vault = await Vault.open(globalLayout(env), [key], {})
    await new Admin(vault).addTier('member')
    await vault.put(
      { name: n('openai'), fields: { key: { type: 'secret' as const, value: 'sk-global' } }, tier: 'member' },
      signerOf(key),
    )
    // This repo dogfoods its own .typevault/, so leave it for a directory with none.
    const cwd = process.cwd()
    process.chdir(home)

    // then only global: true reads it
    try {
      await expect(createClient({ direct: true, env })).rejects.toMatchObject({ code: 'not_found' })
      const client = await createClient({ direct: true, global: true, env })
      expect((await client.get(n('openai'))).fields).toEqual({ key: { type: 'secret' as const, value: 'sk-global' } })
    } finally {
      process.chdir(cwd)
      rmSync(home, { recursive: true, force: true })
    }
  })

  it('starts the global daemon where its caller looks for it, from an SDK env without HOME', async () => {
    // given a global vault whose private state lives under a HOME that is not the account's
    const home = mkdtempSync(join(SHORT_TMP, 'tvh-'))
    const env = { HOME: home }
    const { identity } = await createIdentity('owner', 'machine')
    if (identity.kind !== 'machine') throw new Error('not a machine identity')
    const { owner: key } = await initGlobalVault(founderOf(identity), env)
    await new Admin(await Vault.open(globalLayout(env), [key], {})).addTier('member')
    const script = join(home, 'list.ts')
    await Bun.write(
      script,
      `import { createAdmin } from ${JSON.stringify(join(import.meta.dir, 'admin.ts'))}
const admin = createAdmin({ dir: ${JSON.stringify(join(home, '.typevault'))}, env: { TYPEVAULT_KEY: ${JSON.stringify(identity.key)} } })
console.log(JSON.stringify(await admin.list()))`,
    )

    try {
      // when a process started with that HOME lists grants with only the machine key, starting the daemon
      const run = Bun.spawn([process.execPath, script], {
        env: { HOME: home, PATH: process.env['PATH'] ?? '' },
        stdout: 'pipe',
        stderr: 'pipe',
      })
      const [code, out, err] = await Promise.all([
        run.exited,
        new Response(run.stdout).text(),
        new Response(run.stderr).text(),
      ])

      // then the daemon it started serves where it looks
      expect({ code, out: out.trim(), err }).toEqual({ code: 0, out: '[]', err: '' })
    } finally {
      await stopDaemon(globalLayout(env)).catch(() => undefined)
      rmSync(home, { recursive: true, force: true })
    }
  }, 20_000)

  it('refuses local keys unless direct mode is asked for', async () => {
    await expect(createClient(at(root))).rejects.toMatchObject({ code: 'denied' })
    const client = await createClient({ ...at(root), direct: true })
    expect((await client.get(n('stripe'))).fields).toEqual({ key: { type: 'secret' as const, value: 'sk_live_x' } })
  })
})

describe('sdk audit by label', () => {
  it('tells apart reads through grants with different labels, values never included', async () => {
    // given two agents, each reading through its own labelled grant
    const admin = createAdmin(at(root))
    const a = await createClient({ grant: await admin.grant({ tiers: ['trusted'], label: 'agent:a' }), ...at(root) })
    const b = await createClient({ grant: await admin.grant({ tiers: ['member'], label: 'agent:b' }), ...at(root) })
    await a.get(n('stripe'), 'charge a card')
    await b.get(n('openai'), 'summarize')
    await a.get(n('openai'))

    // when the owner asks for agent:a's reads
    const reads = await admin.audit({ label: 'agent:a' })

    // then only agent:a's reads come back, as metadata
    expect(reads.map(({ entries, reason }) => ({ entries, reason }))).toEqual([
      { entries: ['stripe'], reason: 'charge a card' },
      { entries: ['openai'], reason: undefined },
    ])
    expect(reads.every((read) => Object.keys(read).every((key) => ['at', 'entries', 'reason'].includes(key)))).toBe(
      true,
    )
    expect(JSON.stringify(reads)).not.toMatch(/sk_live_x|sk-test-openai/)
    expect((await admin.audit({ label: 'agent:b' })).map((read) => read.entries)).toEqual([['openai']])
  })

  it('answers an empty list for an unknown label', async () => {
    expect(await createAdmin(at(root)).audit({ label: 'agent:nobody' })).toEqual([])
  })

  it('refuses a missing label instead of reading every label', async () => {
    const admin = createAdmin(at(root))
    const client = await createClient({
      grant: await admin.grant({ tiers: ['member'], label: 'agent:x' }),
      ...at(root),
    })
    await client.get(n('openai'))
    const unlabelled = JSON.parse('{}')
    await expect(admin.audit(unlabelled)).rejects.toMatchObject({ code: 'invalid' })
    await expect(admin.audit({ label: '' })).rejects.toMatchObject({ code: 'invalid' })
  })

  it('keeps the history across a revoked grant and a new one with the same label', async () => {
    // given a read through a grant that is then revoked and issued again under the same label
    const admin = createAdmin(at(root))
    const first = await createClient({ grant: await admin.grant({ tiers: ['member'], label: 'agent:r' }), ...at(root) })
    await first.get(n('openai'), 'before')
    await admin.revoke({ label: 'agent:r' })
    const second = await createClient({
      grant: await admin.grant({ tiers: ['trusted'], label: 'agent:r' }),
      ...at(root),
    })
    await second.get(n('stripe'), 'after')

    // then both reads come back, in order
    expect((await admin.audit({ label: 'agent:r' })).map(({ entries, reason }) => ({ entries, reason }))).toEqual([
      { entries: ['openai'], reason: 'before' },
      { entries: ['stripe'], reason: 'after' },
    ])
  })

  it('keeps reads at or after since', async () => {
    const admin = createAdmin(at(root))
    const client = await createClient({
      grant: await admin.grant({ tiers: ['member'], label: 'agent:c' }),
      ...at(root),
    })
    await client.get(n('openai'), 'once')
    expect(await admin.audit({ label: 'agent:c', since: '2000-01-01T00:00:00Z' })).toHaveLength(1)
    expect(await admin.audit({ label: 'agent:c', since: '2999-01-01T00:00:00Z' })).toEqual([])
  })

  it('keeps a read at exactly since and drops it for a cutoff a fraction of a millisecond later', async () => {
    const admin = createAdmin(at(root))
    const client = await createClient({
      grant: await admin.grant({ tiers: ['member'], label: 'agent:t' }),
      ...at(root),
    })
    await client.get(n('openai'))
    const [read] = await admin.audit({ label: 'agent:t' })
    if (read === undefined) throw new Error('the read was not audited')
    expect(await admin.audit({ label: 'agent:t', since: read.at })).toHaveLength(1)
    expect(await admin.audit({ label: 'agent:t', since: read.at.replace('Z', '001Z') })).toEqual([])
  })
})
