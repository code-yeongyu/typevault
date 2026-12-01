import { afterEach, beforeEach, expect, it, setSystemTime } from 'bun:test'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { Admin } from '../core/admin'
import { signerOf } from '../core/entries'
import { createIdentity, writeIdentity } from '../core/identity'
import { type Founder, founderOf, initGlobalVault, initLocalVault } from '../core/init'
import { parseEntryName } from '../core/naming'
import { Vault } from '../core/vault'
import { startDaemon } from '../daemon/daemon'
import { findLayout, layoutFrom, resolveAccess } from './context'

const machineFounder = async (): Promise<Founder> => founderOf((await createIdentity('owner', 'machine')).identity)

let base: string
let project: string
let env: Record<string, string>

beforeEach(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), 'typevault-context-')))
  project = join(base, 'project')
  mkdirSync(join(project, 'src', 'deep'), { recursive: true })
  env = { HOME: base, XDG_CONFIG_HOME: join(base, 'config') }
})
afterEach(() => rmSync(base, { recursive: true, force: true }))

it('finds the project vault from a nested directory and reads it with the keys kept outside', async () => {
  // given a project vault holding one entry
  const { layout: created, owner } = await initLocalVault(join(project, '.typevault'), await machineFounder(), env)
  const writer = await Vault.open(created, [owner], env)
  await new Admin(writer).addTier('member')
  const input = {
    name: parseEntryName('openai'),
    fields: { key: { type: 'secret' as const, value: 'sk-x' } },
    tier: 'member',
  } as const
  await writer.put(input, signerOf(owner))

  // when it is looked up from a nested directory
  const layout = layoutFrom(env, join(project, 'src', 'deep'))
  const found = await (await Vault.open(layout, [owner], env)).find(parseEntryName('openai'))

  // then it is the same vault and the entry reads back
  expect(layout).toMatchObject({ scope: 'local', vault: created.vault, root: created.root })
  expect(found?.payload.fields).toEqual({ key: { type: 'secret' as const, value: 'sk-x' } })
})

it('never takes the global vault in the home directory for a project vault above the project', async () => {
  // given a global vault in the home directory the project sits in
  const { layout: global } = await initGlobalVault(await machineFounder(), env)

  // then it is found only with -g
  expect(findLayout(env, project)).toBeUndefined()
  expect(() => layoutFrom(env, project)).toThrow(expect.objectContaining({ code: 'not_found' }))
  expect(layoutFrom({ ...env, TYPEVAULT_GLOBAL: '1' }, project)).toMatchObject({
    scope: 'global',
    vault: join(base, '.typevault'),
    root: global.root,
  })
})

it('refuses a live connection to a vault whose owner is not the pinned one', async () => {
  // given a global vault and a pin naming a different owner
  const { layout } = await initGlobalVault(await machineFounder(), env)
  const { signPublic } = JSON.parse(readFileSync(layout.ownerFile, 'utf8')) as { signPublic: string }
  const vault = { ...env, TYPEVAULT_GLOBAL: '1' }
  const pinned = { ...vault, TYPEVAULT_OWNER: 'not-the-owner' }

  // then neither a live grant nor a human session gets past the pin
  await expect(resolveAccess({ ...pinned, TYPEVAULT_GRANT: 'tvl1.x.y' })).rejects.toMatchObject({ code: 'tampered' })
  await expect(resolveAccess(pinned)).rejects.toMatchObject({ code: 'tampered' })

  // and the right pin goes on to the daemon, which is locked here
  const right = { ...vault, TYPEVAULT_OWNER: signPublic }
  await expect(resolveAccess({ ...right, TYPEVAULT_GRANT: 'tvl1.x.y' })).rejects.toMatchObject({ code: 'locked' })
})

it('selects the global vault with -g even inside a project', async () => {
  await initLocalVault(join(project, '.typevault'), await machineFounder(), env)

  expect(layoutFrom({ ...env, TYPEVAULT_GLOBAL: '1' }, project).scope).toBe('global')
  expect(layoutFrom({ TYPEVAULT_DIR: join(base, 'elsewhere') }, project).vault).toBe(join(base, 'elsewhere'))
})

it.each(['0', 'false', 'FALSE'])('does not select the global vault for TYPEVAULT_GLOBAL=%s', async (value) => {
  const { layout } = await initLocalVault(join(project, '.typevault'), await machineFounder(), env)
  expect(layoutFrom({ ...env, TYPEVAULT_GLOBAL: value }, project).vault).toBe(layout.vault)
})

it('reads a session whose grant ran out as locked, though its daemon still answers (a suspended machine)', async () => {
  // given a person's session unlocked for an hour, its daemon still up
  const person = await createIdentity('alice', 'human', 'pw')
  const { layout } = await initGlobalVault(founderOf(person.identity), env)
  writeIdentity(env, person.identity)
  const daemon = await startDaemon({ layout, env, keys: [person.key], session: { ttlMs: 3_600_000 } })
  const vault = { ...env, TYPEVAULT_GLOBAL: '1' }
  try {
    expect((await resolveAccess(vault)).kind).toBe('live')

    // when the wall clock passes the session's expiry while the daemon's own end has not come
    setSystemTime(Date.now() + 3_600_000 + 1_000)

    // then the CLI has no session there: away from a terminal that is locked, never a call on the dead token
    await expect(resolveAccess(vault)).rejects.toMatchObject({ code: 'locked' })
  } finally {
    setSystemTime()
    await daemon.stop()
  }
})
