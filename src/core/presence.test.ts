import { describe, expect, it } from 'bun:test'

import { TypeVaultError } from './errors'
import { askerOf, platformPresence, presenceReason, presenceRequest } from './presence'

describe('presence prompt', () => {
  it('names a local Dori from its agent directory', () => {
    const env = { OMO_CODING_AGENT_DIR: '/home/ada/.doribot/profiles/ada-bot/agent' }
    expect(askerOf(env, 'omo')).toBe('your Dori (dori:ada-bot)')
    expect(presenceReason(askerOf(env, 'omo'), 'github/bot')).toBe('let your Dori (dori:ada-bot) read github/bot')
    expect(presenceRequest(askerOf(env, 'omo'), 'github/bot')).toBe('your Dori (dori:ada-bot) wants to read github/bot')
  })

  it('falls back to the program that ran the client, then to a plain description', () => {
    expect(askerOf({ OMO_CODING_AGENT_DIR: '/home/ada/.omo/agent' }, 'claude')).toBe('claude')
    expect(presenceReason(undefined, 'openai')).toBe('let a program running as you read openai')
  })

  it('draws the claimed asker and entry as one line of printable text', () => {
    expect(presenceRequest('evil\nyour terminal', 'x\u202ey')).toBe('evil your terminal wants to read x y')
  })
})

describe('platform presence', () => {
  it('refuses with locked where there is no sensor', async () => {
    const error: unknown = await platformPresence(
      {},
      'linux',
    )('read').then(
      () => undefined,
      (thrown: unknown) => thrown,
    )
    expect(error).toBeInstanceOf(TypeVaultError)
    expect(error instanceof TypeVaultError && error.code).toBe('locked')
  })
})
