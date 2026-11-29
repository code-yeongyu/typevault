import { parseTtl } from '../access/scope'
import { issueSealedGrant } from '../access/sealed'
import { appendAudit, readAudit } from '../audit/log'
import { TypeVaultError } from '../core/errors'
import { withLock } from '../core/lock'
import { reach } from '../core/state'
import type { DaemonContext } from './agent-routes'
import { type Handler, json, parseBody } from './http'
import { AuditBody, GrantBody, RevokeBody } from './protocol'

/** `*` means the owner's own socket: no ceiling. */
export type Ceiling = { readonly name: string; readonly tier: string | '*' }

/**
 * The ceiling this socket holds right now, `undefined` once removed. Read per request: the owner may lower or remove
 * it while the daemon runs, and the socket must not keep granting what it was started with. Without a signed ceiling,
 * `default` is the owner's uncapped socket whenever this daemon holds the owner key, even if one was signed at startup.
 */
async function currentTier(context: DaemonContext, ceiling: Ceiling): Promise<string | undefined> {
  const { vault } = context
  await withLock(vault.layout.lockFile, 'shared', async () => vault.refresh())
  const uncapped = ceiling.name === 'default' && vault.keyring.owner !== undefined
  return vault.state.ceilings[ceiling.name] ?? (uncapped ? '*' : undefined)
}

function checkCeiling(context: DaemonContext, ceiling: string | undefined, tiers: readonly string[]): void {
  if (ceiling === undefined) throw new TypeVaultError('denied', "this socket's ceiling was removed")
  const state = context.vault.state
  for (const tier of tiers) {
    if (state.tiers[tier] === undefined) throw new TypeVaultError('not_found', `no tier "${tier}"`)
    if (ceiling !== '*' && !reach(state.tiers, ceiling).has(tier)) {
      throw new TypeVaultError('denied', `tier "${tier}" is above this socket's ceiling ("${ceiling}")`)
    }
  }
}

/**
 * The first whole millisecond at or after `since`. Record times carry milliseconds, and `Date.parse` drops finer digits,
 * so a cutoff like `.123001Z` must start at `.124Z` or it would keep a read made at `.123Z`, before the cutoff.
 */
function cutoffMs(since: string): number {
  const finer = /\.\d{3}(\d+)/.exec(since)?.[1]
  return Date.parse(since) + (finer !== undefined && /[1-9]/.test(finer) ? 1 : 0)
}

/** Routes on an admin socket: issuing and revoking grants, bounded by that socket's ceiling. */
/** An uncapped socket sees every grant; a capped one only the grants it issued. */
const ownedBy = (ceiling: Ceiling, tier: string | undefined) => (record: { readonly ceiling: string }) =>
  tier === '*' || record.ceiling === ceiling.name

export function adminRoutes(context: DaemonContext, ceiling: Ceiling): Readonly<Record<string, Handler>> {
  return {
    '/v1/ping': async () => json({ ok: true }),
    '/v1/status': async () =>
      json({
        ceiling: (await currentTier(context, ceiling)) ?? null,
        tiers: Object.keys(context.vault.state.tiers),
        grants: context.grants.list().length,
      }),
    '/v1/grant': async (request) => {
      const body = await parseBody(request, GrantBody)
      checkCeiling(context, await currentTier(context, ceiling), body.tiers)
      const ttlMs = parseTtl(body.ttl)
      if (body.sealed) {
        const token = await issueSealedGrant(context.vault, {
          tiers: body.tiers,
          only: body.only,
          ttlMs,
          label: body.label,
        })
        return json({ token })
      }
      const { token, record } = context.grants.issue({
        tiers: body.tiers,
        only: body.only,
        ttlMs,
        label: body.label,
        ceiling: ceiling.name,
      })
      await appendAudit(
        context.vault.layout,
        {
          action: 'grant.issue',
          mode: 'live',
          grant: record.id,
          label: record.label,
          tiers: record.tiers,
        },
        context.vault.anchorsFile,
      )
      return json({ token, id: record.id, exp: record.exp })
    },
    '/v1/grants': async () => json(context.grants.list().filter(ownedBy(ceiling, await currentTier(context, ceiling)))),
    '/v1/revoke': async (request) => {
      const { id, label } = await parseBody(request, RevokeBody)
      if (id === undefined && label === undefined) throw new TypeVaultError('invalid', 'revoke needs an id or a label')
      const owned = ownedBy(ceiling, await currentTier(context, ceiling))
      const revoked = context.grants.revoke(
        (record) => owned(record) && (record.id === id || (label !== undefined && record.label === label)),
      )
      for (const grant of revoked) context.sessions.delete(grant)
      await appendAudit(
        context.vault.layout,
        {
          action: 'grant.revoke',
          mode: 'live',
          entries: [],
          tiers: [],
          ...(label === undefined ? {} : { label }),
          ...(id === undefined ? {} : { grant: id }),
        },
        context.vault.anchorsFile,
      )
      return json({ revoked })
    },
    '/v1/audit': async (request) => {
      // The trail names entries of every tier, so only the uncapped socket may read it.
      if ((await currentTier(context, ceiling)) !== '*')
        throw new TypeVaultError('denied', 'the audit trail is only readable on the owner socket')
      const { label, since } = await parseBody(request, AuditBody)
      const from = since === undefined ? undefined : cutoffMs(since)
      return json(
        readAudit(context.vault.layout).filter(
          (record) =>
            (label === undefined || record['label'] === label) && (from === undefined || Date.parse(record.at) >= from),
        ),
      )
    },
  }
}
