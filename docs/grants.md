# Grants

Live and sealed grants, ceilings, asking a human for a secret, and SDK options.

## Grants

|                  | Live (default)                | Sealed (`--sealed`)            |
| ---------------- | ----------------------------- | ------------------------------ |
| Needs the daemon | yes                           | no                             |
| Audit            | every read                    | issue time (reads best-effort) |
| TTL / revocation | enforced / instant            | advisory / impossible          |
| Use for          | laptops, containers, typeclaw | CI, one-shot containers        |

A sealed grant can write, within its tiers and `--only`, until its certificate expires by the **reader's** clock. It replaces only the entries it was issued with and the ones it wrote itself; writing a name added after it was issued adds a second copy for `doctor` to settle.
A daemon (every minute) or `typevault doctor --fix` adopts those writes by re-signing them. Writes nobody adopts
before expiry stop being trusted, and `doctor --fix` lists them. The holder keeps the signing key and picks each write's
timestamp, so nothing proves such a write came before the expiry. `doctor --fix` lists each one with its revision,
timestamp and a digest, and the owner keeps one only by pinning that exact write, with
`typevault doctor --fix --adopt-expired <name>@<digest>,...`: the holder can overwrite the same name after expiry,
and the forgery gets a different digest.

```sh
typevault grant --tier member --only 'typevault://github/*' --ttl 30m --label ci:deploy
typevault grant ls
typevault grant revoke --label ci:deploy         # also revokes grants derived from it
TYPEVAULT_GRANT=@/run/agent/grant typevault run -- ./deploy.sh
```

Live grants survive a daemon restart, including `daemon stop` and a crash, but not `typevault lock`: it ends every live
grant, and each has to be issued again after the next unlock. A sealed grant can't be revoked, so it runs until it expires.
An unlocked session's own token never outlives its daemon.

`TYPEVAULT_GRANT` takes a live grant (`tvl1.…`), a sealed one (`tvg1:…`) or `@path` to a file holding a sealed one.
Without it, a person's CLI reads through their unlocked session, and a machine member reads with its own key (direct
mode).

### Ceilings

Each admin socket (`run/admin-<name>.sock`) may issue grants only up to its ceiling, signed by the owner:

```sh
typevault ceiling set bot member                 # admin-bot.sock can grant member and below
TYPEVAULT_CEILING=bot typevault grant --tier member
```

The socket is the caller's identity, so protect it with file permissions or by mounting it only where it belongs.
A capped socket lists and revokes only the grants it issued, and only the uncapped owner socket reads the audit trail.
Processes under one OS user that can reach the same socket share its ceiling; per-session enforcement needs isolation
(typeclaw sandboxes each session and mounts only the agent socket). `run/control.sock` can only stop the daemon
(`typevault lock` uses it on Windows, which has no SIGTERM); keep it host-only too.

## Asking a human for a secret

```sh
typevault request resend --preset api_key --reason "send the weekly digest"
```

It prints a one-time URL and a match code to give the human, then waits until they submit. The daemon serves the page
(`TYPEVAULT_PROMPT_PORT`, `TYPEVAULT_PUBLIC_URL` for tunnels). The browser encrypts the value to the tier before
submitting, so anything between the browser and the daemon (tunnels, proxies) sees only ciphertext. The trusted daemon
decrypts the submission to check that it is exactly the requested entry, then re-encrypts, signs and stores it. The value
is never written to logs or shown to the model.

With `--ephemeral`, the value is never stored: the daemon keeps the checked submission in memory and hands it once to
the requesting grant, which puts it in the env of the command after `--` and redacts that command's output. The page
tells the human it won't be saved. A value nobody takes is dropped ten minutes after it was submitted, or when the
daemon stops. The audit trail records the request and `request.delivered`, never the value. Like `read`, `request.delivered` is written
just before the value is returned: it doesn't confirm that the agent received it or ran the command. The value is never added to what the grant
can read back for `redact`. A secret field needs at least 4 characters, since redaction can't hide shorter ones.

```sh
typevault request deploy-otp --ephemeral --reason "confirm the deploy" -- ./confirm.sh
```

## SDK options

`createClient` takes `grant` (default `TYPEVAULT_GRANT`), `dir` and `env`; `dir` (default `TYPEVAULT_DIR`) selects the
global vault's directory, and without it the vault is chosen like the CLI's. Without a grant it
refuses unless you pass `direct: true`, which reads through the unlocked session, or loads a machine member's key
into your process; keep that to issuers.
`createAdmin` takes `dir`, `ceiling` and `env`, and offers `grant`, `list` and `revoke`. Both take `global: true` to use
the global vault, like `-g`, and `stateDir` and `runDir` (see
[Private state in a directory you choose](vaults-and-members.md#private-state-in-a-directory-you-choose)).

`typevault/owner` provisions a vault without touching this user's config (Bun only):

```ts
import { createMachineIdentity, initVault, openVault } from 'typevault/owner'

const location = { dir: 'agent/.typevault', stateDir: 'agent/.state/typevault' }
const identity = await createMachineIdentity({ name: 'agent' }) // { name, key, publicKey }; writes no file
await initVault({ ...location, founder: identity })
const vault = await openVault({ ...location, key: identity.key })
await vault.tiers.add('member')
await vault.ceilings.set('session', 'member')
await vault.entries.set({ name: 'openai', fields: { key: { type: 'secret', value } }, tier: 'member' })
```

`vault` also offers `tiers.include`, `tiers.list`, `members.list` and `entries.get`/`list`/`remove`. `openVault` fails
with `no_vault` when `dir` holds no vault and `not_member` when the key is not one of its members; `initVault` fails
with `conflict` over an existing vault, so resuming one never re-creates it.

---

Back to the [README](../README.md).
