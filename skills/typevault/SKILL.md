---
name: typevault
description: Use secrets from a TypeVault vault without leaking them into transcripts. Use when a task needs an API key, password, token, OAuth credential, SSH key or TOTP code, when a project has a `.typevault/` directory or `TYPEVAULT_GRANT` is set, or when the user mentions TypeVault, storing a secret, granting an agent access, or redacting secrets from output.
allowed-tools: Bash(typevault:*), Bash(bunx typevault:*)
---

# TypeVault

A CLI-first secrets vault for agents. Secrets are age-encrypted files in `.typevault/` (per project) or
`~/.typevault` (global, `-g`). Agents reach them through a grant. With a live grant every read is audited; a sealed grant is audited
when issued, and its reads only best effort.

Install: `bun add -g typevault`

## Rules

- **Never print a secret.** Use `typevault run` so values go into the child's env and its output is redacted. `get`
  refuses secret fields unless you pass `--reveal`. `--reveal` and `otp` put the value in your transcript; use
  them only when nothing else works.
- **Never put a secret on the command line.** Pass it on stdin (`--stdin`, `--stdin-json`); `--field` takes only
  public values and writes them as `text` fields.
- **Need a secret you don't have? Ask the human through `typevault request`**, not in chat. The value never reaches
  the model.
- **Always give a `--reason`.** It is written to the audit trail, and when the vault asks the human for their
  password or Touch ID, it completes the prompt "typevault is trying to …" so they know which agent wants what.
  Write it as a short verb phrase: `--reason "run migrations"`, not `--reason "for migrations"`.
- Don't guess the vault: commands use the nearest `.typevault/` and fail outside a project. Add `-g` (before `--`)
  when the user means the global vault, or when a miss says the global vault has the entry.

## Look around

```sh
typevault whoami                 # how this process reaches the vault (grant, unlocked session or machine key)
typevault ls                     # entries your grant reaches
typevault ls --json
```

Entries are named `typevault://<service>[/<account>][#<field>]`: `typevault://openai`, `typevault://github/bot#password` (`github/bot`
works too). Field names keep their case; a ref matches exactly, else the one field equal ignoring case.

Each field stores its own type: `secret` (sensitive string), `text` (public string), `totp` (seed or otpauth URI), `oauth` (an object with `access_token` and optional `refresh_token`, `expires_at`, `token_url`, `client_id`, `client_secret`), or `passkey` (a WebAuthn credential: `rp_id`, `credential_id`, `private_key`, `discoverable`, optional `user_handle`, `user_name`, `sign_count`). OAuth reads yield the access token and refresh expired credentials when possible. A passkey reads as its JSON object.

Presets only pre-fill fields at write time; no preset is stored:

| Preset     | Fields                                                  | Single stdin input |
| ---------- | ------------------------------------------------------- | ------------------ |
| `password` | username(text), password(secret), totp(totp), url(text) | password           |
| `api_key`  | $default(secret)                                        | $default           |
| `oauth`    | $default(oauth)                                         | JSON via --stdin   |
| `ssh`      | private_key(secret), public_key(text)                   | private_key        |
| `totp`     | $default(totp)                                          | $default           |
| `note`     | $default(secret)                                        | $default           |

Without a preset, `set --stdin` stores `$default` (or overwrites the existing default field). Bare references choose `$default`, else the only field, else fail and list the fields. A login with several fields needs `#password` or another selector. `#$default` is rejected; use the bare name. OAuth parts use `#field.refresh_token`, or `#refresh_token` for the default field; an actual field with that name wins. Passkey parts work the same way (`#passkey.user_name`); only `private_key` is secret.

## Use secrets

```sh
typevault run --reason "run migrations" -- psql
typevault run --only typevault://github/bot --reason "log in to GitHub" -- sh -c 'agent-browser fill @e3 "$GITHUB_BOT_PASSWORD"'
typevault run --only 'typevault://openai,typevault://stripe' -- bun run deploy
```

- Env names are derived from the name: `typevault://github/bot#password` -> `GITHUB_BOT_PASSWORD`, `typevault://openai` -> `OPENAI`,
  `typevault://stripe#Webhook Secret` -> `STRIPE_WEBHOOK_SECRET`, unless the entry sets `--env`. To pick the name yourself, set the variable to a reference:
  `DATABASE_URL=typevault://postgres/prod#url typevault run -- ...` (the scheme is required here).
- Write `$VAR` references in single quotes or as arguments the child expands, so your shell doesn't expand them
  first: `typevault run -- sh -c 'curl -H "Authorization: Bearer $OPENAI" ...'`.
- TOTP fields hold the current code, never the seed.
- `run` loads every entry from the tiers you hold directly. An entry from an included tier loads only when `--only`
  names it exactly (no globs). Without a grant, a person's session loads only the tiers that member holds
  directly (an owner holds none), so name what you need with `--only`.
- Variables like `PATH`, `LD_*`, `NODE_OPTIONS`, `GIT_*`, `HTTPS_PROXY` are never set from the vault, and the child
  never sees `TYPEVAULT_*`.

When a value must reach output you control:

```sh
some-command | typevault redact            # replace every secret your grant has read
typevault scrub transcript.jsonl           # rewrite files in place
```

Redaction is best effort: values under 4 characters, hex or composed encodings (HTTP Basic auth) can slip through.

## Store secrets

```sh
printf '%s' "$VALUE" | typevault set typevault://openai --preset api_key --stdin
typevault set typevault://github/bot --preset password --field username=bot --stdin < password.txt
typevault set typevault://google --preset oauth --stdin < oauth.json   # a file the human wrote; don't read it
# JSON accepts strings or typed fields: {"$default":"...","Webhook Secret":{"type":"secret","value":"..."}}
# OAuth JSON: {"access_token":"...","refresh_token":"..."}
typevault mv typevault://github/bot typevault://github/ci
typevault rm typevault://github/ci
```

Never type a secret value into a command, even piped: the command text lands in your transcript. Read it from an
existing env var or a file you don't open. `--tier` defaults to your grant's tier (or the vault's only tier). Add `--env NAME` to choose the default field's env
name in `run`.

## Ask a human

```sh
typevault request resend --preset api_key --reason "send the weekly digest"
```

Prints a one-time URL and a match code; give both to the user, then the command waits until they submit. Their
browser encrypts the value before submitting it, and it is stored as the named entry. Needs a live grant (the daemon
serves the page).

For a one-off secret you need only once (a one-time code, a short-lived token), don't store it:

```sh
typevault request deploy-otp --ephemeral --reason "confirm the deploy" -- ./confirm.sh
```

The value goes once into the command's env, named like `run` would name it (`DEPLOY_OTP`; `--env NAME` picks the
default field's), and the command's output is redacted. Nothing is written to the vault, so you can't read it again,
and later `redact` or `scrub` calls don't know the value: keep it inside that command.

## Import (owner)

Run these only when the user asks; they open the owner's key, so a person types their password.

```sh
typevault import 1password --account Acme --tier default             # straight from the 1Password app; the user approves in 1Password
typevault import 1password --via op --vault Work --tag agents --tier default   # items tagged agents/<field> import only that field
# --account, --vault and --tag repeat: any value of a flag matches, every flag must match
typevault import dotenv .env --tier default                           # also: typeclaw, 1password (.1pux), bitwarden, lastpass, keepass, csv
```

KeePass reads its password from `--password-stdin`.

## Grants (owner or issuer)

An agent should hold a grant, not keys. Without `TYPEVAULT_GRANT`, the CLI reads through the user's unlocked session,
or with a machine member's own key.

`typevault grant` prints the token, and a token is a credential: a sealed one carries the secrets themselves and can't
be revoked. Never let it reach output; capture it into a variable, or a sealed one into a `0600` file.

```sh
typevault init                                         # new project vault with a `default` tier
export TYPEVAULT_GRANT=$(typevault grant --tier default --ttl 1h --label session:abc)
DEPLOY_GRANT=$(typevault grant --tier member --only 'typevault://github/*' --ttl 30m --label ci:deploy)
(umask 077; typevault grant --tier member --sealed --label ci:build > build.grant)   # offline, for CI; no revocation
TYPEVAULT_GRANT=@build.grant typevault ls
typevault grant ls                                     # metadata only, no tokens
typevault grant revoke --label ci:deploy
```

`TYPEVAULT_GRANT` takes a live grant (`tvl1.`), a sealed one (`tvg1:`) or `@path` to a file holding a sealed one. Live
grants go through the daemon: for a person's vault that is their unlocked session, so a live grant stops working when
they lock it; a machine member's daemon starts on its own.

## Troubleshooting

- **No vault found**: you're outside a project. Run `typevault init` there, or use `-g` for the global vault.
- **The vault is locked**: ask the user to run `typevault unlock` in their terminal. Never ask for their password,
  and never pipe one with `--vault-password-stdin`. If they're on a Mac with Touch ID and haven't turned it on
  for TypeVault yet, suggest `typevault touch-id enable` once, so later unlocks take a touch instead of the password.
- **`... the global vault has it: rerun with -g`**: the entry is in the global vault, not the project's. Rerun the
  same command with `-g`.
- **Entry not listed**: your grant doesn't reach its tier. Ask the owner for a grant that does; don't work around
  it.
- **Same variable set by two entries**: narrow with `--only`.
- **Name held by unrelated tiers**: the owner settles it with `typevault rm <name> --tier <g>`.
- **New lines in `.typevault/audit-anchors/`**: expected; they anchor the audit log. Commit them with the rest of
  `.typevault/`, and gitignore them (plus `git rm -r --cached .typevault/audit-anchors`) only if the user asks:
  ignored anchors can't catch a rewritten audit log.
- **Signature or merge problems after a git pull**: `typevault doctor --fix` (owner).
- **`the vault owner rotated`**: an owner was removed and the owner key changed. Ask the user to pull the vault, then
  run `typevault lock` and `typevault unlock`, and to issue you a fresh grant. Old grants can't write after a rotation.
- **Daemon trouble with a live grant**: check `typevault daemon status`, then ask the owner. Don't stop the daemon
  yourself: restarting it needs keys a grant doesn't carry.
- **`the running typevault daemon is version ...`**: it is from another typevault release. Ask the user to run the
  command the message names; don't stop the daemon yourself.
- **`the typevault daemon did not start: ...`**: the message quotes the daemon's first line and names
  `run/daemon.log`. Show the user both; don't delete runtime state yourself.

Run `typevault <command> --help` for every flag.
