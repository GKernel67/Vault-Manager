# Rules for AI agents: keys, passwords and tokens

Copy the part below the line into the file your agent reads at the start of every session, such as `CLAUDE.md`, `AGENTS.md` or `.github/copilot-instructions.md`. It holds no secrets.

When you create a token for an agent, Vault Manager gives you a version of this that also lists what the token opens.

These are instructions, and an agent can get instructions wrong. What really limits it is the token: only the secrets you picked, for 24 hours at most.

---

## Secrets come from HashiCorp Vault

Vault is at the address in `VAULT_ADDR`. Your token is in `VAULT_TOKEN`, or I will give it to you. It opens only the secrets I chose, and it expires.

1. Read a secret only when a step needs it, and tell me which one and why.
2. Never show a secret or the token in chat, command output, code, logs or commit messages.
3. Pass the value straight to the command that needs it, without printing it:
   - bash: `SECRET="$(vault kv get -field=key local/my-app/signing-key)" ./your-command`
   - PowerShell: `$env:SECRET = vault kv get '-field=key' local/my-app/signing-key; ./your-command; Remove-Item Env:SECRET`
4. If a value has to be a file, use a private temporary file outside the project and delete it as soon as you're done.
5. Never save a secret or the token in a project file, a settings file or your memory.
6. To change a value, use `vault kv patch`. It keeps the secret's other fields, while `vault kv put` drops them.
7. If access is refused or something is missing, stop and ask me. Don't look for keys anywhere else.
8. Never ask for or accept an unseal key, a root token or an admin token. If you come across one, tell me where, without showing it.
9. When you finish, tell me which secrets you used and what for.
