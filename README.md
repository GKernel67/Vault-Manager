# Vault Manager: an AI guardrail for your keys

AI agents often need a key to do their job: a database address, a deploy token, a signing key. The quick way is to paste it into the chat. The agent then has it for good, and so does the chat history.

Vault Manager is a local web page that gives you a better way. Your keys stay in [HashiCorp Vault](https://developer.hashicorp.com/vault). The agent gets a **token** that opens only the secrets you tick, for a few hours, and that you can revoke at any time.

It runs on your own computer, on Windows and on Linux (Debian). It needs Python 3.8 or newer, and nothing else to install apart from Vault.

![The Create token window: a token for an AI agent that opens two ticked secrets, read only, for 2 hours](docs/create-token.png)

The data in the screenshots is made up.

- [What it does](#what-it-does)
- [What it can't do](#what-it-cant-do)
- [Set it up from the beginning](#set-it-up-from-the-beginning)
- [Give an AI agent access](#give-an-ai-agent-access)
- [After a restart](#after-a-restart)
- [If something goes wrong](#if-something-goes-wrong)
- [How it works](#how-it-works)

## What it does

**Guardrails for AI agents**

| | How it's limited |
|---|---|
| **Which secrets** | Only the ones you tick, one by one. Everything else in Vault is refused. |
| **Read or write** | Read only, unless you choose Read + write for a secret. |
| **How long** | 30 minutes to 24 hours. An agent's token can't be renewed or last longer. |
| **Changing the rules** | An agent's token can't have a policy that changes policies, tokens, sign-in methods or other parts of Vault. |
| **Taking it back** | Revoke a token and it stops working straight away. Agents' tokens are marked **AI agent** in the list. |
| **Seeing what it did** | **Activity** shows which token read or changed which secret, when, from which IP address, and what was refused. |
| **Behaviour** | Each token comes with rules to paste into the chat, such as never printing a secret. [AGENT_RULES.md](AGENT_RULES.md) has them for your project's own instructions file. |

The app sets the first five when it creates the token, and Vault enforces them from then on. The activity comes from Vault's own log, which you turn on once in [step 9](#9-turn-on-the-activity-log-recommended). The rules for its behaviour are only a request to the agent. If you later change a policy that a token uses, the token's access changes too.

![The Activity page: what each token read or changed, and two refused attempts by AI agents](docs/activity.png)

**Managing your keys**

- **Secrets:** every key and password in one list, grouped by server or project, with its location, fields and notes. Add, change, rename a field, delete and restore. Store text or whole files.
- **Commands:** the exact `vault kv put` and `vault kv get` command for each value, for PowerShell and bash, ready to copy.
- **Policies:** see which secrets each policy opens, and change them by ticking. You see the exact change before it's saved. Rules the page can't show, such as wildcards, are left alone and can be edited as text.
- **Tokens:** create them for an agent, an app or a person, see when they expire, and revoke them.
- **Activity:** who used which secret and when. Filter by token, secret or IP address, or show only AI agents or only refused attempts, such as with an expired or revoked token.
- **Find:** press `Ctrl+K` or `/` to jump to any secret, server or policy.
- **Port:** choose Vault's port when you sign in.

![The Secrets page: every secret grouped by server, with its location, fields and commands](docs/secrets.png)

**Key-value secrets only**

The app works with Vault's **KV version 2** engine, which stores named values such as passwords, tokens and key files. It doesn't show or change anything else Vault offers, such as database credentials made on demand, certificates (PKI), encryption (transit) or SSH signing. You can use those next to it with Vault's own tools. An older KV version 1 engine is listed, with the command to upgrade it.

## What it can't do

- **It can't take back what an agent has read.** Once an agent reads a secret, the value may be in its chat and may have gone to the company that runs the model. Give it only what the task needs, and replace the key afterwards if you're not sure.
- **It can't see who holds a token.** Activity marks a request as **AI agent** when it used a token you made for an AI agent. If an agent uses another token, such as your own, it isn't marked. So give every agent its own token, and never yours.
- **It can't make an agent follow the written rules.** The token's limits hold whatever the agent does. The rules in the chat don't.
- **It can't protect you from an agent that runs as you.** A program under your user account can read your files. So never leave a root or admin token in a file, and never run `vault login` with one, because that saves it to `.vault-token` in your home folder. For more distance, run the agent under another user account, in a container or in a virtual machine.

It's meant for one person or a small setup with the free edition of Vault. Vault Enterprise has its own [agent registry](https://developer.hashicorp.com/vault/ai/iam/concepts/agent-registry) for companies that manage many agents.

## Set it up from the beginning

Already have Vault running and unsealed? Go to [step 6](#6-open-the-app).

These steps make a Vault that only your own computer can reach. That's why it uses plain `http` on `127.0.0.1`. If other computers need to reach it, you need https: follow HashiCorp's [deployment guide](https://developer.hashicorp.com/vault/tutorials/day-one-raft/raft-deployment-guide) instead.

### 1. Install Vault

**Windows** (PowerShell)

```powershell
winget install --id Hashicorp.Vault -e
```

Close PowerShell and open it again, so it finds the new program. No `winget`? Download the zip from the [Vault install page](https://developer.hashicorp.com/vault/install), unpack `vault.exe` and add its folder to your `Path`.

**Debian**

```bash
sudo apt update && sudo apt install -y wget gpg python3
wget -O - https://apt.releases.hashicorp.com/gpg | sudo gpg --dearmor -o /usr/share/keyrings/hashicorp-archive-keyring.gpg
. /etc/os-release
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/hashicorp-archive-keyring.gpg] https://apt.releases.hashicorp.com $VERSION_CODENAME main" | sudo tee /etc/apt/sources.list.d/hashicorp.list
sudo apt update && sudo apt install -y vault
```

**Both:** check that it works.

```
vault version
```

### 2. Configure and start it

**Windows** (PowerShell)

This makes a `vault` folder in your home folder, with the settings and the encrypted data. Paste all of it at once:

```powershell
$dir = "$HOME\vault"
New-Item -ItemType Directory -Force "$dir\data" | Out-Null
$path = $dir.Replace('\', '/')
$config = @"
storage "file" {
  path = "$path/data"
}

listener "tcp" {
  address     = "127.0.0.1:8200"
  tls_disable = 1
}

api_addr      = "http://127.0.0.1:8200"
disable_mlock = true
ui            = false
"@
[IO.File]::WriteAllText("$dir\vault.hcl", $config)
```

Tell the `vault` command where to find it, now and in every new window:

```powershell
setx VAULT_ADDR "http://127.0.0.1:8200"
$env:VAULT_ADDR = "http://127.0.0.1:8200"
```

Start Vault, and leave this window open. Closing it stops Vault.

```powershell
vault server "-config=$HOME\vault\vault.hcl"
```

Use a **second** PowerShell window for the next steps. To start Vault with Windows instead, see HashiCorp's guide to [running Vault as a service](https://developer.hashicorp.com/vault/docs/deploy/run-as-service).

**Debian**

The package comes with a service, but its settings listen on every network interface with a self-signed certificate. Replace them with settings for this computer only:

```bash
sudo cp /etc/vault.d/vault.hcl /etc/vault.d/vault.hcl.original
sudo tee /etc/vault.d/vault.hcl >/dev/null <<'EOF'
storage "file" {
  path = "/opt/vault/data"
}

listener "tcp" {
  address     = "127.0.0.1:8200"
  tls_disable = 1
}

api_addr = "http://127.0.0.1:8200"
ui       = false
EOF
sudo systemctl enable --now vault
```

Tell the `vault` command where to find it, now and in every new terminal:

```bash
echo "export VAULT_ADDR='http://127.0.0.1:8200'" >> ~/.bashrc
export VAULT_ADDR='http://127.0.0.1:8200'
```

**Both:** check it.

```
vault status
```

You should see `Initialized false` and `Sealed true`. That's right for a new Vault.

**Another port:** if something else uses 8200, change it in all the places above. You type the same port when you sign in to the app.

### 3. Initialise it

You do this once. Close any AI agent that can see your terminal first, and have a safe place ready for what comes next.

```
vault operator init
```

It prints five **unseal keys** and one **initial root token**. They are shown this one time only.

### 4. Keep the unseal keys and root token safe

- **An unseal key** helps to unlock Vault. You need any three of the five each time Vault starts. Lose three and your secrets are gone for good. Nobody can recover them.
- **The root token** can do anything in Vault.

Do this before you go on:

1. Save all five keys and the root token in a password manager, or on paper in a safe place.
2. Keep a second copy somewhere else. Best is to split the keys, so that no single place holds three.
3. Clear the screen, with `Clear-Host` in PowerShell or `clear` in bash, and close the window.

Never do this:

- Don't keep them in a text file, a spreadsheet, a screenshot or a note on this computer.
- Don't put them in a project folder or in git.
- **Don't give them to an AI agent, and don't paste them into a chat.** No agent ever needs them.

### 5. Unseal it

Vault starts locked. Run this three times, with a different unseal key each time:

```
vault operator unseal
```

Run it just like that, without the key on the same line. It asks for the key and hides it, so the key doesn't end up in your command history.

When `vault status` says `Sealed false`, Vault is ready.

Unsealing is only possible here, on the command line. The app never asks for an unseal key, on purpose. If a web page or an agent asks you for one, don't give it.

### 6. Open the app

Download this project, either with git or with **Code → Download ZIP** on GitHub. Python is included in Debian's step 1. On Windows, install it with `winget install --id Python.Python.3.13 -e` if you don't have it.

- **Windows:** double-click `start.cmd`
- **Debian:** run `sh start.sh` in the project folder

Your browser opens `http://127.0.0.1:8210`. Then:

1. **Vault port:** leave 8200, or type yours. The page tells you whether Vault is ready, sealed or not running.
2. **Vault token:** paste the root token, this first time only.
3. Press **Sign in**.

### 7. Stop using the root token

1. Press **Set up limited admin** at the top, then **Create policy**.
2. Create the token. Give it a name such as `me`, and a lifetime such as 30 days.
3. Copy it into your password manager, sign out, and sign in with it.

This token manages secrets, policies and tokens, and can open the activity page, but can't delete a whole server, turn the log off or create root tokens. It's still an admin token, so protect it like a password. Before it expires, sign in with it and make the next one the same way, from the `vault-manager-admin` page under **Policies**. If it has already expired, use the root token once to make a new one.

### 8. Add your first secret

1. Press **Add server**. A server is a folder for one computer, project or service, such as `my-app` in the group `local`.
2. Press **Add secret** and give it a name, a field such as `key` or `password`, and the value. You can also drop a file in.

If you kept your keys in a spreadsheet or a text file until now, add them all, check each one with **Get**, and then delete the file for good.

### 9. Turn on the activity log (recommended)

The **Activity** page shows which token used which secret, when, from which IP address, and what was refused. Vault only records this if you turn its log on, and only from then on. You do it once, with the root token. The command asks for the token and hides it.

**Windows** (PowerShell)

```powershell
$env:VAULT_TOKEN = [Net.NetworkCredential]::new("", (Read-Host "Root token" -AsSecureString)).Password; vault audit enable file "file_path=$HOME\vault\audit.log" mode=0640; Remove-Item Env:VAULT_TOKEN
```

**Debian**

```bash
read -rsp "Root token: " VAULT_TOKEN && export VAULT_TOKEN && echo && vault audit enable file file_path=/opt/vault/audit.log mode=0640; unset VAULT_TOKEN
```

The log belongs to Vault's own account. Let yours read it, then sign out of Debian and in again:

```bash
sudo usermod -aG vault "$USER"
```

**Both:** open **Activity** in the app.

- Values are scrambled in the log. Names, times and addresses are readable.
- Tokens made before the log was turned on are recognised after their first successful use.
- `127.0.0.1` is the computer Vault runs on. Requests through an SSH tunnel or a proxy can show that address too.
- Keep an eye on the size of the file. If Vault can't write to its log, for example because the disk is full, it stops answering.

## Give an AI agent access

1. Open **Tokens** and press **Create token**, or press **Create token** in a secret's details.
2. **Who is it for?** Leave it on **AI agent**.
3. Give it a name you'll recognise, such as `coding-agent`.
4. Tick the secrets it needs. Leave them on **Read** unless the agent really has to change them.
5. Pick the shortest lifetime that fits the task.
6. Press **Review**, check what it can open, and press **Create token**.
7. **Give the agent its token:** copy the commands, run them in a terminal, and start the agent from that same terminal. The token then stays out of the chat.
8. **Tell it the rules:** copy them into the chat. They list what the token opens, and hold no secrets.

![The window after creating a token: the commands that give the agent its token, and the rules to paste into the chat](docs/token-ready.png)

When the task is done, press **Revoke**. If you forget, the token stops working at the end of its lifetime. **Activity** shows what the agent used, and whether anyone tried the token afterwards.

If you use an agent often, copy [AGENT_RULES.md](AGENT_RULES.md) into the file it reads at the start of every session, such as `CLAUDE.md` or `AGENTS.md`.

## After a restart

Vault locks itself each time it stops, so after a restart:

1. **Start Vault.** Windows: run `vault server "-config=$HOME\vault\vault.hcl"` and leave the window open. Debian: it starts by itself.
2. **Unseal it:** run `vault operator unseal` three times.
3. **Open the app** with `start.cmd` or `sh start.sh`.

The sign-in page shows the unseal command too, and goes on by itself as soon as Vault is unsealed.

## If something goes wrong

| What you see | What to do |
|---|---|
| **Can't reach Vault** | Vault isn't running, or uses another port. Start it (step 2) or change the port on the page. On Debian, `systemctl status vault` shows why it stopped. |
| **Vault is sealed** | Unseal it on the command line (step 5). |
| **Vault hasn't been set up yet**, but you did set it up | Vault is using another data folder. Check the `path` in `vault.hcl`. Don't initialise it again. |
| **Something answers on this port, but it isn't Vault** | Another program has that port. Use Vault's own port. |
| **Vault uses https on this port** | Start the app with `--vault-addr https://127.0.0.1:8200`, and `--ca-cert` for a self-signed certificate. |
| **Vault doesn't accept this token** | It expired, was revoked, or was copied incompletely. |
| **Your token isn't allowed to do this** | The token's policies don't cover it. Sign in with your admin token. |
| `server gave HTTP response to HTTPS client` in the terminal | `VAULT_ADDR` isn't set in this window. Set it as in step 2. |
| **Your token can't see where Vault keeps its log** | Your limited admin was made with an older version of the app. Press **Add the permission** on that page. |
| **The app isn't allowed to read Vault's log** | On Debian, add yourself to the `vault` group and sign in to Debian again (step 9). If the log was turned on without `mode=0640`, run `vault audit disable file` with the root token, then step 9 again. |
| **The app can't find Vault's log here** | Vault runs on another computer, or in a container. Run the app there, or start it with `--audit-log` and the path to the file. |
| **An older copy is still running** | You updated the files. Run `start.cmd` or `sh start.sh` again. |
| `vault` or `python` isn't found on Windows | Close the window and open a new one after installing. |

## How it works

**Options.** Add them after `start.cmd` or `sh start.sh`:

- `--vault-addr https://vault.example:8200`: where Vault is. `VAULT_ADDR` is used if it's set, otherwise `http://127.0.0.1:8200`.
- `--ca-cert ca.pem`: the certificate file for an https Vault that uses its own certificate authority. `VAULT_CACERT` works too.
- `--port 8300`: the port for the app's own page. Without it, the app takes the first free one from 8210 to 8219.
- `--audit-log /path/audit.log`: Vault's log file, if the app can't find it by itself.

**On a Debian machine without a desktop,** the app prints its address instead of opening it. From your own computer, run `ssh -L 8210:127.0.0.1:8210 you@server`, then open `http://127.0.0.1:8210`.

**In Vault**

- A server is a KV version 2 engine, such as `local/my-app` or `cloud/database`.
- Vault gives a token its access through policies. When you create a token from chosen secrets, the app reuses a policy that gives exactly that access, or makes one, such as `my-app-signing-key-read`. **Tokens** offers to delete the ones no token uses any more.
- A secret is the smallest thing a token can open. If it has several fields, the token can read all of them, so keep things an agent shouldn't see in a separate secret.
- `vault kv put` replaces a whole secret. When a secret has several fields, the app and its commands use `patch`, so the other fields stay.
- Binary files are stored as base64, and Download turns them back into the original.
- Notes and source file paths are kept in the secret's custom metadata (`vm_note`, `vm_src_*`, `vm_enc_*`).
- Vault has no way to ask for its log, so the app reads the log file. It never changes it. The log holds a fingerprint of each token instead of the token, so the app works out the name from earlier requests. That's why it uses each new token once, to look itself up, unless the token has a limited number of uses.
- Tokens are created as orphans, so they keep working after the token you signed in with expires.

**Safety of the app itself**

- It only listens on `127.0.0.1` and refuses requests from other websites.
- Your token is held in the app's memory, never written to disk or logged. It's dropped after 15 idle minutes, when you sign out, or when you stop the app.
- Before your token is sent anywhere, the app checks that Vault is what answers on that port.
- It can't initialise, unseal or seal Vault.
- Loading a page never reads a secret's value. A value is fetched only when you press Get or Copy value. Renaming a field reads the secret inside the app and writes it back, without sending the value to the page.

**Left to the command line on purpose,** because it can't be undone:

- Delete a server and everything in it: `vault secrets disable local/my-app`
- Erase a secret and its history: `vault kv metadata delete local/my-app/signing-key`

**Tests.** `python3 -m unittest discover tests` (on Windows, `py -m unittest discover tests`) starts its own temporary Vault in memory and never contacts yours. It needs `vault` installed. Some tests run bash commands, so run them on Linux.

**Licence.** [MIT](LICENSE)

---

This is an independent project. It isn't made or endorsed by HashiCorp. Vault and HashiCorp are trademarks of their owner.
