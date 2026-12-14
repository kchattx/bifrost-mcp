# Bifrost MCP

Bifrost gives agents authorized access to persistent remote shells while keeping remote login credentials outside their reach. A [session](GLOSSARY.md) is a live remote shell the agent can return to across tool calls and client reconnects.

## First-release contract

The first release supports SSH with Bash.

### Service access

Bifrost runs as a standalone MCP Streamable HTTP service and binds to loopback by default. Every request uses the same API token in the `Authorization: Bearer …` header. Bifrost tracks remote shells independently of MCP clients. Any authenticated caller can list and use any open session without an individual agent identity or ownership check. The session list identifies each shell by its session ID, target, and current state. See [the shared session access decision](docs/adr/0001-share-open-sessions.md).

### Credentials and session creation

A local CLI lets the user register and rotate credentials in storage inaccessible to the agent’s OS account. Registration requires one default remote username. An SSH password or key and a sudo password are optional. With neither an SSH password nor a key registered, Bifrost attempts SSH authentication with an empty password. Remote login secrets stay out of MCP arguments, results, logs, and errors.

1. The agent supplies the SSH host and may supply a port. Bifrost uses the registered username and gives an actionable error if the agent supplies a conflicting username.
2. Bifrost shows the resolved host, port, protocol, and username through MCP form elicitation. It connects only after explicit acceptance of those details. A decline, cancellation, timeout, unsupported client, disconnect before acceptance, or approval error leaves the endpoint untouched. A change to the resolved details requires fresh approval.
3. Bifrost accepts a previously unseen SSH host key and records it for that host and port after successful login. A changed key blocks the connection until the user verifies the change and updates local trust.
4. Bifrost returns the session once it confirms Bash is ready. Reusing that live shell requires no further session approval.

### Commands and output

- Commands run once in the existing Bash shell and preserve working state such as the current directory. Each shell runs one invocation at a time. An overlapping request returns a busy result. Separate sessions can run independently.
- `run_command` waits up to 15 seconds by default. A wait of zero starts execution without waiting. The call returns early on completion or returns available command output with a continuation offset when the wait expires. Execution and output collection continue across client disconnects.
- Output reads are immediate and repeatable. Retained output and response sizes are bounded. Offsets count Unicode code points across the session and remain stable when older output is discarded. Reads before the retained range report the earliest available offset.
- Bifrost reports the actual exit code when Bash confirms completion. A nonzero code is a command result. If SSH drops and the outcome is uncertain, Bifrost reports the uncertainty without replaying the command. A replacement shell requires fresh approval.
- Any authenticated caller can interrupt the active command. Bifrost preserves output and confirms readiness before accepting another command. Interrupting an idle shell leaves it alone.
- Any authenticated caller can close a session. Closing releases the connection and may terminate active work.

### Sudo cache warm-up

A separate tool requests human approval through MCP form elicitation before warming the sudo cache. Other callers can use the shell while approval is pending. After acceptance, the tool reserves the same shell only if it is ready. A busy or closed shell produces an immediate result. Without acceptance, the remote sudo cache stays untouched.

Warm-up validates sudo credentials without running a caller-supplied command. The sudo password stays out of tool arguments, shell history, and captured output. If no sudo password is registered, warm-up tries noninteractive validation and returns an actionable error if it fails. Later commands can use `sudo -n` subject to the remote host’s sudo policy.

### Deferred decisions

WinRM, WinRM domain registration, and interactive terminal input are deferred. Exact tool schemas and SSH implementation details remain open.

## Run the SSH service

Install the dependencies with Python 3.13 or newer. Run registration and the
service under the same dedicated OS account. Run the MCP client under a
different account with access to the bearer token.

```sh
python -m pip install -r requirements.txt
python -m bifrost_mcp register REMOTE_USER --ssh-password --sudo-password
python -m bifrost_mcp serve
```

Set `BIFROST_TOKEN` in the service environment before starting it. Configure
your MCP client for `http://127.0.0.1:8765/mcp` with an Authorization bearer
header and form elicitation support. Registration without flags uses an empty
SSH password. Use `--key PATH` to import an unencrypted SSH private key. Run
`register` again to replace the stored credentials. Use `--state-dir PATH`
before the subcommand to select a private state directory.

After independently verifying a changed host key, run
`python -m bifrost_mcp forget-host HOST --port PORT`. The next approved login
pins the replacement key. The SSH endpoint needs Bash and PTY support.
Bifrost uses Bash's prompt hook and terminal settings to detect completion
and interrupt work, so commands should preserve those settings.

Password-backed `warm_sudo` validates through a dedicated SSH channel, then
checks whether the session can use the resulting cache. This requires a
remote policy that shares the timestamp across channels, such as
`timestamp_type=global`. Without a stored password, the tool attempts
noninteractive validation directly in the session.

## Test the SSH service

Run `python -m unittest discover -s tests -v` for the loopback handoff test.
Run `tests/compose/run.sh` with Docker Compose and the dependencies installed
in the active Python environment for the OpenSSH and sudo integration tests.
The fixture uses test-only credentials and a disposable SSH endpoint.
The two scripted clients can also run individually through
`python tests/handoff_agent.py --help`.

## Legacy installation and operation

The remainder applies **only to the tracked legacy implementation**, not to the first-release contract. These commands require the source, packaging, and scripts to be present in the checkout. They were retained from the existing documentation and checked against tracked source, not executed for this documentation change. Do not restore unrelated working-tree deletions merely to follow them.

### Requirements and local installation

- Python 3.11 or newer.
- Python packages `mcp[cli]`, `paramiko`, and `pywinrm`, as declared in the tracked requirements and packaging.
- The gopass CLI and GPG, installed and initialized in the OS environment that runs the legacy Bifrost process.

For legacy stdio integration, install in the same OS environment as the MCP client. If Codex or Hermes runs inside WSL, use a WSL virtualenv and WSL paths; if it runs natively on Windows, use a Windows virtualenv and Windows paths. This same-user legacy setup does not supply the planned service-user isolation boundary.

WSL/Linux:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip install -e .
.venv/bin/bifrost-mcp --help
.venv/bin/python -m bifrost_mcp --help
```

On Debian/Ubuntu, install `python3-venv` if virtualenv creation is unavailable. Windows PowerShell:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\bifrost-mcp.exe --help
.\.venv\Scripts\python.exe -m bifrost_mcp --help
```

### Legacy Codex registration

Use the installed console script to avoid dash-prefixed Python-argument parsing problems in MCP registration commands:

```bash
codex mcp add bifrost -- /path/to/bifrost-mcp/.venv/bin/bifrost-mcp
```

Windows PowerShell:

```powershell
codex mcp add bifrost -- C:\path\to\bifrost-mcp\.venv\Scripts\bifrost-mcp.exe
```

Equivalent Codex configuration belongs in the environment where Codex runs: `~/.codex/config.toml` in WSL/Linux or `%USERPROFILE%\.codex\config.toml` on Windows:

```toml
[mcp_servers.bifrost]
command = "/path/to/bifrost-mcp/.venv/bin/bifrost-mcp"
args = []
```

Windows command-path equivalent:

```toml
[mcp_servers.bifrost]
command = "C:\\path\\to\\bifrost-mcp\\.venv\\Scripts\\bifrost-mcp.exe"
args = []
```

### Legacy Hermes Agent registration

Hermes has a native MCP client. For the legacy stdio server, the tracked setup helper creates the virtualenv, installs Bifrost, checks gopass, registers the server, and writes runtime path settings to Hermes MCP configuration rather than `.env`:

```bash
scripts/setup-hermes-mcp.sh --profile lseng --home /home/hermes
```

The helper also accepts `--name` to change the server name. Explicit `--home` matters because profiles, containers, systemd units, and web UIs may launch MCP subprocesses with a profile-scoped or service-specific `HOME`. Use the home that owns the intended legacy gopass/GPG store. This selects a store; it does not establish first-release isolation.

The helper configures the equivalent of this non-secret runtime configuration:

```yaml
mcp_servers:
  bifrost:
    command: /home/hermes/mcp_servers/bifrost-mcp/.venv/bin/bifrost-mcp
    env:
      HOME: /home/hermes
      GNUPGHOME: /home/hermes/.gnupg
```

Do not put remote login passwords, GPG passphrases, or private keys in Hermes `.env` or `config.yaml`. Legacy Bifrost resolves them through its gopass store and GPG agent. Runtime paths such as `HOME`, `GNUPGHOME`, and an intentionally customized `PASSWORD_STORE_DIR` are configuration, not passwords; ensure the server process sees the correct paths.

Manual legacy registration, WSL/Linux:

```bash
hermes mcp add bifrost \
  --command /path/to/bifrost-mcp/.venv/bin/bifrost-mcp
```

Windows PowerShell:

```powershell
hermes mcp add bifrost `
  --command C:\path\to\bifrost-mcp\.venv\Scripts\bifrost-mcp.exe
```

Use the console script with no extra arguments. `hermes mcp add` connects for tool discovery and prompts which tools to enable; select the tools appropriate for the legacy workflow. For a named profile, apply the corresponding `hermes --profile <name> ...` prefix consistently. The active profile's config is used, not necessarily the default `~/.hermes/config.yaml`.

Verify registration:

```bash
hermes mcp test bifrost
hermes mcp list
```

After adding or changing registration, restart Hermes or run `/reload-mcp` in the active session. Hermes prefixes discovered names, for example `mcp_bifrost_create_ssh_session` and `mcp_bifrost_run_command`. These are legacy tool names, not evidence of first-release availability. See the [Hermes MCP documentation](https://hermes-agent.nousresearch.com/docs/user-guide/features/mcp) for current client configuration; Bifrost must still fail closed if the chosen client cannot perform form-mode elicitation.

### Running the legacy server directly

Legacy client-launched use defaults to stdio:

```bash
bifrost-mcp --transport stdio
```

The tracked CLI also accepts HTTP transports for local protocol debugging:

```bash
bifrost-mcp --transport sse --host 127.0.0.1 --port 8000
bifrost-mcp --transport streamable-http --host 127.0.0.1 --port 8000
```

The HTTP flags do not provide the required first-release authentication or isolation. Do not expose the legacy service across machines as if it implements the first-release security boundary.

Legacy idle cleanup defaults to one hour of inactivity and is configurable:

```bash
BIFROST_MCP_SESSION_IDLE_TIMEOUT_SECONDS=1800 bifrost-mcp
bifrost-mcp --session-idle-timeout-seconds 1800
```


### Legacy gopass setup

Install and initialize gopass in the environment running the server. Windows gopass alone does not configure a WSL/Linux server, and WSL/Linux gopass alone does not configure a Windows server.

```bash
# Debian/Ubuntu/WSL
sudo apt update
sudo apt install gopass gnupg
```

```bash
# macOS
brew install gopass gnupg
```

```powershell
# Windows-native legacy server
winget install gopass.gopass
# Alternative: choco install gopass
```

Initialize with a GPG identity; skip key generation if a usable key already exists:

```bash
gpg --full-generate-key
gpg --list-secret-keys --keyid-format=long
gopass init <gpg-key-id-or-email>
```

Verify the runtime environment:

```bash
command -v gopass
gopass ls
```

`gopass ls` must work before legacy credential resolution. If it works interactively but not from a client-launched server, check `PATH`, `HOME`, `GNUPGHOME`, `PASSWORD_STORE_DIR` if customized, and GPG-agent availability in the launched process. Start the client from the working shell or fix its launch environment. Restart Windows terminals/agents after installing gopass so PATH changes become visible. Do not solve unlock failures by putting passwords or passphrases in configuration or shell history.

### Legacy credential storage and CLI

Secret records live under `bifrost_mcp/...` in gopass. The stable user-facing credential slug is separate from the encoded storage path. Non-secret host metadata is indexed under `~/.config/bifrost_mcp/credentials.json`; default-account metadata is stored separately. The legacy store can discover existing records when rebuilding its metadata index.

Slug form:

```text
<purpose>://<username>@<canonical-host>
```

- Purpose is `ssh`, `sudo`, or `winrm`; canonical hosts are lowercase.
- Include `:<port>` for non-default SSH ports. WinRM omits conventional HTTP/5985 and HTTPS/5986 ports and includes other ports.
- SSH supports password and private-key records; keys are preferred when present. Sudo and WinRM use password records.
- Legacy WinRM MCP creation requires down-level `DOMAIN\user` usernames, not UPN `user@example.edu` usernames.

Examples and local operator commands:

```bash
# Read passwords through secure interactive prompts, not command arguments.
# SSH password setup also offers an optional matching sudo password.
bifrost-mcp credential add ssh://admin@example-host --password
bifrost-mcp credential add sudo://admin@example-host --password
bifrost-mcp credential add 'winrm://EXAMPLE\administrator@windows-host' --password

# Private key is read locally by the credential CLI.
bifrost-mcp credential add ssh://admin@example-host --key ~/.ssh/id_ed25519

# Metadata only, not secret values.
bifrost-mcp credential list --host example-host
bifrost-mcp credential list --host example-host --json
bifrost-mcp credential show ssh://admin@example-host

# Remove one record type from an exact slug.
bifrost-mcp credential remove ssh://admin@example-host --key
bifrost-mcp credential remove ssh://admin@example-host --password
```

The CLI can also read passwords from piped stdin for operator automation. Do not put a real password literal into a shell command, transcript, or history. `credential add` refuses to overwrite an existing record of the same type; intentional legacy rotation requires removing that record and adding the replacement.

The optional cross-transport default account is configured interactively:

```bash
bifrost-mcp credential set-default
```

It prompts for username, shared password, and SSH private-key material. Blank fields preserve existing values when updating. `credential list` displays the default separately and includes non-secret `default_credential` metadata with `--json`. Legacy session creation can omit username to use it; `use_default_credential=True` forces it and requires an explicitly supplied username to match. Otherwise a same-user default can be used when a host-specific credential is missing. SSH creation can attach default material to a host after connecting. Legacy WinRM creation does not verify a live connection, so attached metadata is not proof that login succeeded.


### Legacy GPG unlock and troubleshooting

Warm GPG agent from a real operator terminal without printing secret values:

```bash
export GPG_TTY=$(tty)
bifrost-mcp credential unlock
```

No-argument unlock prefers the configured default, otherwise it selects a deterministic host-bound credential. Optional filters:

```bash
bifrost-mcp credential unlock --host example-host --user admin
bifrost-mcp credential unlock --purpose ssh
bifrost-mcp credential unlock ssh://admin@example-host
```

A successful decrypt can warm the same GPG key for a bounded cache window; repeat unlock after expiry or reboot as needed. An example `~/.gnupg/gpg-agent.conf` for an interactive Linux environment is:

```conf
default-cache-ttl 1800
max-cache-ttl 7200
pinentry-program /usr/bin/pinentry-curses
```

Use the actual pinentry path for the host. Reload the operator's agent with:

```bash
gpgconf --kill gpg-agent
gpgconf --launch gpg-agent
```

If gopass is unavailable, install it in the server's OS environment and verify its PATH. If `gopass ls` fails, initialize or unlock the intended store and fix GPG configuration. If only client-launched execution fails, check inherited runtime paths and agent access. This is the legacy GPG workflow, not a chosen first-release startup unlock model.

### Legacy tools and operational differences

The tracked tools use these signatures; they are **not** the planned first-release API:

```text
list_credentials(host)
create_ssh_session(host, username=None, port=22, use_default_credential=False)
create_winrm_session(host, username=None, port=5985, use_ssl=False, auth="ntlm", use_default_credential=False)
list_sessions()
close_session(session_id)
run_command(session_id, command, timeout=30)
read_output(session_id, clear_buffer=True)
wait_for_output(session_id, pattern, timeout, regex=True, clear_buffer=True)
send_input(session_id, text)
send_control(session_id, key)
resize_session(session_id, width, height)
check_sudo_cache(session_id, timeout=10)
warm_sudo_cache(session_id, timeout=10, use_default_credential=False)
clear_sudo_cache(session_id, timeout=10)
upload_file(session_id, local_path, remote_path, create_parents=False)
download_file(session_id, remote_path, local_path, create_parents=False)
```

Older clients using `close_ssh_session` must use the tracked generic `close_session` instead. Legacy SSH session creation does not accept raw passwords or private keys through MCP, but its username/default-account parameters are not the first-release contract.


Legacy `run_command` sends script text and a completion sentinel through the existing SSH shell. If its waiting timeout expires, it returns partial output without interrupting the command. Legacy `send_control(session_id, "ctrl-c")` requests interruption. `send_input`, `wait_for_output`, and `send_control` support SSH prompts, installers, pagers, REPLs, and other terminal interaction; supported control keys are `ctrl-c`, `ctrl-d`, `ctrl-z`, `enter`, and `escape`. These are legacy capabilities, not additions to the first-release contract. Legacy reads and command handling can clear output, unlike the planned retained range buffer.


#### Legacy WinRM

Only creation, `run_command`, listing, and closure are supported. Interactive input/control, resize, buffered reads/waits, sudo helpers, and SFTP return `unsupported_operation` at the MCP layer. WinRM is not an interactive SSH PTY.

`use_ssl=False` with `port=5985` is the conventional HTTP endpoint. For the conventional HTTPS endpoint, set both `use_ssl=True` and `port=5986`; the flag does not change the port automatically, and an explicitly configured HTTPS endpoint may use another port. HTTPS uses certificate validation through the runtime's trusted CA configuration. Install private-PKI issuing CAs rather than disabling verification. Use Basic authentication only with HTTPS; do not assume the legacy implementation enforces that restriction. Legacy MCP creation accepts `ntlm` or `basic`; this does not choose future WinRM authentication/TLS settings.

Pass PowerShell script text directly to legacy `run_command`; do not wrap it in `powershell -Command ...`, because pywinrm already supplies the PowerShell wrapper and nesting can break quoting and `$_` expansion:

```powershell
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' |
  Select-Object DeviceID, Size, FreeSpace |
  ConvertTo-Json -Compress
```

An **operator-only manual verification**, not an automated agent test, can use an authorized Windows endpoint with a certificate trusted by the runtime. First add its credential through the secure CLI prompt, then make these legacy calls:

```text
create_winrm_session(host="windows-host", username="EXAMPLE\\administrator", port=5986, use_ssl=True, auth="ntlm")
run_command(session_id="...", command="hostname")
run_command(session_id="...", command="$PSVersionTable.PSVersion.ToString()")
send_input(session_id="...", text="test")
close_session(session_id="...")
```

Creation alone only checks local metadata in the legacy code. Verify real connectivity with successful command results, confirm `send_input` returns `unsupported_operation`, and confirm closure. Never record the password in commands, logs, or evidence. This does not test persistent runspace state; that requires the planned PSRP backend.

#### Legacy sudo and file transfer

For SSH sudo-cache use, optionally call `check_sudo_cache`, then `warm_sudo_cache` if needed. Bifrost resolves the same-user `sudo://...` password server-side, or a matching default password if no host-specific record exists. `use_default_credential=True` forces the matching default. Warming runs `sudo -S ... -v`; it does not enter a root shell. `clear_sudo_cache` runs `sudo -k`.

Legacy SFTP uploads/downloads handle files, not recursive directories, and refuse to overwrite destinations. `local_path` is local to the Bifrost server process, not necessarily the chat client. `create_parents=True` allows missing parent directories to be created; otherwise they are errors. Downloads require a full destination file path, not merely a directory:

```text
upload_file(session_id="...", local_path="/tmp/local.tgz", remote_path="/home/user/local.tgz", create_parents=False)
download_file(session_id="...", remote_path="/var/log/app.log", local_path="/tmp/app.log", create_parents=True)
```

These legacy operational instructions preserve existing capabilities without claiming their inclusion in Bifrost 2.0's six-tool core.
