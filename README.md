# Bifrost MCP

Bifrost gives agents authorized access to persistent remote shells while keeping remote login credentials outside their reach. A [session](GLOSSARY.md) is a live remote shell the agent can return to across tool calls and client reconnects.

## First-release contract

The first release supports SSH with Bash.

### Service access

Bifrost runs as a standalone MCP Streamable HTTP service and binds to loopback by default. Every request requires the shared API token in the `Authorization: Bearer …` header. A valid token authorizes every tool, including session creation and sudo cache warm-up, subject to normal request and session validation. Configure any prompts or tool restrictions in the harness. Clients that call Bifrost directly with the token have the same tool access.

Bifrost tracks remote shells independently of MCP clients. Any authenticated caller can list and use any open session without an individual agent identity or ownership check. The session list identifies each shell by its session ID, target, and current state. See [the shared session access decision](docs/adr/0001-share-open-sessions.md).

### Credentials and session creation

A local CLI lets the user register and rotate credentials in storage inaccessible to the agent’s OS account. Registration requires one default remote username. An SSH password or key and a sudo password are optional. With neither an SSH password nor a key registered, Bifrost attempts SSH authentication with an empty password. Remote login secrets stay out of MCP arguments, results, logs, and errors.

1. The agent supplies the SSH host and may supply a port. Bifrost uses the registered username and gives an actionable error if the agent supplies a conflicting username.
2. Bifrost attempts SSH after validating the authenticated request and resolving the connection details. It accepts a previously unseen SSH host key and records it for that host and port after successful login. A changed key blocks the connection until the user verifies the change and updates local trust.
3. Bifrost returns the session once it confirms Bash is ready.

### Commands and output

- Commands run once in the existing Bash shell and preserve working state such as the current directory. Each shell runs one invocation at a time. An overlapping request returns a busy result. Separate sessions can run independently.
- `run_command` waits up to 15 seconds by default. A wait of zero starts execution without waiting. The call returns early on completion or returns available command output with a continuation offset when the wait expires. Execution and output collection continue across client disconnects.
- Output reads are immediate and repeatable. Retained output and response sizes are bounded. Offsets count Unicode code points across the session and remain stable when older output is discarded. Reads before the retained range report the earliest available offset.
- Bifrost reports the actual exit code when Bash confirms completion. A nonzero code is a command result. If SSH drops and the outcome is uncertain, Bifrost reports the uncertainty without replaying the command. The caller can explicitly request a replacement session.
- Any authenticated caller can interrupt the active command. Bifrost preserves output and confirms readiness before accepting another command. Interrupting an idle shell leaves it alone.
- Any authenticated caller can close a session. Closing releases the connection and may terminate active work.

### Sudo cache warm-up

An authenticated caller explicitly requests warm-up with `warm_sudo`. The tool reserves the existing shell if it is ready. A busy or closed shell produces an immediate result and leaves the remote sudo cache untouched.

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
header. Configure any tool permission prompts in the client harness.
Registration without flags uses an empty
SSH password. Use `--key PATH` to import an unencrypted SSH private key. Run
`register` again to replace the stored credentials. Use `--state-dir PATH`
before the subcommand to select a private state directory.

After independently verifying a changed host key, run
`python -m bifrost_mcp forget-host HOST --port PORT`. The next successful login
pins the replacement key. The SSH endpoint needs Bash and PTY support.
Bifrost uses Bash's prompt hook and terminal settings to detect completion
and interrupt work, so commands should preserve those settings.

Password-backed `warm_sudo` validates through a dedicated SSH channel, then
checks whether the session can use the resulting cache. This requires a
remote policy that shares the timestamp across channels, such as
`timestamp_type=global`. Without a stored password, the tool attempts
noninteractive validation directly in the session.

## Run with Docker Compose

Register credentials on the host first using the CLI above. Compose mounts
the existing state directory and runs the container as its owner, so the
same credentials and SSH host pins work in both modes.

Copy `.env.example` to `.env`, set `BIFROST_UID` and `BIFROST_GID` from
`id -u` and `id -g`, and set `BIFROST_TOKEN` to a generated token.
Restrict access with `chmod 600 .env`. Compose reads it automatically.

```sh
docker compose up --build -d
docker compose logs bifrost
```

The MCP endpoint is `http://127.0.0.1:8765/mcp`. Configure the client with
the bearer token from `.env`. Set `BIFROST_PORT` in that file to change the
host port or `BIFROST_STATE_DIR` to mount a different state directory.
Run `docker compose down` to stop the service. The state directory stays
on the host.

## Test the SSH service

Run `python -m unittest discover -s tests -v` for the loopback handoff test.
Run `tests/compose/run.sh` with Docker Compose and the dependencies installed
in the active Python environment for the OpenSSH and sudo integration tests.
The fixture uses test-only credentials and a disposable SSH endpoint.
The two scripted clients can also run individually through
`python tests/handoff_agent.py --help`.

## Legacy release

WinRM, gopass, and the earlier client setup scripts are documented in the
[legacy README](https://github.com/kchattx/bifrost-mcp/blob/6f2a23d90ddf4e55c9bb9b99fc5019b7b13b98a7/README.md).
