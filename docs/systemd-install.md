# Install Bifrost MCP with systemd

From a trusted release checkout, run `bash install.sh` as your regular user.
The script builds the wheelhouse and launcher, then asks before invoking `sudo`.
If it prints a registration command, run that command and then run
`bash install.sh` again. You can remove the temporary launcher from the first
run after registration. Keep the final token printed on stdout private.

## Manual invocation

Use a Linux systemd host with `/usr/bin/python3` (3.13 or newer) and its venv/pip support. Obtain the release wheel and its dependency wheelhouse for that Python version and platform. To prepare a wheelhouse from a trusted release checkout on a matching build machine, run `python3 -m pip wheel --only-binary=:all: --wheel-dir wheelhouse .` as an unprivileged user. Use a clean wheelhouse per release, with one wheel per distribution.

Install the release CLI into a non-editable launcher venv at an absolute path that the service account can traverse and read (including the wheel files if needed for subsequent installation). For example, from a shared release directory:

```sh
python3 -m venv ./launcher
./launcher/bin/python -m pip install --no-index --find-links ./wheelhouse ./wheelhouse/bifrost_mcp-2.0.0-py3-none-any.whl
./launcher/bin/bifrost mcp install --wheelhouse ./wheelhouse
```

**Root trust boundary:** Before following the printed elevation command, verify the exact launcher, its Python environment, and every wheel against a trusted release source. Protect their paths from changes by untrusted users. `--trust-release` is an explicit acknowledgment that invoking the launcher with `sudo` already executes its Python code as root, and that staged wheels are trusted as root. Do not elevate an editable checkout or an environment writable by an untrusted account. Use absolute launcher paths, not `sudo bifrost` through `PATH`.

On the first elevated run the installer creates the non-root `bifrost-mcp` account and its private state directory, then prints a registration command. Replace `REMOTE_USER` and run it as shown, choosing password flags or `--key PATH` to match your SSH setup. The release launcher and any key supplied to registration must be readable by the service account. Rerun the same elevated installer after registering.

The service binds to `http://127.0.0.1:8765/mcp`. Use the token printed on stdout as the MCP client's Authorization bearer token. Treat stdout as secret. The installer keeps the token in `/etc/bifrost-mcp/service.env` (root-only), separate from `/opt/bifrost-mcp` and the unit in `/etc/systemd/system`. Credentials and host pins remain in `/var/lib/bifrost-mcp`.

To replace an installation, use the new release's launcher and wheelhouse. If the application tree or unit already exists, the installer asks once; Enter or EOF declines. Replacement of a running service ends open SSH sessions. An approved replacement retains existing credentials, pins, and token. Startup failures do not print the token; inspect `journalctl -u bifrost-mcp.service`. A failed startup may leave the replacement installed and enabled; correct the cause or rerun with a known-good release.
