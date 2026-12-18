# Bifrost MCP installer

This extends [the systemd deployment decision](adr/0002-support-systemd-for-unattended-deployment.md). Foreground execution and existing SSH registration behavior remain supported.

- The operator chooses a trusted release checkout and runs `bash install.sh`. The script builds the release wheelhouse and launcher without root, then asks before invoking the bundled `bifrost mcp install` command with `sudo`. The underlying command remains available for manual use and does not compare versions.
- Install the application and dependencies under `/opt/bifrost-mcp` and the system unit at `/etc/systemd/system/bifrost-mcp.service`. Both are root-owned. The service runs as the dedicated non-root `bifrost-mcp` account and binds to loopback by default. The account owns its private state directory (`/var/lib/bifrost-mcp`, mode `0700`).
- If either install artifact exists, ask once: “We found that you might have a previous version or leftover artifacts from a previous version. Do you want to replace those?” Default to No; a decline changes nothing. On approval, replace whichever artifacts exist and install the complete pair. Warn before confirmation if replacing a running service will end open SSH sessions.
- Before installing or replacing either artifact, check for registered credentials. If missing, create the account and private state directory if needed, print the exact command to register using the chosen release as `bifrost-mcp` against that state directory, and exit without installing or replacing the artifacts. The operator registers and reruns the installer. Do not collect SSH credentials in the installer.
- Store the bearer token in a root-only systemd environment file outside the replaceable application tree. Generate one only if none exists. Preserve existing tokens, registered credentials, and SSH host pins on replacement.
- Reload systemd, enable the unit at boot, and start it (restart it if already running). Only report success and print the active token to stdout after confirming the service is running. Treat installer stdout as secret.

## Acceptance checks

- A non-root invocation exits with elevation instructions and makes no changes.
- A first run without credentials prints a usable registration command and leaves the application and unit absent; after registration, rerunning completes installation and prints the token.
- A directory-only, unit-only, or complete prior install triggers exactly one replacement question. Declining leaves the host unchanged. Approving produces both artifacts without changing credentials, host pins, or an existing token.
- A completed install leaves the unit enabled and running as `bifrost-mcp`. A startup failure reports failure and does not print the token.
