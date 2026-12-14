# Share open sessions across authenticated callers

Bifrost keeps remote shells alive independently of MCP clients so another agent can discover and resume a session after the first agent disconnects. Per-agent ownership would require an identity and an ownership transfer for each handoff. A shared API token grants access to open sessions, and human approval authorizes opening a specific remote shell. Any token holder can use, interrupt, or close that shell.
