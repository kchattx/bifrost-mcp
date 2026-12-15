# Share open sessions across authenticated callers

Bifrost keeps remote shells alive independently of MCP clients so another agent can discover and resume a session after the first agent disconnects. Per-agent ownership would require an identity and an ownership transfer for each handoff. A shared API token grants access to every Bifrost tool. Any token holder can open a session or use, interrupt, or close any open session.

The original design used MCP form elicitation for opening sessions and warming the sudo cache. Harness support fell short of what those flows needed, so the harness now owns tool permission prompts and restrictions. A client that sends a valid token directly to Bifrost receives the same tool access.
