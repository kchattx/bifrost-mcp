# Support systemd for unattended deployment

The first release supports one unattended deployment: a Linux systemd system service running under a dedicated, non-root `bifrost-mcp` account, separate from the agent's OS account. This keeps registered SSH credentials outside the agent's OS account while providing boot startup and crash recovery without requiring a container runtime. Foreground execution remains available for development and troubleshooting; production containers and other service managers are outside the initial support scope.
