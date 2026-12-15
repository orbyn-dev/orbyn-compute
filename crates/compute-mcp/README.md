# compute-mcp

Local Model Context Protocol (MCP) server for Orbyn Compute. See [docs/architecture.md](../../docs/architecture.md) and [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc) for full product-line architecture and setup.

## Connect an agent

[Install the CLI and sign in](../../docs/setup.md) as a client on the agent's
machine. Run `orbyn-compute nodes`, then `orbyn-compute mcp print-config`.
Use the generated configuration in your MCP client. Confirm `compute_nodes`
shows the expected fleet before submitting anything. Only allow trusted
agents access to your session and local files. See [agent changes](../../docs/agent-changes.md)
and [verification and optimization](../../docs/compute-throughput.md).

## Responsibilities

- JSON-RPC 2.0 MCP server supporting `stdio` (newline-delimited) and strictly loopback HTTP (`127.0.0.1` / `[::1]`) via `orbyn-compute mcp [--stdio | --http 127.0.0.1:<port>]`, plus `orbyn-compute mcp print-config` (one-click configuration for `Claude Desktop`, `Cursor`, `Windsurf`, and `Antigravity` is provided in Desktop `Settings → MCP & Agents` via `compute_node::mcp_setup`).
- Synchronous inspection tools: `compute_nodes` (fleet capacities, limits, health) and `compute_plan` (dry-run placement & shard preview).
- Asynchronous E2E-encrypted job submission & management tools: `compute_run`, `compute_fanout`, `compute_dag`, `compute_status`, `compute_logs`, `compute_artifacts`, `compute_cancel`.
- Native MCP Tasks (`io.modelcontextprotocol/tasks`: `tasks/get`, `tasks/list`, `tasks/cancel`) and `notifications/progress`.
- Strict `<= 64 KiB` / `<= 400` lines decrypted log page enforcement so build logs stay bounded in agent context windows.
