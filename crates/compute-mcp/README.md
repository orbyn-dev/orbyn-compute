# compute-mcp

Local Model Context Protocol (MCP) server for Orbyn Compute.

## Responsibilities

- JSON-RPC 2.0 MCP server supporting `stdio` (newline-delimited) and strictly loopback HTTP (`127.0.0.1` / `[::1]`) via `orbyn-compute mcp`.
- One-click client registration via `orbyn-compute mcp setup <client>` (`claude_desktop`, `cursor`, `windsurf`, `antigravity`) and Desktop `Settings → MCP & Agents`, plus `orbyn-compute mcp print-config`.
- Synchronous inspection tools: `compute_nodes` (fleet capacities, limits, health) and `compute_plan` (dry-run placement & shard preview).
- Asynchronous E2E-encrypted job submission & management tools: `compute_run`, `compute_fanout`, `compute_dag`, `compute_status`, `compute_logs`, `compute_artifacts`, `compute_cancel`.
- Native MCP Tasks (`io.modelcontextprotocol/tasks`: `tasks/get`, `tasks/list`, `tasks/cancel`) and `notifications/progress`.
- Strict `<= 64 KiB` / `<= 400` lines decrypted log page enforcement so build logs stay bounded in agent context windows.
