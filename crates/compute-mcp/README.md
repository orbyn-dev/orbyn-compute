# compute-mcp

Local Model Context Protocol (MCP) server for Orbyn Compute.

Owns:
- JSON-RPC 2.0 MCP server supporting `stdio` (newline-delimited) and strictly loopback HTTP (`127.0.0.1` / `[::1]`).
- Synchronous inspection tools (`compute_nodes`, `compute_plan`).
- Asynchronous E2E-encrypted job submission & management tools (`compute_run`, `compute_fanout`, `compute_dag`, `compute_status`, `compute_logs`, `compute_artifacts`, `compute_cancel`).
- Native MCP Tasks (`io.modelcontextprotocol/tasks`: `tasks/get`, `tasks/list`, `tasks/cancel`) and `notifications/progress`.
- Strict `<= 64 KiB` / `<= 400` lines decrypted log page enforcement.
