# Security policy

## Supported versions

Security fixes are developed on `main` and released in the newest 1.0.x release. Only the latest release receives security support. Builds must match the exact MySQL patch release; a component built for another patch release is unsupported and may be unsafe to load.

## Report a vulnerability privately

Report vulnerabilities privately by emailing the component maintainer, [Alkin Tezuysal](mailto:alkin.tezuysal@gmail.com). Do not open a public issue, pull request, or discussion containing vulnerability details or a working reproduction.

Include the affected component and release, exact MySQL version and build, relevant non-secret configuration, impact, and steps to reproduce. Remove credentials, bearer tokens, customer data, and other secrets. The maintainers may ask for a private reproduction or a patched build to validate the report. Public disclosure should be coordinated with the maintainers after a fix is available.

## Security model

The guard and endpoint treat SQL supplied by an authenticated MCP account or bearer-token holder as untrusted. They are intended to contain that caller within the mapped MySQL account and the configured MCP policy. They do not contain a database administrator, an `MCP_ADMIN` holder, the operating-system account running `mysqld`, or another server component that bypasses audit events.

Database grants remain the primary access control. The guard supplements grants; it is not a substitute for them. In particular:

- Give MCP accounts only the databases and routines they need. Avoid `GRANT ALL`, global `SELECT`, `FILE`, write privileges, and `EXECUTE` on application schemas.
- Keep `mcp.read_only` and `mcp.deny_system_schemas` enabled, configure `mcp.allowed_schemas`, and set a nonzero `mcp.max_execution_time_ms` appropriate for the workload.
- Keep only the trusted tool pack in `mysql_mcp`. Review views, stored functions, and triggers for accesses that cross the intended schema boundary.
- Keep `component_reference_cache` available at server startup and verify after installation or restart that `SHOW STATUS LIKE 'mcp.%'` reports the guard. Components running SQL for MCP accounts must emit the connection audit events described in the deployment guide.
- Map endpoint tokens only to exact, locked-down `MCP_USER` accounts, never to administrators. Use random tokens, protect the token table, restrict network access, and require TLS off loopback.

`mcp.allowed_schemas` limits table access, not catalog metadata. Stored-function and trigger reads can escape schema enforcement because MySQL does not emit the table-access events the guard needs; use grants and carefully reviewed views to control those paths. Direct clients can supply their own tool-call attribution labels, so the account column—not the caller-supplied tool or request label—is the trusted identity in telemetry.

See [the component deployment guide](docs/MCP_COMPONENTS.md) for exact policy behavior, operational requirements, time-limit cancellation semantics, and known limitations.

## Scope

Reports about this repository's components, SQL tool pack, container entrypoint, and security tests are in scope. Vulnerabilities in MySQL Server, MySQL Router, mysql-mcp-server, or third-party dependencies should also be reported to their respective maintainers. Issues that require an already-privileged database or host administrator are generally deployment hardening rather than vulnerabilities in this project.
