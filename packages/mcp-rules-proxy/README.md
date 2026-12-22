# mcp-rules-proxy

A standalone, manifest-driven **Model Context Protocol (MCP) stdio policy proxy** that enforces owner-defined spend limits, borrow caps, counterparty allowlists, and rate limits *before* tool calls reach an upstream MCP server.

## Features
- **Zero blockchain SDK lock-in** — depends only on `@noble/ciphers` and Node.js built-ins; driven entirely by a JSON tool manifest (`examples/sample-manifest.json`).
- **Sealed limits at rest** — spend caps, borrow caps, and rate/term ceilings are encrypted with XChaCha20-Poly1305 (`init` reads limits from stdin and seals them under a local `0600` key).
- **Two-phase confirm for resolved amounts** — for tools whose spend is resolved by the upstream server (e.g., loan repayments), the upstream calls back `mcp-rules/confirm` so the proxy enforces caps before execution.
- **Unsent rollback** — failed upstream calls marked `mcp-rules/unsent` release their rate and spend reservations.
- **Tamper-evident audit log** — every decision is appended to a SHA-256 hash-chained `decisions.log.jsonl` verifiable via `mcp-rules-proxy verify-log`.

## Quickstart

```bash
npm install
npm run build

# Initialize a policy + sealed limits from stdin
RULES_STATE=./state node dist/src/cli.js init examples/sample-policy.json < limits.json

# Run in front of any MCP stdio server
RULES_STATE=./state node dist/src/cli.js proxy -- node your-mcp-server.js

# Verify the hash-chained decision log
RULES_STATE=./state node dist/src/cli.js verify-log
```

## Build & Test

```bash
npm install
npm run typecheck
npm run build
npm test
```

## License

Dual-licensed under [MIT](../../LICENSE-MIT) or [Apache-2.0](../../LICENSE-APACHE).
