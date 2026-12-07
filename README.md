# Astrolabe

A small MCP server that gives any AI model the most understanding of a codebase for the fewest tokens, using almost no memory.

It sits beside an unmodified [`codebase-memory-mcp`](https://github.com/DeusData/codebase-memory-mcp) and reads its code graph. Answers are compact packets built to a token budget. Each fact carries a receipt, and each answer a typed status.

**Status:** M1. The binary serves `open` and `query` over stdio MCP. Current state is in the context issues.

- Requirements: [`docs/PRD.md`](docs/PRD.md)
- Working rules: [`AGENTS.md`](AGENTS.md)
- Current state: the pinned issues
