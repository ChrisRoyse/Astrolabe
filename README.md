# Astrolabe

A small MCP server that gives any AI model the most understanding of a codebase for the fewest tokens, using almost no memory.

It sits beside an unmodified [`codebase-memory-mcp`](https://github.com/DeusData/codebase-memory-mcp) and reads its code graph. Answers are compact packets built to a token budget. Each fact carries a receipt, and each answer a typed status.

**Status:** M4, the first usable release. Eleven tools over stdio MCP: `orient`, `locate`, `explain`, `context`, `trace`, `history`, `impact`, `check`, `record`, `open`, `query`. One process, about 4 MB idle, no GPU. Measurements are on the milestone issues.

```
cargo build --release                      # needs codebase-memory-mcp 0.12.1 installed
astrolabe index <path-to-repository>       # the base indexes, then Astrolabe enriches
astrolabe call orient '{}'                 # one tool from the shell, run inside the repository
astrolabe                                  # serve MCP on stdio; point your client at this binary
```

- Requirements: [`docs/PRD.md`](docs/PRD.md)
- Working rules: [`AGENTS.md`](AGENTS.md)
- Current state: the pinned issues
