# Astrolabe

A small MCP server that gives any AI model the most understanding of a codebase for the fewest tokens, using almost no memory.

It sits beside an unmodified [`codebase-memory-mcp`](https://github.com/DeusData/codebase-memory-mcp) and reads its code graph. Answers are compact packets built to a token budget. Each fact carries a receipt, and each answer a typed status.

**Status:** M4 closed, the first usable release. Twelve tools over stdio MCP: `orient`, `locate`, `explain`, `context`, `trace`, `history`, `impact`, `check`, `diagnose`, `record`, `open`, `query`. One process, about 4 MB idle and 20 MB while serving the largest test repository, no GPU. `astrolabe ensure` indexes the repository you are in if it is new or has changed. For the Pi coding harness there is an extension, [`harness/pi/astrolabe.ts`](harness/pi/astrolabe.ts), that reads each turn of the agent and puts the index's answer in front of its next one. Measurements are on the milestone issues.

```
cargo build --release                      # needs codebase-memory-mcp 0.12.1 installed
astrolabe index <path-to-repository>       # the base indexes, then Astrolabe enriches
astrolabe call orient '{}'                 # one tool from the shell, run inside the repository
astrolabe                                  # serve MCP on stdio; point your client at this binary
```

- Requirements: [`docs/PRD.md`](docs/PRD.md)
- Working rules: [`AGENTS.md`](AGENTS.md)
- Current state: the pinned issues

## License

Astrolabe is source-available under the
[PolyForm Noncommercial License 1.0.0](LICENSE.md). Personal, research,
hobby, educational, charitable and government use is free. **Any commercial
use, including any use by or for a for-profit business, needs a paid
commercial license.** Contact [ChrisRoyse](https://github.com/ChrisRoyse).

Versions published before this change were offered under Apache-2.0.
