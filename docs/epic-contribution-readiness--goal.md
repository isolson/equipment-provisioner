# Epic: Contribution Readiness (governance + hard-blocking conformance gates)

## Goal

Let outside humans **and coding agents** open conformant PRs against this public repo without a maintainer holding their hand. Two halves:

1. **Make the rules discoverable** — one contribution entry point that routes to the standards we already wrote (`AGENTS.md`, `CLAUDE.md`, `docs/HANDLER_DEVELOPMENT.md`, `STANDARDS.md`).
2. **Make the rules mechanical** — turn every architecture rule and "common mistake" into a **required, hard-blocking CI gate**, so a contributor (especially an agent) gets fast, deterministic feedback instead of relying on a reviewer's memory.

The bar: a contributor goes from zero to a conformant PR using only `CONTRIBUTING.md` + its links, and **every** bullet in `CLAUDE.md` → "Common Mistakes to Avoid" is covered by either a recipe or a CI gate.
