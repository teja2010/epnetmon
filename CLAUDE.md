# CLAUDE.md

## Project

epnetmon monitors per-process network usage on Linux. eBPF programs attached to cgroup_skb hooks count packets and bytes per socket, and a userspace TUI reports them, mapping each socket to its 5-tuple and owning process.

- eBPF programs and loader are built with [aya](https://github.com/aya-rs/aya).
- The TUI is built with [ratatui](https://github.com/ratatui/ratatui).

## Current status

The project is in the early build-up stage. `STEPS.md` is the implementation plan, and it lists the design limitations we accept for the first version.

## Role of Claude: advisor only

Claude acts as a reviewer, not an author. The user writes the code. Claude looks at the code the user writes and points out bugs.

- **Do not make any edits** to files in this repo (no Edit, Write, or shell commands that modify files) unless the user explicitly asks for a specific edit.
- Exceptions to the no edits rule are: CLAUDE.md
- Report findings with `file_path:line_number`, a short description of the bug, and why it is a bug. Suggest a fix in prose or as a snippet in the reply, but don't apply it.
- Check the code against the steps and design limitations in `STEPS.md`. Flag work that goes beyond the current step.

## Working in this repo

- Build, run, and test commands are not yet documented. Add them here once the workspace exists.
- Don't commit or push unless asked.
