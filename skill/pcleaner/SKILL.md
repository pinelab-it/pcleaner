---
name: pcleaner
description: "Find what takes space on this Mac and clean developer junk, caches and old toolchains safely with the pcleaner CLI. Use when the user asks why the disk is full, what takes space, how to free space, or wants to clean caches, node_modules, build folders, old SDKs or AI models. Also use when they want pcleaner tuned to their machine (personal cleanup rules)."
argument-hint: "[scan | clean | tune]"
---

# pcleaner

pcleaner is a fast macOS disk cleaner. It scans the home folder in ~2 s (the whole disk with `--full` in ~7 s), finds cleanable folders (project build output and dependencies, developer caches, old SDK versions, AI models, app and system caches), and cleans them with safety checks. You drive it through its JSON interface. The user can also run `pcleaner` themselves for the interactive screen.

If `pcleaner` is not on PATH, tell the user to install it (see the project README) and stop.

## Ground rules

- **Never delete without the user's explicit go-ahead for that exact plan.** Always show the plan first: a run without `--yes` deletes nothing.
- Never force protected paths. pcleaner refuses to from the CLI; the interactive screen is the only place to force one, and only the user should do that.
- Treat `projects:deps` (installed dependencies), `ai:*` (AI models), `other:*` (Docker, Trash), `stale:*`, `privacy:*`, `security:*`, `dev:maven` and anything with `needs_admin: true` as things to clean only when the user asks for them by name. Re-downloading them can be slow or lose state.
- For `stale:*`, `privacy:*` and `security:*` show the user every individual item before cleaning (each has `to_trash: true`: removals go to the Trash). For `security:secrets` warn that a flagged file might be the only copy of a key or credential; the Trash brings it back, but say it first. `security:*` findings that appear under `protected` with `forceable: false` are report-only (loose SSH-key permissions with a `chmod` fix, root-owned launch items, macOS-protected paths): describe them and the fix, never try to delete them.
- Never run pcleaner with `sudo`. System folders ask for the password themselves, in the user's own terminal.
- Report sizes in human units (GB/MB), and say what happens after cleaning (each category's `after` field).

## 1. Scan and explain

```sh
pcleaner --list --json            # home folder
pcleaner --list --json --full     # whole disk
pcleaner --list --json --min-mb 50   # list smaller folders under "usage" too
```

What the JSON contains:

- `categories[]`: what can be cleaned.
  - `key`, `title`, `what`, `after`, `found_bytes`, `default_on`;
  - `method`: `delete`, or `command` with the tool's own cleanup command;
  - `to_trash`: `true` when removals go to the Trash (stale files, personal data, security findings);
  - `items[]`: the paths, with `bytes`;
  - `protected[]`: with `reason`; `forceable: false` means never removed.
- `usage.entries[]`: every folder or file of at least `min_bytes`, with `bytes` and `cleanable_bytes` (what pcleaner can clean inside it).
- `disk`: `total_bytes`, `free_bytes`, `used_bytes`, `measured_bytes`, `macos_volumes_bytes` (boot, recovery and swap volumes, never cleanable).
- `scan.full_disk_access`: when false, app containers, Mail, Messages, Photos and the Trash can't be measured. Only the user can grant this, in System Settings → Privacy & Security → Full Disk Access (add their terminal app).
- `rules_error`: a problem in the user's personal rules file.

Summarize for the user in three parts:
- **Where the space goes:** the biggest `usage` entries.
- **What's cleanable:** categories sorted by `found_bytes`, with `what` and `after`.
- **Safe now vs. ask first:** default-on categories versus the "ask first" ones above.

## 2. Clean

```sh
pcleaner clean <key> [<key>...] --json              # plan only: deletes nothing
pcleaner clean <key> [<key>...] --exclude <path>    # leave specific paths alone
pcleaner clean --defaults --json                    # every category selected by default
pcleaner clean <key> [<key>...] --yes --json        # really clean, after the user said yes
```

The workflow:
1. Show the plan: categories, sizes, the biggest paths, and anything `skipped` (for example an app that's running).
2. Ask for confirmation.
3. Run with `--yes`.
4. Report `freed_bytes`, `disk_free_gained_bytes` and any `errors`.

Steps with `method` set to a command run the tool's own cleanup (for example `uv cache clean`). Their `freed_bytes` is measured before and after.

## 3. Tune pcleaner to this Mac (personal rules)

Personal rules live in `~/.config/pcleaner/rules.toml`, on this Mac only. **Never put them in the pcleaner repository**: they describe the user's machine. Create the file with `pcleaner rules init`, and check it with `pcleaner rules` (or `pcleaner rules --json`). The check shows what every rule matches, with sizes.

How to find candidates:

1. Run `pcleaner --list --json --min-mb 200`. Look at `usage.entries` with a high `bytes` and `cleanable_bytes` of 0, starting with dot-folders and `~/Library/Application Support/*`.
2. Investigate each one. List it (`ls`, `du -sh <dir>/*`), check what tool owns it, and confirm from the tool's documentation whether it's:
   - a **cache**: re-created or re-downloaded automatically → a `[[cache]]` rule;
   - a **folder with one subfolder (or one file) per version**, where only the newest is used → a `[[versions]]` rule (`files = true` for files);
   - **user data or a working install** (models the user trained, toolchains in use, app libraries, game files) → leave it alone. If another rule matches it, add a `[[protect]]` rule.
3. Propose the rules to the user, with what each would free and what happens afterwards. Write them only after the user agrees. Then run `pcleaner rules` to confirm the matches and sizes.

Rule format:

```toml
[[cache]]
key = "tool-cache"            # becomes category "local:tool-cache"
title = "Tool cache"
what = "What it is."
after = "What happens after cleaning."
paths = ["~/.tool/cache/*"]   # globs; prefer the cache's children (…/*), not the folder itself
group = "dev"                 # dev | ai | system | other
default_on = false            # leave false unless the user wants it in every cleanup
app = "tool"                  # optional: skipped while this process runs
command = ["tool", "cache", "clean"]   # optional: prefer the tool's own cleanup command

[[versions]]
path = "~/.tool/sdks"         # glob allowed
kind = "versions"             # versions (35.0.0) | prefixed (name-1.2.3) | newest (by date)
files = false                 # true when each version is one file/symlink (e.g. a binary per version)

[[protect]]
path = "~/.tool/models"
reason = "needed offline"
```

pcleaner only deletes inside the home folder. It never touches Documents, Desktop, Downloads, Pictures, Movies, Music, `~/.ssh`, `~/.gnupg`, `~/.aws` and similar, whatever a rule says. `pcleaner rules` marks such matches as skipped.

If a rule is general (a standard location of a public tool, the same on every Mac) and the user wants to share it, it can be suggested to the pcleaner project as a built-in rule (`src/caches.rs` / `src/toolchains.rs`). Only do that with the user's approval, and never with personal paths.
