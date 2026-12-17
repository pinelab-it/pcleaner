# pcleaner

**See what's eating your Mac's disk, and clean what developer tools, AI models and apps leave behind, from one fast terminal screen.**

pcleaner scans your whole home folder in about 2 seconds (or your whole disk in about 7). It finds every `node_modules`, build folder, tool cache, old SDK version and app cache — plus stale user files, leftover app data, your own activity data, and background items worth a security look. It shows how much each one takes and lets you clean exactly what you pick: one path, one category, or everything. Nothing is deleted until you've seen the complete list and pressed `y`; stale files, personal data and security findings always go to the Trash instead.

```
 ◆ pcleaner   85.6 GB free of 245.1 GB   home folder 58.9 GB
   Found 6.0 GB you can free.  Selected: 3.6 GB in 11 categories   (scanned in 2.2s, 44 projects)

     What can be cleaned                                Found      Size │  Gradle caches   986.9 MB
   ◐ PROJECTS                                                  4.9 GB │
   ●   Project build output & caches                 11 paths  1.0 GB │  What   Gradle's dependency and build caches,
   ○   Project dependencies                           5 paths  3.9 GB │         downloaded Gradle versions, JDKs…
   ● DEVELOPER CACHES                                          3.3 GB │  After  The next Gradle/Android build is slower once.
   ●   NuGet packages                                  1 tool  1.4 GB │  How    deletes permanently
   ●   Gradle caches                                  3 paths 986.9 MB│
   ○   Older SDK & toolchain versions                 4 paths 734.3 MB│  3 locations found
   ○ AI MODELS (NEVER PRE-SELECTED)                            8.1 GB │  ●  509.9 MB  ~/.gradle/jdks
   ◐ SYSTEM & APP CACHES                                     540.6 MB │  ●  441.8 MB  ~/.gradle/wrapper/dists
   ●   User app caches & logs                     2 paths ⚠5 540.3 MB │  ●   35.2 MB  ~/.gradle/daemon

 space select   a all/none   enter pick paths   c review & clean   u disk usage   r rescan   F full disk   q quit
```

## Why

- **Fast.** One parallel walk of the disk (Rust + rayon) does everything at once: finds projects, measures every folder, and builds the disk-usage tree. Results appear while it runs.
- **Clear.** Every category says what it is, what happens after cleaning, and how it's cleaned. Every path can be opened, picked or dropped.
- **Safe by default.** It checks Git before touching anything in a project. Protected paths are never selected for you, and if you force one it goes to the Trash. Every path is re-checked right before it's deleted. Dry run is one key away.
- **Batteries included.** It ships Mole's 437 cleanup rules for app, browser and system caches, plus rules for developer toolchains.

## Install

With Homebrew (Apple Silicon and Intel):

```sh
brew install pinelab-it/tap/pcleaner
```

Or build from source (Rust 1.86+):

```sh
git clone <this repo> && cd pcleaner
cargo build --release
cp target/release/pcleaner /usr/local/bin/    # or: alias pcleaner="$PWD/target/release/pcleaner"
```

## Usage

```sh
pcleaner              # interactive, scans your home folder
pcleaner --full       # scan the whole startup disk (Applications, Library, /opt, /usr…)
pcleaner --dry-run    # go through a cleanup without deleting anything
pcleaner --list       # print disk usage and what can be cleaned, then exit (deletes nothing)
pcleaner --list -v    # …with every path and every protected path
```

Don't run it with `sudo`. When you clean system folders, pcleaner asks for your admin password itself.

### Keys

| Screen | Key | Action |
|---|---|---|
| Overview | `space` | select a category (on a group header: the whole group) |
| | `enter` | open the category's paths |
| | `a` | select all / none |
| | `c` | review & clean |
| | `u` | disk usage |
| | `F` | switch between home folder and full disk |
| | `r` / `q` | rescan / quit |
| Path list | `space` | select / unselect one path (protected ones too) |
| | `a` | all / none (normal paths only) |
| | `enter` / `esc` | back |
| Disk usage | `enter` / `→` | open folder |
| | `←` / `backspace` | up one level |
| | `o` | show in Finder |
| | `P` | open Full Disk Access settings |
| Review | `y` | clean |
| | `d` | dry run (check everything, delete nothing) |
| | `n` | back |

Marks: `●` selected, `◐` partly selected, `○` not selected, `⚠` protected (selecting it forces it to the Trash), `✗` locked (never removed).

## What it finds

| Group | Examples | Default |
|---|---|---|
| **Projects** | Build output and tool caches (`.next`, `dist`, `build`, `target`, `__pycache__`, `.gradle`, `.expo`, `.angular`…) in every project anywhere in your home folder | ● |
| | Installed dependencies (`node_modules`, `.venv`, `Pods`, `.dart_tool`, `.terraform`…) | ○ |
| **Developer caches** | uv, npm, pnpm, yarn, bun, pip, Homebrew, Cargo, Go, Gradle, NuGet, Dart/Flutter, Scala/Kotlin-Native, PlatformIO, CocoaPods, Xcode DerivedData, simulator caches, editor caches and logs, toolchain download archives | ● |
| | Maven repository, Xcode device support | ○ |
| | **Older SDK & toolchain versions** next to a newer one: Android build-tools/NDK/platforms, Arduino cores and tools, ESP-IDF tools, .NET SDKs, Godot export templates, VS Code/Cursor extensions, Playwright browsers, old JetBrains and Android Studio settings, old Claude Code binaries. The newest version is always kept | ○ |
| **AI models** | Hugging Face, Ollama, LM Studio, PyTorch/Whisper | ○ |
| **System & app caches** | App caches and logs, browser caches, macOS app caches (Mole's rules) | ● |
| | **Leftover browser app copies**: the code-sign clones Chrome, Edge, Brave… leave in `/var/folders/…/X/` (one whole browser per launch, often 100+ GB). The copy the running browser uses, and any made in the last hour, are kept | ● |
| | Old system caches, logs and crash reports in `/Library` and `/private/var` (asks for your admin password) | ○ |
| **Stale files** | Old installers (`.dmg`, `.pkg`, `.zip`…) in Downloads and Desktop, untouched downloads, leftover data of uninstalled apps (LaunchServices cross-check), old iPhone/iPad backups, dependencies of projects dormant for 6+ months, broken symlinks | ○, Trash |
| **Personal data** | Shell and REPL histories, macOS's recent-item lists and download log, browser history and cookies per profile. Never passwords, bookmarks or extensions; browsers are skipped while running | ○, Trash |
| **Security findings** | Background agents (LaunchAgents/LaunchDaemons) whose program is gone or unsigned, runs from a temp folder, runs a script or an inline shell command that downloads or decodes code, or uses an Apple-style name without being signed by Apple; stray key and credential files in Downloads/Desktop/Documents; SSH keys readable by others (report only, with the fix) | ○, Trash |
| **Other** | Docker unused data, the Trash | ○ |

For tools with their own cleanup command (`uv cache clean`, `npm cache clean`, `pnpm store prune`, `brew cleanup`, `dotnet nuget locals all --clear`, `docker system prune`), pcleaner runs that command instead of deleting files itself.

## Scripting, personal rules and the Claude skill

Everything in the interface is also available as data, for scripts and AI assistants:

```sh
pcleaner --list --json                     # categories, paths, protection reasons, disk usage tree
pcleaner clean dev:gradle projects:build   # show the plan (deletes nothing)
pcleaner clean dev:gradle projects:build --yes    # clean it
pcleaner clean --defaults --dry-run --json # what a default cleanup would free
```

From the command line, `clean` never forces protected paths, and it shows only the plan unless you pass `--yes`.

**Personal rules** tune pcleaner to your own machine. They live in `~/.config/pcleaner/rules.toml`, stay on your Mac, and are never part of this repository:

```sh
pcleaner rules init   # create the file with commented examples
pcleaner rules        # check it: what every rule matches, with sizes
```

```toml
[[cache]]                     # contents safe to delete
key = "my-tool"
title = "My tool cache"
paths = ["~/.my-tool/cache/*"]

[[versions]]                  # keep only the newest version
path = "~/.my-sdk/versions"
files = false                 # true when each version is a single file or symlink

[[protect]]                   # never clean, whatever rule finds it
path = "~/.my-tool/models"
```

Personal rules get the same safety checks: only inside your home folder, and never in Documents, Desktop, Downloads, Pictures, `~/.ssh` and the like.

**Claude skill.** `skill/pcleaner/SKILL.md` teaches Claude Code to:
- scan and explain what's taking space;
- clean only after showing you the plan and getting your yes;
- study the big folders pcleaner doesn't know and propose personal rules for them.

Install it with:

```sh
ln -s "$PWD/skill/pcleaner" ~/.claude/skills/pcleaner
```

## Safety model

**Locked (✗): never removed, even if forced.**
- symlinks, mount points, and folders containing their own `.git`;
- macOS system components, password managers and keychains, security software;
- paths macOS privacy protection blocks;
- paths that changed since the scan.

**Protected (⚠): shown but not selected.** Select one with `space` to force it. It then goes to the **Trash**, so you can restore it.
- folders tracked by Git;
- common folder names (`build`, `dist`, `out`, `target`…) that aren't Git-ignored and have no build-tool fingerprint (`CMakeCache.txt`, `build.ninja`, a `Cargo.toml` next to `target`…);
- dependency folders without their manifest (`node_modules` without `package.json`…);
- projects with a running dev server;
- paths in your Mole whitelist (`~/.config/mole/whitelist`);
- report-only security findings: loose SSH-key permissions (with a `chmod` fix), root-owned launch items, macOS-protected paths.

**Trash, second allowlist.** Everything under Stale files, Personal data and Security findings always goes to the **Trash**, never outright deleted, and only from a fixed, coded list of locations — home folder, Downloads/Desktop at top level, `Preferences`/`Containers`/`MobileSync/Backup`/`LaunchAgents`, the known browser history files — re-checked right before anything moves. These categories are never selected for you, and `clean --defaults` never includes them.

**Re-checked before deleting.**
- Every path is checked again right before it's removed.
- App caches are skipped while their app is running (Chrome, Firefox, Gradle daemon, Safari…).
- Deleting cache categories only happens inside known cache locations.
- Admin cleanup only removes *files* older than 7 days, with set names, inside a fixed list of system folders.

### About the security audit

pcleaner reports; it does not decide. Known malware checking stays with **Gatekeeper** (every quarantined download is verified before it can run) and **XProtect** (macOS's built-in definitions), which both work even without pcleaner installed. What Gatekeeper and XProtect don't do is tell you when a background item has rotted — a launch agent whose program is long gone, or a daemon pointing at a random script in your Downloads. That's the gap the persistence audit fills, in the spirit of open-source tools like KnockKnock, using Apple's own `plutil`/`codesign`/`lsregister` rather than shipping its own scanners. Findings are explained in plain language; you delete to the Trash or ignore.

## Disk usage and full-disk mode

Press `u` for a navigable tree of the biggest folders and files. Next to each one, it shows how much pcleaner can clean inside it:

```
 Disk usage  ~   58.9 GB   cleanable here: 5.0 GB (8.4%)
        Size       Cleanable  Share
     35.8 GB   584.7 MB   2%   60.8%  ████████████████████  Library/
      3.1 GB   571.5 MB  19%    5.2%  ██░░░░░░░░░░░░░░░░░░  .local/
    988.5 MB   986.9 MB 100%    1.7%  █░░░░░░░░░░░░░░░░░░░  .gradle/
```

With `--full` (or `F`), the scan covers the whole startup disk, and the usage view explains every byte the walk can't see:
- **macOS's boot, recovery and swap volumes**: never cleanable.
- **app containers, Mail, Messages, Photos and the Trash**: macOS only lets apps with **Full Disk Access** read these. macOS has no pop-up for this permission, so press `P` to open the right settings page and add your terminal app there. With access, pcleaner measures those folders too.

## Performance

Measured on an Apple Silicon MacBook (home folder: ~60 GB, ~700k files; full disk: ~130 GB, ~1M files):

| Tool | Home folder | What it does |
|---|---|---|
| **pcleaner** | **2.3 s** | full analysis: projects + Git checks + 450 rules + usage tree + the stale/privacy/security audits (their slow parts run during the scan; the LaunchServices cross-check is cached for 7 days) |
| **pcleaner --full** | **7.2 s** | same, whole disk |
| `dust` | 3.0 s | sizes only |
| `du -sh ~` | 14.6 s | sizes only |
| Mole `mo clean --dry-run` | ~13 s | its cache rules only |

## How it works

```
rules (Mole + toolchains + system) ──► measured in parallel ──► shown immediately
                                                                      │
one parallel walk of ~ (or /) ──► projects, generated folders, usage tree ──► shown as found
                                                                      │
Git checks (one `git ls-files` + one `git check-ignore` per repo) ──► final list
```

| File | Role |
|---|---|
| `src/walk.rs` | the parallel walk (one pass, same disk only, hard links counted once, dead symlinks noted) |
| `src/projects.rs` | project detection and safety rules |
| `src/mole.rs` | Mole's rules and protection lists |
| `src/caches.rs` | developer, AI and other caches |
| `src/toolchains.rs` | older-version detection |
| `src/stale.rs` | stale files: old installers, untouched downloads, leftover app data, old backups, dormant dependencies |
| `src/security.rs` | the persistence and exposed-secrets audits (report-first, plutil/codesign/lsregister) |
| `src/privacy.rs` | histories, recent-item lists, the download log, browser history and cookies |
| `src/guard.rs` | the fixed locations anything Stale/Privacy/Security may be removed from |
| `src/system.rs` | admin cleanup of system folders |
| `src/clean.rs` | planning and running the cleanup |
| `src/ui.rs` | the terminal interface (ratatui) |

### Adding a rule

- **A cache folder of some tool:** add a `Spec` to `DEV` in `src/caches.rs`.
- **A tool that keeps one folder per version:** add its folder to `HOLDERS` in `src/toolchains.rs`.

Rules are general locations (`~/.gradle/caches`), never paths from one person's machine. Run `cargo test` before sending a change.

## Development

```sh
cargo test --release        # unit tests (safety rules, overlaps, deletion, versions…)
cargo run --release -- -l   # quick check against your own machine (deletes nothing)
python3 tools/extract_mole_rules.py   # regenerate rules/mole_rules.tsv from an installed Mole
```

## Credits and license

The app, browser and system cache rules (`rules/mole_rules.tsv`), the system cleanup rules and the protection lists are ported from **[Mole](https://github.com/tw93/mole)** by tw93. Thank you!

Mole is licensed under GPL-3.0, so pcleaner is licensed under **GPL-3.0-or-later** (see [LICENSE](LICENSE)). You can use, change and share it freely. If you distribute a modified version, you must share its source under the same license.
