//! Non-interactive commands: JSON output, `pcleaner clean`, `pcleaner rules`.
//! Built for scripts and AI assistants: everything a person sees in the TUI, as data.

use crate::clean::{self, Step};
use crate::model::{Category, Group, Method, Selection};
use crate::scan::{self, ScanOutput};
use crate::util::{disk_space, free_space, home, human, tilde};
use crate::walk::Progress;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Scan with a progress line on stderr (only when stderr is a terminal).
pub fn scan_quietly(full: bool) -> ScanOutput {
    let progress = Arc::new(Progress::default());
    let watcher = {
        let progress = progress.clone();
        std::thread::spawn(move || {
            let tty = std::io::stderr().is_terminal();
            while *progress.phase.lock().unwrap() != "done" {
                if tty {
                    eprint!("\r\x1b[2K{}… {} files", progress.phase.lock().unwrap(), progress.files.load(Ordering::Relaxed));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            if tty {
                eprint!("\r\x1b[2K");
            }
        })
    };
    let out = scan::scan(&progress, full, &|_| {});
    let _ = watcher.join();
    out
}

pub fn group_key(group: Group) -> &'static str {
    match group {
        Group::Projects => "projects",
        Group::Dev => "dev",
        Group::Ai => "ai",
        Group::System => "system",
        Group::Stale => "stale",
        Group::Privacy => "privacy",
        Group::Security => "security",
        Group::Other => "other",
    }
}

fn category_json(cat: &Category) -> Value {
    let (method, command) = match &cat.method {
        Method::Delete => ("delete", Value::Null),
        Method::Command(cmd) => ("command", json!(cmd)),
    };
    let mut items: Vec<_> = cat.items.iter().collect();
    items.sort_by_key(|i| std::cmp::Reverse(i.net));
    json!({
        "key": cat.key,
        "group": group_key(cat.group),
        "title": cat.title,
        "what": cat.what,
        "after": cat.after,
        "method": method,
        "command": command,
        "default_on": cat.default_on,
        "needs_admin": cat.admin,
        "to_trash": cat.trash,
        "size_known": cat.size_known,
        "found_bytes": cat.found(),
        "items": items.iter().map(|i| json!({
            "path": i.path,
            "bytes": i.net,
            "label": i.label,
            "project": i.project,
            "app_must_be_closed": i.app,
        })).collect::<Vec<_>>(),
        "protected": cat.protected.iter().map(|p| json!({
            "path": p.path,
            "bytes": p.size,
            "reason": p.reason,
            "forceable": p.forceable,
        })).collect::<Vec<_>>(),
    })
}

/// Everything the scan knows, for `pcleaner --list --json`.
pub fn list_json(out: &ScanOutput, min_usage: u64) -> Value {
    let (total, free) = disk_space(&home());
    let mut cats: Vec<&Category> = out.categories.iter().filter(|c| visible(c)).collect();
    cats.sort_by_key(|c| (c.group, std::cmp::Reverse(c.found())));
    let mut usage: Vec<(&PathBuf, &(u64, bool))> = out.usage.iter().filter(|(_, (size, _))| *size >= min_usage).collect();
    usage.sort_by_key(|u| std::cmp::Reverse(u.1 .0));
    json!({
        "pcleaner": env!("CARGO_PKG_VERSION"),
        "scan": {
            "scope": if out.full { "full_disk" } else { "home" },
            "root": out.root,
            "seconds": (out.elapsed.as_secs_f64() * 10.0).round() / 10.0,
            "projects": out.projects.len(),
            "full_disk_access": out.fda,
        },
        "disk": {
            "total_bytes": total,
            "free_bytes": free,
            "used_bytes": total.saturating_sub(free),
            "measured_bytes": out.walked,
            "macos_volumes_bytes": out.macos_volumes,
            "home_bytes": out.home_size,
        },
        "rules_file": crate::local::rules_path(),
        "rules_error": out.rules_error,
        "found_bytes": cats.iter().map(|c| c.found()).sum::<u64>(),
        "categories": cats.iter().map(|c| category_json(c)).collect::<Vec<_>>(),
        "usage": {
            "min_bytes": min_usage,
            "note": "Folders and files of at least min_bytes. cleanable_bytes = what the categories found inside.",
            "entries": usage.iter().map(|(path, (size, is_dir))| json!({
                "path": path,
                "bytes": size,
                "is_dir": is_dir,
                "cleanable_bytes": out.cleanable_under(path),
            })).collect::<Vec<_>>(),
        },
    })
}

pub fn visible(c: &Category) -> bool {
    // Findings to review stay visible even when they weigh nothing (dead links).
    c.found() > 0 || (c.admin && !c.items.is_empty()) || !c.size_known || !c.protected.is_empty() || (c.group.audit() && !c.items.is_empty())
}

fn step_json(step: &Step, dry: bool) -> Value {
    json!({
        "title": step.title,
        "group": group_key(step.group),
        "method": match &step.method { Method::Delete => json!("delete"), Method::Command(c) => json!(c) },
        "bytes": step.size,
        "freed_bytes": if step.size_known { json!(step.freed) } else { Value::Null },
        "would_run": dry,
        "targets": step.targets.iter().map(|t| json!({"path": t.path, "bytes": t.size, "to_trash": t.forced || t.trash})).collect::<Vec<_>>(),
        "kept_inside": step.keep,
        "skipped": step.skipped,
        "errors": step.errors,
    })
}

pub struct CleanArgs {
    pub keys: Vec<String>,
    pub defaults: bool,
    pub exclude: Vec<PathBuf>,
    pub dry_run: bool,
    pub yes: bool,
    pub json: bool,
    pub full: bool,
}

/// `pcleaner clean <keys>`: plan, then (with --yes) clean, without the TUI.
/// Protected paths are never forced from here; use the interface for that.
pub fn clean_command(args: CleanArgs) -> i32 {
    if args.keys.is_empty() && !args.defaults {
        eprintln!("Name the categories to clean (see `pcleaner --list --json` for keys), or pass --defaults.");
        return 2;
    }
    let out = scan_quietly(args.full);
    let available: Vec<&Category> = out.categories.iter().filter(|c| visible(c)).collect();
    let unknown: Vec<&String> = args.keys.iter().filter(|k| !available.iter().any(|c| &c.key == *k)).collect();
    if !unknown.is_empty() {
        eprintln!("Unknown or empty categories: {}", unknown.iter().map(|k| k.as_str()).collect::<Vec<_>>().join(", "));
        eprintln!("Available: {}", available.iter().map(|c| c.key.as_str()).collect::<Vec<_>>().join(", "));
        return 2;
    }
    let mut sel = Selection::default();
    for cat in &available {
        if args.keys.contains(&cat.key) || (args.defaults && cat.default_on) {
            sel.marked.insert(cat.key.clone());
        }
    }
    sel.excluded = args.exclude.iter().map(|p| crate::util::expand(&p.to_string_lossy())).collect::<HashSet<_>>();
    let chosen: Vec<&Category> = available.iter().copied().filter(|c| sel.marked.contains(&c.key)).collect();
    let mut steps = clean::plan(&chosen, &sel);
    let dry = args.dry_run || !args.yes;
    let needs_admin = steps.iter().any(Step::needs_admin);
    let mut notes = Vec::new();
    if !args.dry_run && !args.yes {
        notes.push("Nothing was deleted: this is the plan. Run again with --yes to clean.".to_string());
    }
    if needs_admin && !dry {
        let ok = std::io::stdin().is_terminal() && crate::system::authenticate();
        if !ok {
            clean::drop_admin(&mut steps);
            notes.push("System folders skipped: the admin password is needed (run in a terminal).".into());
        }
    }
    let before = free_space();
    let steps = Arc::new(Mutex::new(steps));
    if !args.json {
        println!("\n{} {}", if dry { "Dry run:" } else { "Cleaning:" }, chosen.iter().map(|c| c.title.as_str()).collect::<Vec<_>>().join(", "));
    }
    clean::execute(&steps, dry);
    let steps = steps.lock().unwrap().clone();
    let freed: u64 = steps.iter().map(|s| s.freed).sum();
    let errors: usize = steps.iter().map(|s| s.errors.len()).sum();
    let gained = free_space().saturating_sub(before);
    if args.json {
        let value = json!({
            "dry_run": dry,
            "freed_bytes": freed,
            "disk_free_gained_bytes": if dry { Value::Null } else { json!(gained) },
            "errors": errors,
            "notes": notes,
            "steps": steps.iter().map(|s| step_json(s, dry)).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&value).unwrap());
    } else {
        for step in &steps {
            let icon = if !step.errors.is_empty() { "!" } else if dry { "→" } else { "✓" };
            let amount = if step.size_known { human(step.freed) } else { "size unknown".into() };
            println!("  {icon} {} · {} item{} · {amount}", step.title, step.targets.len(), if step.targets.len() == 1 { "" } else { "s" });
            for t in &step.targets {
                println!("      {:>10}  {}", human(t.size), tilde(&t.path));
            }
            for s in &step.skipped {
                println!("      ◎ skipped  {s}");
            }
            for e in &step.errors {
                println!("      ✗ {e}");
            }
        }
        println!("════════════════════════════════════════════════════════════════");
        println!("{} {}{}", if dry { "Would free:" } else { "Space freed:" }, human(freed), if errors > 0 { format!(" | Failed: {errors}") } else { String::new() });
        for note in &notes {
            println!("{note}");
        }
    }
    if errors > 0 { 1 } else { 0 }
}

const TEMPLATE: &str = r#"# pcleaner personal rules: they stay on this Mac and are never published.
# Check them with `pcleaner rules`. Paths must be inside your home folder;
# Documents, Desktop, Downloads, Pictures, Movies, Music and ~/.ssh-like folders are never cleaned.

# Folders whose contents are safe to delete (each glob match is one path you can pick):
# [[cache]]
# key = "my-tool"
# title = "My tool cache"
# what = "What it is."
# after = "What happens after cleaning."
# paths = ["~/.my-tool/cache/*"]
# group = "dev"            # dev | ai | system | other
# default_on = false       # selected by default?
# app = "my-tool"          # optional: skip while this process runs
# command = ["my-tool", "cache", "clean"]   # optional: run this instead of deleting

# Keep only the newest version in a folder of versions:
# [[versions]]
# path = "~/.my-sdk/versions"
# kind = "versions"        # versions (35.0.0) | prefixed (name-1.2.3) | newest (by date)
# files = false            # true when each version is one file (or symlink), not a folder

# Never clean these, whatever rule finds them:
# [[protect]]
# path = "~/.my-tool/models"
# reason = "I need these offline"
"#;

/// `pcleaner rules [init]`: show (or create) the personal rules file and what each rule matches.
pub fn rules_command(init: bool, json: bool) -> i32 {
    let path = crate::local::rules_path();
    if init {
        if path.exists() {
            eprintln!("{} already exists.", path.display());
            return 1;
        }
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Err(e) = std::fs::write(&path, TEMPLATE) {
            eprintln!("{}: {e}", path.display());
            return 1;
        }
        println!("Created {}", path.display());
        return 0;
    }
    let rules = match crate::local::load() {
        Ok(rules) => rules,
        Err(e) => {
            if json {
                println!("{}", json!({"rules_file": path, "error": e}));
            } else {
                eprintln!("✗ {e}");
            }
            return 1;
        }
    };
    let sized = |paths: Vec<PathBuf>| -> Vec<Value> {
        paths
            .into_iter()
            .map(|p| {
                let bytes = crate::size::size_of(&p);
                let allowed = crate::mole::safe_cache_path(&p);
                json!({"path": p, "bytes": bytes, "cleanable_location": allowed})
            })
            .collect()
    };
    let report = json!({
        "rules_file": path,
        "exists": path.exists(),
        "cache": rules.cache.iter().map(|r| json!({
            "key": format!("local:{}", r.key),
            "title": r.title,
            "default_on": r.default_on,
            "matches": sized(r.paths.iter().flat_map(|p| crate::local::matches(p)).collect()),
        })).collect::<Vec<_>>(),
        "versions": rules.versions.iter().map(|r| json!({
            "path": r.path,
            "kind": r.kind,
            "files": r.files,
            "older": sized(crate::local::matches(&r.path).iter().filter(|d| d.is_dir()).flat_map(|d| crate::toolchains::older_in(d, crate::local::kind_of(&r.kind), r.files)).map(|(p, _)| p).collect()),
        })).collect::<Vec<_>>(),
        "protect": rules.protect.iter().map(|r| json!({
            "path": r.path,
            "reason": r.reason,
            "matches": crate::local::matches(&r.path),
        })).collect::<Vec<_>>(),
    });
    if json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return 0;
    }
    println!("Rules file: {}{}", tilde(&path), if path.exists() { "" } else { " (not created yet: `pcleaner rules init`)" });
    let show = |title: &str, list: &Value| {
        let entries = list.as_array().cloned().unwrap_or_default();
        let total: u64 = entries.iter().filter_map(|m| m["bytes"].as_u64()).sum();
        println!("  {title}: {} match{} · {}", entries.len(), if entries.len() == 1 { "" } else { "es" }, human(total));
        for m in entries {
            let p = PathBuf::from(m["path"].as_str().unwrap_or(""));
            let warn = if m["cleanable_location"].as_bool() == Some(false) { "   ✗ outside cleanable locations, will be skipped" } else { "" };
            println!("      {:>10}  {}{warn}", human(m["bytes"].as_u64().unwrap_or(0)), tilde(&p));
        }
    };
    for r in report["cache"].as_array().unwrap() {
        show(&format!("[cache] {} ({})", r["title"].as_str().unwrap(), r["key"].as_str().unwrap()), &r["matches"]);
    }
    for r in report["versions"].as_array().unwrap() {
        show(&format!("[versions] {}", r["path"].as_str().unwrap()), &r["older"]);
    }
    for r in report["protect"].as_array().unwrap() {
        println!("  [protect] {}: {} match(es)", r["path"].as_str().unwrap(), r["matches"].as_array().map(|a| a.len()).unwrap_or(0));
    }
    0
}
