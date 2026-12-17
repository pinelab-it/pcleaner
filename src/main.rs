//! pcleaner: see and clean what developer tools, AI models and apps leave on your Mac.

mod caches;
mod clean;
mod clones;
mod cli;
mod guard;
mod local;
mod model;
mod mole;
mod privacy;
mod projects;
mod scan;
mod security;
mod size;
mod stale;
mod system;
mod toolchains;
mod ui;
mod util;
mod walk;

use clap::{Parser, Subcommand};
use model::Group;
use std::io::IsTerminal;

/// See how much space your Mac can free (project build folders, dependencies,
/// developer caches, AI models, app caches) and clean any part of it, or everything.
#[derive(Parser)]
#[command(name = "pcleaner", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Print JSON (with --list, clean or rules), for scripts and AI assistants
    #[arg(long, global = true)]
    json: bool,
    /// With --list --json: smallest folder/file listed under "usage" (MB)
    #[arg(long, default_value_t = 100)]
    min_mb: u64,
    /// Print what can be cleaned and exit (nothing is deleted)
    #[arg(short, long)]
    list: bool,
    /// With --list: also print every path and every protected path
    #[arg(short, long)]
    verbose: bool,
    /// Go through the whole cleanup (checks included) without deleting anything
    #[arg(short = 'n', long)]
    dry_run: bool,
    /// Scan the whole startup disk (Applications, Library, /opt, other folders…), not only your home folder
    #[arg(short, long, global = true)]
    full: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Clean categories without the interface (shows the plan unless --yes is given)
    Clean {
        /// Category keys, e.g. projects:build dev:gradle (see --list --json)
        keys: Vec<String>,
        /// Also take every category that is selected by default
        #[arg(long)]
        defaults: bool,
        /// Leave this path alone (repeatable)
        #[arg(long, value_name = "PATH")]
        exclude: Vec<std::path::PathBuf>,
        /// Check everything, delete nothing
        #[arg(short = 'n', long)]
        dry_run: bool,
        /// Really delete (without it, only the plan is shown)
        #[arg(short, long)]
        yes: bool,
    },
    /// Show your personal rules (~/.config/pcleaner/rules.toml) and what they match
    Rules {
        /// Create the rules file with commented examples
        #[arg(long)]
        init: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("Run pcleaner without sudo: it asks for your admin password only when cleaning system folders.");
        std::process::exit(2);
    }
    match cli.command {
        Some(Command::Clean { keys, defaults, exclude, dry_run, yes }) => {
            let code = cli::clean_command(cli::CleanArgs { keys, defaults, exclude, dry_run, yes, json: cli.json, full: cli.full });
            std::process::exit(code);
        }
        Some(Command::Rules { init }) => std::process::exit(cli::rules_command(init, cli.json)),
        None => {}
    }
    if cli.list && cli.json {
        let out = cli::scan_quietly(cli.full);
        println!("{}", serde_json::to_string_pretty(&cli::list_json(&out, cli.min_mb * 1024 * 1024)).unwrap());
        return;
    }
    if cli.list {
        print_list(cli.verbose, cli.full);
        return;
    }
    if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
        eprintln!("pcleaner needs an interactive terminal (or use --list).");
        std::process::exit(2);
    }
    if let Err(error) = ui::run(cli.dry_run, cli.full) {
        eprintln!("pcleaner: {error}");
        std::process::exit(1);
    }
}

fn print_list(verbose: bool, full: bool) {
    let color = std::io::stdout().is_terminal();
    let paint = |code: &str, text: &str| if color { format!("\x1b[{code}m{text}\x1b[0m") } else { text.to_string() };
    let out = cli::scan_quietly(full);
    if let Some(error) = &out.rules_error {
        eprintln!("⚠ Your rules file has a problem and was ignored: {error}");
    }

    let (total, free) = util::disk_space(&util::home());
    let mut cats: Vec<&model::Category> = out.categories.iter().filter(|c| cli::visible(c)).collect();
    cats.sort_by_key(|c| (c.group, std::cmp::Reverse(c.found())));
    let found: u64 = cats.iter().map(|c| c.found()).sum();
    println!(
        "\n{} {}   {} free of {}   home folder {}",
        paint("38;2;217;119;87", "◆"),
        paint("1", "pcleaner"),
        util::human(free),
        util::human(total),
        util::human(out.home_size)
    );
    println!(
        "  Found {} you can free   (scanned in {:.1}s, {} projects)   ● = selected by default\n",
        paint("1;38;2;152;195;121", &util::human(found)),
        out.elapsed.as_secs_f32(),
        out.projects.len()
    );
    let (_, used_on_disk) = (total, total.saturating_sub(free));
    println!(
        "{} {}   {} measured{}",
        paint("38;2;217;119;87", "➤"),
        paint("1", &format!("Disk usage of {}", util::tilde(&out.root))),
        util::human(out.walked),
        if out.full {
            let hidden = used_on_disk.saturating_sub(out.walked + out.macos_volumes);
            format!(
                " of {} used: macOS boot/recovery volumes {}{}",
                util::human(used_on_disk),
                util::human(out.macos_volumes),
                if out.fda {
                    format!(", other (snapshots, purgeable) {}", util::human(hidden))
                } else {
                    format!(", not readable without Full Disk Access {}", util::human(hidden))
                }
            )
        } else {
            String::new()
        }
    );
    for (path, size, is_dir) in scan::usage_children(&out.usage, &out.root).into_iter().take(if verbose { 40 } else { 12 }) {
        let cleanable = out.cleanable_under(&path);
        let note = if cleanable > 0 { paint("38;2;152;195;121", &format!("   {} cleanable", util::human(cleanable))) } else { String::new() };
        let name = util::tilde(&path) + if is_dir { "/" } else { "" };
        println!("  {:>10}  {name}{note}", util::human(size));
    }
    println!();
    for group in Group::ALL {
        let in_group: Vec<_> = cats.iter().filter(|c| c.group == group).collect();
        if in_group.is_empty() {
            continue;
        }
        let size: u64 = in_group.iter().map(|c| c.found()).sum();
        println!("{} {}   {}", paint("38;2;217;119;87", "➤"), paint("1", group.label()), util::human(size));
        for cat in in_group {
            let mark = if cat.default_on { paint("38;2;217;119;87", "●") } else { "○".into() };
            let size = if cat.size_known { util::human(cat.found()) } else { "?".into() };
            let protected = if cat.protected.is_empty() {
                String::new()
            } else {
                paint("38;2;229;192;123", &format!("  ⚠{} protected", cat.protected.len()))
            };
            println!("  {mark} {:<34} {:>5} paths {:>10}{protected}", cat.title, cat.items.len(), size);
            if verbose {
                let mut items: Vec<_> = cat.items.iter().collect();
                items.sort_by_key(|i| std::cmp::Reverse(i.net));
                for item in items {
                    println!("        {:>10}  {}", util::human(item.net), util::tilde(&item.path));
                }
                for p in &cat.protected {
                    let kind = if p.forceable { "⚠ protected" } else { "✗ locked" };
                    println!("        {:>10}  {}   {kind}: {}", util::human(p.size), util::tilde(&p.path), p.reason);
                }
            }
        }
        println!();
    }
}
