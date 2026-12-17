//! Full scan: rules → one parallel walk of the home folder → categories with sizes.

use crate::model::{resolve_overlaps, Category, Method, Protected};
use crate::walk::{walk_tree, FoundProject, Progress};
use crate::{caches, mole, projects, size, system};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub struct ScanOutput {
    pub categories: Vec<Category>,
    pub projects: Vec<FoundProject>,
    pub home_size: u64,
    pub elapsed: Duration,
    /// Whole startup disk (true) or home folder only.
    pub full: bool,
    /// Folder the usage view starts at, and how much the walk measured there.
    pub root: PathBuf,
    pub walked: u64,
    /// Folders and files of at least USAGE_MIN: path → (size, is folder).
    pub usage: HashMap<PathBuf, (u64, bool)>,
    /// Space of macOS's boot/recovery/swap volumes (not walkable, never cleanable).
    pub macos_volumes: u64,
    /// Whether this terminal has Full Disk Access.
    pub fda: bool,
    /// Problem reading the personal rules file, if any.
    pub rules_error: Option<String>,
}

/// Receives the categories found so far while a scan runs.
pub type Update<'a> = &'a (dyn Fn(Vec<Category>) + Sync);

/// Folders and files directly inside `dir` that the usage map knows, biggest first.
pub fn usage_children(usage: &HashMap<PathBuf, (u64, bool)>, dir: &std::path::Path) -> Vec<(PathBuf, u64, bool)> {
    let mut out: Vec<(PathBuf, u64, bool)> = usage
        .iter()
        .filter(|(p, _)| p.parent() == Some(dir))
        .map(|(p, (size, is_dir))| (p.clone(), *size, *is_dir))
        .collect();
    out.sort_by(|a, b| b.1.cmp(&a.1));
    out
}

impl ScanOutput {
    /// What the categories found at or below `path` (independent of the selection).
    pub fn cleanable_under(&self, path: &std::path::Path) -> u64 {
        self.categories
            .iter()
            .flat_map(|c| c.items.iter())
            .filter(|i| i.path.starts_with(path))
            .map(|i| i.net)
            .sum()
    }
}

pub fn scan(progress: &Progress, full: bool, update: Update) -> ScanOutput {
    let started = Instant::now();
    progress.set_phase("reading cleanup rules");
    let admin = std::thread::spawn(system::categories);
    let protector = mole::Protector::load();
    let (local_rules, rules_error) = match crate::local::load() {
        Ok(rules) => (rules, None),
        Err(e) => (crate::local::Rules::default(), Some(e)),
    };
    let mut local = crate::local::categories(&local_rules);
    let (mut tools, (mut system, mut other)) =
        rayon::join(caches::dev_and_ai, || rayon::join(|| mole::categories(&protector), caches::other));

    let rule_cats = || local.iter().chain(tools.iter()).chain(system.iter()).chain(other.iter());
    let wanted: HashSet<PathBuf> = rule_cats()
        .flat_map(|c| c.items.iter().map(|i| i.path.clone()).chain(c.protected.iter().map(|p| p.path.clone())))
        .collect();

    // Rule paths are measured first, on their own, so they show up while the big walk runs.
    progress.set_phase("measuring caches");
    let volumes = std::thread::spawn(crate::util::macos_volumes);
    let wanted: Vec<PathBuf> = wanted.into_iter().collect();
    let measured = size::sizes_of(&wanted);
    let size_of = |path: &PathBuf| measured.get(path).copied().unwrap_or(0);
    for cat in local.iter_mut().chain(tools.iter_mut()).chain(system.iter_mut()).chain(other.iter_mut()) {
        for item in &mut cat.items {
            item.size = size_of(&item.path);
        }
        for protected in &mut cat.protected {
            protected.size = size_of(&protected.path);
        }
    }

    // Trash listed through Finder: its items can still be measured one by one.
    for cat in other.iter_mut().filter(|c| c.key == "other:trash" && !c.size_known) {
        if cat.items.iter().any(|i| i.size > 0) {
            cat.size_known = true;
            cat.what = format!("{} item{} in your Trash.", cat.items.len(), if cat.items.len() == 1 { "" } else { "s" });
        }
    }

    // macOS privacy protection (TCC/SIP) makes some caches unreadable and undeletable even
    // for their owner (CloudKit, FamilyCircle…): show them as locked instead of failing later.
    for cat in tools.iter_mut().chain(system.iter_mut()) {
        if cat.method != Method::Delete {
            continue;
        }
        let (blocked, open): (Vec<_>, Vec<_>) = std::mem::take(&mut cat.items).into_iter().partition(|i| macos_blocked(&i.path));
        cat.items = open;
        cat.protected.extend(blocked.into_iter().map(|i| Protected {
            path: i.path,
            size: i.size,
            reason: "protected by macOS privacy settings".into(),
            forceable: false,
            project: None,
        }));
    }

    // Priority for shared paths: projects, your rules, developer tools, AI, system caches, other.
    let mut rules = Vec::new();
    rules.append(&mut local);
    rules.append(&mut tools);
    rules.append(&mut system);
    rules.extend(admin.join().unwrap_or_default());
    rules.append(&mut other);
    let publish = |mut categories: Vec<Category>| {
        categories.extend(rules.iter().cloned());
        crate::local::apply_protection(&local_rules, &mut categories);
        resolve_overlaps(&mut categories);
        update(categories);
    };
    publish(Vec::new());

    progress.set_phase(if full { "scanning the whole disk" } else { "scanning your home folder" });
    let walked = walk_tree(full, &HashSet::new(), progress, &|projects, artifacts, sizes| {
        publish(projects::provisional(projects, artifacts, sizes))
    });

    progress.set_phase("checking projects with Git");
    let project_scan = projects::categories(walked.projects, walked.artifacts, &walked.sizes);
    let mut categories = project_scan.categories;
    categories.extend(rules);
    crate::local::apply_protection(&local_rules, &mut categories);
    resolve_overlaps(&mut categories);
    progress.set_phase("done");
    ScanOutput {
        categories,
        projects: project_scan.projects,
        home_size: walked.home_total,
        elapsed: started.elapsed(),
        full,
        root: if full { PathBuf::from("/") } else { crate::util::home() },
        walked: walked.total,
        usage: walked.usage,
        macos_volumes: volumes.join().unwrap_or(0),
        fda: crate::util::full_disk_access(),
        rules_error,
    }
}

/// True when macOS refuses access to this folder ("Operation not permitted").
fn macos_blocked(path: &std::path::Path) -> bool {
    match std::fs::read_dir(path) {
        Err(e) => e.raw_os_error() == Some(libc::EPERM),
        Ok(_) => false,
    }
}
