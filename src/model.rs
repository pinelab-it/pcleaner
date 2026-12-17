//! What the scan found: categories of cleanable paths, and what the user selected.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum Group {
    Projects,
    Dev,
    Ai,
    System,
    Stale,
    Privacy,
    Security,
    Other,
}

impl Group {
    pub const ALL: [Group; 8] =
        [Group::Projects, Group::Dev, Group::Ai, Group::System, Group::Stale, Group::Privacy, Group::Security, Group::Other];

    pub fn label(self) -> &'static str {
        match self {
            Group::Projects => "Projects",
            Group::Dev => "Developer caches",
            Group::Ai => "AI models (never pre-selected)",
            Group::System => "System & app caches",
            Group::Stale => "Stale files (never pre-selected)",
            Group::Privacy => "Personal data (never pre-selected)",
            Group::Security => "Security findings (you decide)",
            Group::Other => "Other (never pre-selected)",
        }
    }

    pub fn info(self) -> &'static str {
        match self {
            Group::Projects => "Generated folders inside your code projects anywhere in your home folder. \
                Source code, Git history and anything Git tracks are protected.",
            Group::Dev => "Download caches of developer tools. Tools re-download what they need.",
            Group::Ai => "Downloaded AI models. Large, but slow to download again, so only cleaned if you select them.",
            Group::System => "App caches, logs and browser caches, using Mole's cleaning rules and protection \
                lists (including your Mole whitelist).",
            Group::Stale => "User files nothing has touched in 6+ months: old installers, untouched downloads, \
                leftover data of uninstalled apps, old iPhone backups and dependencies of dormant projects. \
                Nothing is selected for you, and every removal goes to the Trash.",
            Group::Privacy => "Your own activity data: shell and REPL histories, macOS's recent-item lists, \
                its download log, and browser history and cookies. Opt-in only, moved to the Trash. \
                Never passwords, bookmarks or extensions.",
            Group::Security => "Findings worth a look, reported in plain language: background agents whose \
                program is gone or unsigned, and private keys or credential files sitting in Downloads, \
                Desktop, Documents or your home folder. pcleaner only reports; you decide each one. \
                Known malware stays Gatekeeper's and XProtect's job.",
            Group::Other => "Bigger or riskier items. Only cleaned if you select them.",
        }
    }

    /// Groups whose items are user files or personal data: always moved to the Trash,
    /// and only ever from the fixed locations in `guard.rs`.
    pub fn trash(self) -> bool {
        matches!(self, Group::Stale | Group::Privacy | Group::Security)
    }

    /// Groups that show findings to review; visible whenever they contain anything,
    /// even when the bytes are zero (dead symlinks weigh nothing).
    pub fn audit(self) -> bool {
        matches!(self, Group::Stale | Group::Privacy | Group::Security)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Method {
    /// Delete each path (forced/protected ones go to the Trash instead).
    Delete,
    /// Run a tool that decides itself what to remove.
    Command(Vec<String>),
}

#[derive(Clone, Debug)]
pub struct Item {
    pub path: PathBuf,
    pub size: u64,
    /// Size minus paths inside it that belong to other categories.
    pub net: u64,
    /// Sub-label, e.g. "Chrome code cache" or the project name.
    pub label: String,
    /// App that must not be running while this is deleted (Mole's process guard).
    pub app: Option<String>,
    /// Project this artifact belongs to.
    pub project: Option<PathBuf>,
    /// Paths of other categories living inside this one: (category key, path).
    pub nested: Vec<(String, PathBuf)>,
}

impl Item {
    pub fn new(path: PathBuf, label: impl Into<String>) -> Self {
        Item { path, size: 0, net: 0, label: label.into(), app: None, project: None, nested: Vec::new() }
    }
}

#[derive(Clone, Debug)]
pub struct Protected {
    pub path: PathBuf,
    pub size: u64,
    pub reason: String,
    /// Can the user still force-select it (it then goes to the Trash)?
    pub forceable: bool,
    pub project: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct Category {
    pub key: String,
    pub group: Group,
    pub title: String,
    pub what: String,
    pub after: String,
    pub method: Method,
    pub default_on: bool,
    pub items: Vec<Item>,
    pub protected: Vec<Protected>,
    /// Size reported by a tool when there are no paths to measure (Docker).
    pub estimate: Option<u64>,
    pub size_known: bool,
    /// Needs the admin password (system folders), cleaned with sudo.
    pub admin: bool,
    /// User files and personal data: removals go to the Trash and are checked
    /// against the fixed locations in `guard.rs` right before they happen.
    pub trash: bool,
}

impl Category {
    pub fn new(key: &str, group: Group, title: &str, what: &str, after: &str) -> Self {
        Category {
            key: key.into(),
            group,
            title: title.into(),
            what: what.into(),
            after: after.into(),
            method: Method::Delete,
            default_on: true,
            items: Vec::new(),
            protected: Vec::new(),
            estimate: None,
            size_known: true,
            admin: false,
            trash: group.trash(),
        }
    }

    pub fn is_command(&self) -> bool {
        matches!(self.method, Method::Command(_))
    }

    /// Everything the scan found here, regardless of selection.
    pub fn found(&self) -> u64 {
        self.estimate.unwrap_or_else(|| self.items.iter().map(|i| i.net).sum())
    }

    /// What would be freed with the current per-path selection.
    pub fn selected_size(&self, sel: &Selection) -> u64 {
        if let Some(estimate) = self.estimate {
            return estimate;
        }
        if self.is_command() {
            return self.found();
        }
        let normal: u64 = self.items.iter().filter(|i| !sel.excluded.contains(&i.path)).map(|i| i.net).sum();
        let forced: u64 =
            self.protected.iter().filter(|p| p.forceable && sel.forced.contains(&p.path)).map(|p| p.size).sum();
        normal + forced
    }

    pub fn how(&self) -> String {
        match &self.method {
            Method::Command(cmd) => format!("runs `{}`", cmd.join(" ")),
            Method::Delete if self.trash => "moves to the Trash (you can restore it)".into(),
            Method::Delete => "deletes permanently (force-selected protected paths go to the Trash)".into(),
        }
    }
}

#[derive(Default)]
pub struct Selection {
    /// Category keys that will be cleaned.
    pub marked: HashSet<String>,
    /// Normal paths the user unselected.
    pub excluded: HashSet<PathBuf>,
    /// Protected paths the user force-selected.
    pub forced: HashSet<PathBuf>,
}

/// Earlier categories own shared paths; nested paths are subtracted, never double counted.
/// A path inside another path of the same category, or inside a project artifact or a
/// tool-managed cache, is dropped (the enclosing one already covers it).
pub fn resolve_overlaps(cats: &mut [Category]) {
    let mut owner: HashMap<PathBuf, (usize, usize)> = HashMap::new();
    for (ci, cat) in cats.iter_mut().enumerate() {
        for (ii, item) in cat.items.iter_mut().enumerate() {
            item.net = item.size;
            item.nested.clear();
            owner.entry(item.path.clone()).or_insert((ci, ii));
        }
    }
    let mut paths: Vec<PathBuf> = owner.keys().cloned().collect();
    paths.sort_by_key(|p| p.components().count());
    let mut dropped: HashSet<(usize, usize)> = HashSet::new();
    for path in paths {
        let Some(&(ci, ii)) = owner.get(&path) else { continue };
        let Some(parent) = path.ancestors().skip(1).find(|a| owner.contains_key(*a)) else { continue };
        let (pci, pii) = owner[parent];
        let parent_is_container = pci == ci || cats[pci].is_command() || cats[pci].group == Group::Projects;
        if parent_is_container {
            dropped.insert((ci, ii));
            owner.remove(&path);
        } else {
            let size = cats[ci].items[ii].size;
            let key = cats[ci].key.clone();
            let parent_item = &mut cats[pci].items[pii];
            parent_item.net = parent_item.net.saturating_sub(size);
            parent_item.nested.push((key, path.clone()));
        }
    }
    // Drop duplicates (same path claimed by a later category) and covered paths.
    for (ci, cat) in cats.iter_mut().enumerate() {
        let mut index = 0;
        cat.items.retain(|item| {
            let keep = !dropped.contains(&(ci, index)) && owner.get(&item.path) == Some(&(ci, index));
            index += 1;
            keep
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cat(key: &str, group: Group, paths: &[(&str, u64)]) -> Category {
        let mut c = Category::new(key, group, key, "", "");
        c.items = paths
            .iter()
            .map(|(p, s)| {
                let mut i = Item::new(PathBuf::from(p), "");
                i.size = *s;
                i
            })
            .collect();
        c
    }

    #[test]
    fn overlaps_are_counted_once() {
        let mut cats = vec![
            cat("browsers", Group::System, &[("/h/Caches/Google/Chrome", 100), ("/h/Caches/X", 5)]),
            cat("user", Group::System, &[("/h/Caches/Google", 150), ("/h/Caches/X", 5), ("/h/Caches/Google/Chrome/a", 1)]),
        ];
        resolve_overlaps(&mut cats);
        // Duplicate /h/Caches/X stays with the first category only.
        assert_eq!(cats[0].items.len(), 2);
        let google = cats[1].items.iter().find(|i| i.path.ends_with("Google")).unwrap();
        assert_eq!(google.net, 50, "Chrome's 100 belongs to browsers, not to user caches");
        assert_eq!(google.nested.len(), 1);
        // Chrome/a's nearest owner is Chrome (browsers), another category: it stays a separate
        // path of "user", subtracted from Chrome so nothing is counted twice.
        let chrome = cats[0].items.iter().find(|i| i.path.ends_with("Chrome")).unwrap();
        assert_eq!(chrome.net, 99);
        assert!(cats[1].items.iter().any(|i| i.path.ends_with("Chrome/a")));
        assert_eq!(cats.iter().map(|c| c.found()).sum::<u64>(), 150 + 5);
    }

    #[test]
    fn tool_managed_and_project_paths_swallow_inner_paths() {
        let mut uv = cat("uv", Group::Dev, &[("/h/.cache/uv", 500)]);
        uv.method = Method::Command(vec!["uv".into()]);
        let mut cats = vec![
            cat("projects", Group::Projects, &[("/h/p/node_modules", 300)]),
            uv,
            cat("mole", Group::System, &[("/h/.cache/uv/wheels", 100), ("/h/p/node_modules/.cache", 10)]),
        ];
        resolve_overlaps(&mut cats);
        assert!(cats[2].items.is_empty(), "inner paths belong to the enclosing tool/project");
        assert_eq!(cats[1].found(), 500);
    }

    #[test]
    fn selection_changes_size() {
        let mut c = cat("c", Group::System, &[("/a", 10), ("/b", 20)]);
        c.protected.push(Protected { path: "/p".into(), size: 7, reason: "x".into(), forceable: true, project: None });
        resolve_overlaps(std::slice::from_mut(&mut c));
        let mut sel = Selection::default();
        assert_eq!(c.selected_size(&sel), 30);
        sel.excluded.insert("/a".into());
        sel.forced.insert("/p".into());
        assert_eq!(c.selected_size(&sel), 27);
    }
}
