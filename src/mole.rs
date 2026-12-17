//! System & app cache rules ported from Mole (https://github.com/tw93/Mole, GPL-3.0).
//!
//! `rules/mole_rules.tsv` is generated from Mole's `lib/clean/*.sh` by
//! `tools/extract_mole_rules.py`; the broad sweeps and the protection logic below
//! follow Mole's `clean_user_essentials`, `clean_application_support_logs`,
//! `should_protect_path`, `should_protect_data` and its default whitelist.

use crate::model::{Category, Group, Item, Protected};
use crate::util::{expand, home};
use glob::{MatchOptions, Pattern};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

const RULES: &str = include_str!("../rules/mole_rules.tsv");

const MATCH: MatchOptions = MatchOptions {
    case_sensitive: true,
    require_literal_separator: true,
    require_literal_leading_dot: true,
};

/// Mole's DEFAULT_WHITELIST_PATTERNS.
const DEFAULT_WHITELIST: &[&str] = &[
    "~/Library/Caches/ms-playwright*",
    "~/.gradle/caches/*",
    "~/.gradle/daemon/*",
    "~/.ollama/models/*",
    "~/Library/Caches/com.nssurge.surge-mac/*",
    "~/Library/Application Support/com.nssurge.surge-mac/*",
    "~/Library/Caches/org.R-project.R/R/renv/*",
    "~/Library/Caches/JetBrains*",
    "~/Library/Caches/com.jetbrains.toolbox*",
    "~/Library/Caches/tealdeer/tldr-pages",
    "~/Library/Application Support/JetBrains*",
    "~/Library/Caches/com.apple.finder",
    "~/Library/Mobile Documents*",
];

const SYSTEM_KEYWORDS: &[&str] = &[
    "systemsettings", "systempreferences", "controlcenter", "com.apple.settings", "com.apple.notes",
    "com.apple.finder", "com.apple.dock", "backgroundtaskmanagement", "com.apple.tcc",
];
const SECRET_KEYWORDS: &[&str] = &["1password", "agilebits", "lastpass", "dashlane", "bitwarden", "keychain"];
const SECURITY_KEYWORDS: &[&str] = &[
    "crowdstrike", "sentinelone", "jamf", "kandji", "mosyle", "sophos", "malwarebytes",
    "bitdefender", "carbonblack", "cylance", "wdav",
];

pub struct Protector {
    whitelist: Vec<(Pattern, String)>,
}

impl Protector {
    pub fn load() -> Self {
        let mut lines: Vec<String> = DEFAULT_WHITELIST.iter().map(|s| s.to_string()).collect();
        let user = home().join(".config/mole/whitelist");
        if let Ok(text) = fs::read_to_string(user) {
            lines.extend(
                text.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(|l| l.replace("$HOME", "~")),
            );
        }
        let whitelist = lines
            .into_iter()
            .filter_map(|l| {
                let path = expand(&l);
                Pattern::new(&path.to_string_lossy()).ok().map(|p| (p, l))
            })
            .collect();
        Protector { whitelist }
    }

    /// Why a path must not be cleaned automatically: (reason, user may force it).
    pub fn check(&self, path: &Path) -> Option<(String, bool)> {
        let lower = path.to_string_lossy().to_lowercase();
        if SYSTEM_KEYWORDS.iter().any(|k| lower.contains(k)) {
            return Some(("macOS system component".into(), false));
        }
        if SECRET_KEYWORDS.iter().any(|k| lower.contains(k)) {
            return Some(("password manager or keychain data".into(), false));
        }
        if lower.contains("orbstack") {
            return Some(("OrbStack container data".into(), false));
        }
        if SECURITY_KEYWORDS.iter().any(|k| lower.contains(k)) {
            return Some(("security software".into(), false));
        }
        if lower.contains("/library/logs/mole") {
            return Some(("Mole's own logs".into(), false));
        }
        for (pattern, source) in &self.whitelist {
            if path.ancestors().any(|a| pattern.matches_path_with(a, MATCH)) {
                return Some((format!("in the Mole whitelist ({source})"), true));
            }
        }
        None
    }
}

/// Last guard before deleting a cache path directly: only caches and logs, never user data.
pub fn safe_cache_path(path: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(home()) else { return false };
    let parts: Vec<String> = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    if parts.is_empty() || parts.iter().any(|p| p == "..") {
        return false;
    }
    let first = parts[0].as_str();
    if first == "Library" {
        const LOCKED: &[&str] = &["Mobile Documents", "CloudStorage", "Keychains", "Mail", "Photos", "Accounts", "Cookies"];
        return parts.len() >= 3 && !LOCKED.contains(&parts[1].as_str());
    }
    const USER_DATA: &[&str] = &["Documents", "Desktop", "Downloads", "Pictures", "Movies", "Music", "Public", "Applications"];
    if USER_DATA.contains(&first) {
        return false;
    }
    const DOT_LOCKED: &[&str] = &[".ssh", ".gnupg", ".aws", ".kube", ".git", ".config"];
    if !first.starts_with('.') || DOT_LOCKED.contains(&first) {
        return parts.len() >= 3 && first == ".config" && parts[1] != "mole";
    }
    parts.len() >= 2 || !path.is_dir()
}

/// Process names behind Mole's per-app guards.
pub fn app_processes(family: &str) -> Vec<String> {
    match family {
        "Chrome" => vec!["Google Chrome".into()],
        "Firefox" => vec!["firefox".into(), "Firefox".into()],
        "Edge" => vec!["Microsoft Edge".into()],
        "Brave" => vec!["Brave Browser".into()],
        "Dropbox" => vec!["Dropbox".into()],
        "Gradle" => vec!["args:org.gradle.launcher.daemon".into()],
        other => vec![other.to_string()],
    }
}

struct Section {
    name: &'static str,
    key: &'static str,
    title: &'static str,
    what: &'static str,
    after: &'static str,
    default_on: bool,
}

/// Specific sections first so equal paths get their specific label; the broad
/// ~/Library/Caches sweep comes last and only counts what nothing else claimed.
const SECTIONS: &[Section] = &[
    Section { name: "Browsers", key: "mole:browsers", title: "Browser caches",
        what: "Browser caches only: no history, passwords, bookmarks or cookies.",
        after: "Websites load a bit slower at first. Skipped while that browser is running.", default_on: true },
    Section { name: "App caches", key: "mole:app-caches", title: "macOS app caches",
        what: "Caches of macOS apps (Help, Maps, Spotlight, App Store, QuickLook…).",
        after: "macOS rebuilds them.", default_on: true },
    Section { name: "Apps & utilities", key: "mole:apps", title: "App caches & logs",
        what: "Caches and logs of third-party apps (Slack, Zoom, VS Code, Discord…).",
        after: "Apps rebuild them.", default_on: true },
    Section { name: "Developer tools", key: "mole:dev", title: "Other dev caches & logs",
        what: "Smaller developer caches and logs (IDE logs, tool caches…).",
        after: "Re-created when needed.", default_on: true },
    Section { name: "Application Support", key: "mole:app-support", title: "App support caches",
        what: "GPU, code and crash caches that Electron/Chromium apps keep in Application Support.",
        after: "Apps rebuild them.", default_on: true },
    Section { name: "Virtualization", key: "mole:virtualization", title: "Virtualization caches",
        what: "Caches of virtualization tools.", after: "Re-created when needed.", default_on: false },
    Section { name: "User essentials", key: "mole:user", title: "User app caches & logs",
        what: "Everything else in ~/Library/Caches and ~/Library/Logs.",
        after: "Apps rebuild them; some may start slower once.", default_on: true },
];

fn has_glob(s: &str) -> bool {
    s.contains(['*', '?', '['])
}

fn expand_rule(raw: &str) -> Vec<PathBuf> {
    let unescaped = raw.replace("\\ ", " ").replace("\\(", "(").replace("\\)", ")");
    let path = expand(&unescaped);
    let text = path.to_string_lossy();
    if !has_glob(&text) {
        return if fs::symlink_metadata(&path).is_ok() { vec![path] } else { vec![] };
    }
    glob::glob_with(&text, MATCH).map(|paths| paths.flatten().collect()).unwrap_or_default()
}

fn add(cat: &mut Category, protector: &Protector, seen: &mut HashSet<PathBuf>, path: PathBuf, label: &str, app: Option<&str>) {
    if !seen.insert(path.clone()) {
        return;
    }
    if let Some((reason, forceable)) = protector.check(&path) {
        cat.protected.push(Protected { path, size: 0, reason, forceable, project: None });
        return;
    }
    let mut item = Item::new(path, label);
    item.app = app.filter(|a| !a.is_empty()).map(str::to_string);
    cat.items.push(item);
}

fn children(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default()
}

pub fn categories(protector: &Protector) -> Vec<Category> {
    let home = home();
    let mut cats: Vec<Category> = SECTIONS
        .iter()
        .map(|s| {
            let mut c = Category::new(s.key, Group::System, s.title, s.what, s.after);
            c.default_on = s.default_on;
            c
        })
        .collect();
    let index = |name: &str| SECTIONS.iter().position(|s| s.name == name);
    let mut seen = HashSet::new();

    for line in RULES.lines() {
        let mut cols = line.split('\t');
        let (Some(section), Some(raw), Some(label)) = (cols.next(), cols.next(), cols.next()) else { continue };
        let app = cols.next();
        let Some(ci) = index(section) else { continue };
        for path in expand_rule(raw) {
            add(&mut cats[ci], protector, &mut seen, path, label, app);
        }
    }

    // Application Support: only Chromium/Electron cache subtrees of each app.
    let support = home.join("Library/Application Support");
    let skipped = crate::walk::skipped_places();
    let ci = index("Application Support").unwrap();
    const CACHE_DIRS: &[&str] = &["Code Cache", "GPUCache", "DawnCache", "GrShaderCache", "GraphiteDawnCache",
        "DawnGraphiteCache", "DawnWebGPUCache", "Crashpad/completed"];
    for app_dir in children(&support) {
        let name = app_dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if !app_dir.is_dir() || skipped.contains(&app_dir) || name.starts_with("com.apple.") {
            continue;
        }
        for sub in CACHE_DIRS {
            for path in children(&app_dir.join(sub)) {
                add(&mut cats[ci], protector, &mut seen, path, &format!("{name} cache"), None);
            }
        }
    }

    // User essentials: the rest of ~/Library/Caches and ~/Library/Logs.
    let ci = index("User essentials").unwrap();
    for path in children(&home.join("Library/Caches")) {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if !name.starts_with("com.apple.") && !name.starts_with('.') {
            add(&mut cats[ci], protector, &mut seen, path, "User app cache", None);
        }
    }
    for path in children(&home.join("Library/Logs")) {
        add(&mut cats[ci], protector, &mut seen, path, "User app logs", None);
    }
    cats
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_guard_allows_caches_only() {
        let h = home();
        assert!(safe_cache_path(&h.join("Library/Caches/com.example")));
        assert!(safe_cache_path(&h.join(".npm/_logs/x.log")));
        assert!(!safe_cache_path(&h.join("Documents/thing")));
        assert!(!safe_cache_path(&h.join("Library/Mobile Documents/x/y")));
        assert!(!safe_cache_path(&h.join(".ssh/id_rsa")));
        assert!(!safe_cache_path(&h.join(".config/mole/whitelist")));
        assert!(!safe_cache_path(&h));
        assert!(!safe_cache_path(Path::new("/etc/hosts")));
    }

    #[test]
    fn protection_follows_mole() {
        let p = Protector::load();
        let h = home();
        assert!(matches!(p.check(&h.join("Library/Caches/JetBrains/IntelliJ")), Some((_, true))));
        assert!(matches!(p.check(&h.join("Library/Caches/com.apple.finder")), Some((_, false))));
        assert!(matches!(p.check(&h.join("Library/Caches/com.1password.1password")), Some((_, false))));
        assert!(p.check(&h.join("Library/Caches/com.tinyspeck.slackmacgap")).is_none());
    }

    #[test]
    fn rules_table_parses() {
        let rules: Vec<_> = RULES.lines().filter(|l| l.split('\t').count() >= 3).collect();
        assert!(rules.len() > 400, "expected Mole's ~437 rules, got {}", rules.len());
        assert!(rules.iter().all(|l| l.split('\t').nth(1).unwrap().starts_with('~')));
    }
}
