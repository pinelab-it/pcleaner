//! Personal rules from `~/.config/pcleaner/rules.toml` (or `$PCLEANER_RULES`).
//! They live only on this Mac: tune pcleaner to your own tools without publishing anything.
//!
//! ```toml
//! [[cache]]                         # folders whose contents are safe to delete
//! key = "grok-downloads"            # shown as category "local:grok-downloads"
//! title = "Grok downloads"
//! what = "Installer archives downloaded by the Grok CLI."
//! after = "Downloaded again on the next update."
//! paths = ["~/.grok/downloads/*"]   # globs; every match is one path you can pick
//! group = "dev"                     # dev | ai | system | other (default dev)
//! default_on = false                # selected by default? (default false)
//! app = "grok"                      # optional: skipped while this process runs
//! command = ["grok", "cache", "clean"]   # optional: run this instead of deleting
//!
//! [[versions]]                      # keep only the newest version in a folder
//! path = "~/.foo/sdks"              # glob allowed
//! kind = "versions"                 # versions | prefixed (name-1.2.3) | newest (by date)
//! files = false                     # true: versions are single files/symlinks, not folders
//!
//! [[protect]]                       # never clean these (any category)
//! path = "~/.grok/runtime*"
//! reason = "Grok runtime I use"
//! ```

use crate::model::{Category, Group, Item, Method, Protected};
use crate::toolchains::{older_in, Kind};
use crate::util::{expand, home};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    #[serde(default)]
    pub cache: Vec<CacheRule>,
    #[serde(default)]
    pub versions: Vec<VersionsRule>,
    #[serde(default)]
    pub protect: Vec<ProtectRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheRule {
    pub key: String,
    pub title: String,
    #[serde(default)]
    pub what: String,
    #[serde(default)]
    pub after: String,
    pub paths: Vec<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub default_on: bool,
    #[serde(default)]
    pub app: Option<String>,
    #[serde(default)]
    pub command: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionsRule {
    pub path: String,
    #[serde(default = "default_kind")]
    pub kind: String,
    /// Versions are single files (or symlinks), not only folders.
    #[serde(default)]
    pub files: bool,
}

fn default_kind() -> String {
    "versions".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectRule {
    pub path: String,
    #[serde(default)]
    pub reason: String,
}

pub fn rules_path() -> PathBuf {
    std::env::var_os("PCLEANER_RULES").map(PathBuf::from).unwrap_or_else(|| home().join(".config/pcleaner/rules.toml"))
}

/// The rules file, or an error message (a missing file is simply no rules).
pub fn load() -> Result<Rules, String> {
    let path = rules_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Rules::default()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let rules: Rules = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    for rule in &rules.cache {
        if rule.key.is_empty() || !rule.key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(format!("cache rule key {:?}: use letters, digits, - and _", rule.key));
        }
        if let Some(g) = &rule.group {
            parse_group(g)?;
        }
        if rule.command.as_ref().is_some_and(|c| c.is_empty()) {
            return Err(format!("cache rule {:?}: command is empty", rule.key));
        }
    }
    for rule in &rules.versions {
        parse_kind(&rule.kind)?;
    }
    Ok(rules)
}

fn parse_group(text: &str) -> Result<Group, String> {
    match text {
        "dev" => Ok(Group::Dev),
        "ai" => Ok(Group::Ai),
        "system" => Ok(Group::System),
        "other" => Ok(Group::Other),
        other => Err(format!("unknown group {other:?} (dev, ai, system, other)")),
    }
}

pub fn kind_of(text: &str) -> Kind {
    parse_kind(text).unwrap_or(Kind::Versions)
}

fn parse_kind(text: &str) -> Result<Kind, String> {
    match text {
        "versions" => Ok(Kind::Versions),
        "prefixed" => Ok(Kind::Prefixed),
        "newest" => Ok(Kind::Newest),
        other => Err(format!("unknown versions kind {other:?} (versions, prefixed, newest)")),
    }
}

/// Every existing path matching a `~/…` glob.
pub fn matches(pattern: &str) -> Vec<PathBuf> {
    let full = expand(pattern);
    if !pattern.contains(['*', '?', '[']) {
        return if std::fs::symlink_metadata(&full).is_ok() { vec![full] } else { Vec::new() };
    }
    glob::glob(&full.to_string_lossy())
        .map(|g| g.flatten().filter(|p| !p.file_name().is_some_and(|n| n == "." || n == "..")).collect())
        .unwrap_or_default()
}

/// Categories built from the personal rules (sizes are filled in by the scan).
pub fn categories(rules: &Rules) -> Vec<Category> {
    let mut cats = Vec::new();
    for rule in &rules.cache {
        let group = rule.group.as_deref().map(parse_group).and_then(Result::ok).unwrap_or(Group::Dev);
        let what = if rule.what.is_empty() { "Your own rule.".to_string() } else { rule.what.clone() };
        let mut cat = Category::new(&format!("local:{}", rule.key), group, &rule.title, &what, &rule.after);
        cat.default_on = rule.default_on;
        if let Some(cmd) = &rule.command {
            cat.method = Method::Command(cmd.clone());
        }
        for pattern in &rule.paths {
            for path in matches(pattern) {
                let mut item = Item::new(path, format!("your rule: {}", rule.key));
                item.app = rule.app.clone();
                cat.items.push(item);
            }
        }
        if !cat.items.is_empty() || cat.is_command() {
            cats.push(cat);
        }
    }
    if !rules.versions.is_empty() {
        let mut cat = Category::new(
            "local:oldversions",
            Group::Dev,
            "Older versions (your rules)",
            "Older versions in folders listed in your rules file. The newest version is always kept.",
            "Reinstall an old version if a project still needs it.",
        );
        cat.default_on = false;
        for rule in &rules.versions {
            let Ok(kind) = parse_kind(&rule.kind) else { continue };
            for dir in matches(&rule.path).into_iter().filter(|p| p.is_dir()) {
                for (path, kept) in older_in(&dir, kind, rule.files) {
                    cat.items.push(Item::new(path, format!("newer kept: {kept}")));
                }
            }
        }
        if !cat.items.is_empty() {
            cats.push(cat);
        }
    }
    cats
}

/// Move every path covered by a protect rule (or inside one) out of the cleanable items.
pub fn apply_protection(rules: &Rules, cats: &mut [Category]) {
    let protected: Vec<(PathBuf, String)> = rules
        .protect
        .iter()
        .flat_map(|r| {
            let reason = if r.reason.is_empty() { "protected by your rules".to_string() } else { format!("your rules: {}", r.reason) };
            matches(&r.path).into_iter().map(move |p| (p, reason.clone()))
        })
        .collect();
    if protected.is_empty() {
        return;
    }
    let covered = |path: &Path| protected.iter().find(|(p, _)| path.starts_with(p) || p.starts_with(path)).map(|(_, r)| r.clone());
    for cat in cats.iter_mut() {
        let items = std::mem::take(&mut cat.items);
        for item in items {
            match covered(&item.path) {
                Some(reason) => cat.protected.push(Protected {
                    path: item.path,
                    size: item.size,
                    reason,
                    forceable: false,
                    project: item.project,
                }),
                None => cat.items.push(item),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_rejects() {
        let rules: Rules = toml::from_str(
            r#"
            [[cache]]
            key = "x"
            title = "X"
            paths = ["~/.x/cache/*"]
            [[versions]]
            path = "~/.x/sdks"
            kind = "prefixed"
            [[protect]]
            path = "~/.x/keep"
            "#,
        )
        .unwrap();
        assert_eq!(rules.cache.len(), 1);
        assert!(!rules.cache[0].default_on, "personal rules are off unless asked");
        assert!(toml::from_str::<Rules>("[[cache]]\nkey='x'\ntitle='X'\npaths=[]\ntypo=1").is_err(), "unknown fields are errors");
    }

    #[test]
    fn protect_rules_lock_paths() {
        let root = std::env::temp_dir().join(format!("pcleaner-test-local-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("keep/inner")).unwrap();
        std::fs::create_dir_all(root.join("drop")).unwrap();
        let rules = Rules {
            protect: vec![ProtectRule { path: root.join("keep").to_string_lossy().into_owned(), reason: String::new() }],
            ..Default::default()
        };
        let mut cat = Category::new("c", Group::Dev, "C", "", "");
        cat.items = vec![Item::new(root.join("keep/inner"), ""), Item::new(root.join("drop"), "")];
        apply_protection(&rules, std::slice::from_mut(&mut cat));
        assert_eq!(cat.items.len(), 1);
        assert_eq!(cat.protected.len(), 1);
        assert!(!cat.protected[0].forceable);
        std::fs::remove_dir_all(root).unwrap();
    }
}
