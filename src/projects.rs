//! Safety checks for generated folders inside projects, and the two project categories.

use crate::model::{Category, Group, Item, Protected};
use crate::walk::{FoundProject, DEPENDENCY_NAMES, FILE_ARTIFACTS};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Names that are only safe when Git ignores them (could be real source otherwise).
const AMBIGUOUS: &[&str] = &["build", "dist", "out", "coverage", ".cache", "target"];

pub enum Verdict {
    Safe,
    /// Protected, but the user may force-select it (goes to the Trash).
    Soft(String),
    /// Never touched.
    Hard(String),
}

fn sibling(path: &Path, names: &[&str]) -> bool {
    let parent = path.parent().unwrap_or(path);
    names.iter().any(|n| parent.join(n).exists())
}

fn sibling_ext(path: &Path, ext: &str) -> bool {
    let parent = path.parent().unwrap_or(path);
    std::fs::read_dir(parent)
        .map(|rd| rd.flatten().any(|e| e.path().extension().is_some_and(|x| x == ext)))
        .unwrap_or(false)
}

/// Marker that proves a generated folder is what its name says.
fn marker_check(path: &Path, name: &str) -> Option<&'static str> {
    let ok = match name {
        "node_modules" | ".next" | ".nuxt" | ".svelte-kit" | ".turbo" | ".parcel-cache" | ".angular"
        | ".expo" | ".vite" | ".pnp.cjs" | ".pnp.js" => sibling(path, &["package.json"]),
        ".venv" | "venv" => path.join("pyvenv.cfg").is_file(),
        "Pods" => sibling(path, &["Podfile"]),
        ".gradle" => sibling(path, &["build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"]),
        ".build" => sibling(path, &["Package.swift"]),
        ".dart_tool" => sibling(path, &["pubspec.yaml"]),
        ".terraform" => sibling_ext(path, "tf"),
        "bower_components" => sibling(path, &["bower.json"]),
        "elm-stuff" => sibling(path, &["elm.json"]),
        ".pio" => sibling(path, &["platformio.ini"]),
        _ => true,
    };
    (!ok).then_some(match name {
        "node_modules" | ".next" | ".nuxt" | ".svelte-kit" | ".turbo" | ".parcel-cache" | ".angular"
        | ".expo" | ".vite" | ".pnp.cjs" | ".pnp.js" => "no package.json next to it",
        ".venv" | "venv" => "not a Python virtual environment",
        _ => "the project file that creates it is missing",
    })
}

struct GitFacts {
    tracked: HashSet<PathBuf>,
    ignored: HashSet<PathBuf>,
}

/// One `git ls-files` and one `git check-ignore` per repository, for all its artifacts.
fn git_facts(root: &Path, artifacts: &[PathBuf]) -> Option<GitFacts> {
    let rels: Vec<String> = artifacts
        .iter()
        .filter_map(|a| a.strip_prefix(root).ok())
        .map(|r| r.to_string_lossy().into_owned())
        .collect();
    let listed = Command::new("git")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z", "--"])
        .args(&rels)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !listed.status.success() {
        return None;
    }
    let files: Vec<String> = listed
        .stdout
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    let mut tracked = HashSet::new();
    for (rel, path) in rels.iter().zip(artifacts) {
        let prefix = format!("{rel}/");
        if files.iter().any(|f| f == rel || f.starts_with(&prefix)) {
            tracked.insert(path.clone());
        }
    }

    let mut ignored = HashSet::new();
    let mut child = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["check-ignore", "-z", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let input: Vec<u8> = rels
            .iter()
            .zip(artifacts)
            .flat_map(|(rel, path)| {
                let slash = if path.is_dir() { "/" } else { "" };
                format!("{rel}{slash}\0").into_bytes()
            })
            .collect();
        let _ = stdin.write_all(&input);
    }
    let out = child.wait_with_output().ok()?;
    for entry in out.stdout.split(|b| *b == 0).filter(|s| !s.is_empty()) {
        let rel = String::from_utf8_lossy(entry);
        ignored.insert(root.join(rel.trim_end_matches('/')));
    }
    Some(GitFacts { tracked, ignored })
}

pub struct ProjectScan {
    pub categories: Vec<Category>,
    pub projects: Vec<FoundProject>,
}

fn empty_categories() -> (Category, Category) {
    let build = Category::new(
        "projects:build",
        Group::Projects,
        "Project build output & caches",
        "Build output and tool caches inside projects (.next, dist, build, target, __pycache__, .gradle…).",
        "Recreated on the next build or run.",
    );
    let mut deps = Category::new(
        "projects:deps",
        Group::Projects,
        "Project dependencies",
        "Installed dependencies inside projects (node_modules, .venv, Pods…).",
        "Run npm/pnpm install, uv sync or pod install before working on the project again.",
    );
    deps.default_on = false;
    (build, deps)
}

/// Project folders found so far, before the Git and safety checks (shown while the scan
/// runs; nothing can be cleaned until the scan has finished). Common names like `build`
/// wait as "checking" until Git has been asked.
pub fn provisional(projects: &[FoundProject], artifacts: &[(PathBuf, usize)], sizes: &HashMap<PathBuf, u64>) -> Vec<Category> {
    let (mut build, mut deps) = empty_categories();
    for (path, index) in artifacts {
        let Some(&size) = sizes.get(path) else { continue };
        let Some(project) = projects.get(*index) else { continue };
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let category = if DEPENDENCY_NAMES.contains(&name.as_str()) || FILE_ARTIFACTS.contains(&name.as_str()) {
            &mut deps
        } else {
            &mut build
        };
        if AMBIGUOUS.contains(&name.as_str()) {
            category.protected.push(Protected {
                path: path.clone(),
                size,
                reason: "checking with Git…".into(),
                forceable: false,
                project: Some(project.path.clone()),
            });
        } else {
            let mut item = Item::new(path.clone(), project.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
            item.size = size;
            item.project = Some(project.path.clone());
            category.items.push(item);
        }
    }
    vec![build, deps]
}

pub fn categories(
    projects: Vec<FoundProject>,
    artifacts: Vec<(PathBuf, usize)>,
    sizes: &HashMap<PathBuf, u64>,
) -> ProjectScan {
    let running = crate::util::dev_server_dirs();
    let mut by_project: HashMap<usize, Vec<PathBuf>> = HashMap::new();
    for (path, index) in artifacts {
        by_project.entry(index).or_default().push(path);
    }
    let facts: HashMap<usize, Option<GitFacts>> = by_project
        .par_iter()
        .filter(|(index, _)| projects[**index].git)
        .map(|(index, paths)| (*index, git_facts(&projects[*index].path, paths)))
        .collect();

    let (mut build, mut deps) = empty_categories();

    let mut keys: Vec<&usize> = by_project.keys().collect();
    keys.sort_by_key(|i| &projects[**i].path);
    for index in keys {
        let project = &projects[*index];
        let busy = running.iter().any(|cwd| cwd.starts_with(&project.path));
        let git = facts.get(index).and_then(|f| f.as_ref());
        let label = project.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        for path in &by_project[index] {
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let verdict = verdict(path, &name, project, git, busy);
            let size = sizes.get(path).copied().unwrap_or(0);
            let category = if DEPENDENCY_NAMES.contains(&name.as_str()) || FILE_ARTIFACTS.contains(&name.as_str()) {
                &mut deps
            } else {
                &mut build
            };
            match verdict {
                Verdict::Safe => {
                    let mut item = Item::new(path.clone(), label.clone());
                    item.size = size;
                    item.project = Some(project.path.clone());
                    category.items.push(item);
                }
                Verdict::Soft(reason) => category.protected.push(Protected {
                    path: path.clone(),
                    size,
                    reason,
                    forceable: true,
                    project: Some(project.path.clone()),
                }),
                Verdict::Hard(reason) => category.protected.push(Protected {
                    path: path.clone(),
                    size,
                    reason,
                    forceable: false,
                    project: Some(project.path.clone()),
                }),
            }
        }
    }
    ProjectScan { categories: vec![build, deps], projects }
}

/// A common folder name is clearly generated when a build tool left its fingerprint.
fn proven_generated(path: &Path, name: &str) -> bool {
    (name == "target" && sibling(path, &["Cargo.toml"]))
        || ["CMakeCache.txt", "build.ninja", ".ninja_log", "CMakeFiles"].iter().any(|f| path.join(f).exists())
}

fn verdict(path: &Path, name: &str, project: &FoundProject, git: Option<&GitFacts>, busy: bool) -> Verdict {
    if path.is_dir() && path.join(".git").exists() {
        return Verdict::Hard("contains its own Git repository".into());
    }
    let ambiguous = AMBIGUOUS.contains(&name) && !proven_generated(path, name);
    if project.git {
        let Some(git) = git else { return Verdict::Soft("Git status unavailable".into()) };
        if git.tracked.contains(path) {
            return Verdict::Soft("tracked by Git (committed files)".into());
        }
        if ambiguous && !git.ignored.contains(path) {
            return Verdict::Soft("not Git-ignored, might be real files".into());
        }
    } else if ambiguous {
        return Verdict::Soft("common folder name outside Git, might be real files".into());
    }
    if let Some(reason) = marker_check(path, name) {
        return Verdict::Soft(reason.into());
    }
    if busy {
        return Verdict::Soft("a dev server is running in this project".into());
    }
    Verdict::Safe
}

/// Re-checked right before deleting a project artifact.
pub fn still_safe(path: &Path) -> Result<(), String> {
    let md = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if md.file_type().is_symlink() {
        return Err("became a symlink".into());
    }
    if md.is_dir() && path.join(".git").exists() {
        return Err("contains its own Git repository".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn git(dir: &Path, args: &[&str]) {
        let ok = Command::new("git").arg("-C").arg(dir).args(args)
            .env("GIT_AUTHOR_NAME", "t").env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t").env("GIT_COMMITTER_EMAIL", "t@t")
            .stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap().success();
        assert!(ok, "git {args:?}");
    }

    #[test]
    fn verdicts_match_the_safety_rules() {
        let root = std::env::temp_dir().join(format!("pcleaner-test-verdicts-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let repo = root.join("repo");
        for d in ["build", "dist", "node_modules", "out", "cmake/build"] {
            fs::create_dir_all(repo.join(d)).unwrap();
        }
        fs::write(repo.join("package.json"), "{}").unwrap();
        fs::write(repo.join(".gitignore"), "build/\nnode_modules/\n").unwrap();
        fs::write(repo.join("dist/app.js"), "x").unwrap();
        fs::write(repo.join("out/x"), "x").unwrap();
        fs::write(repo.join("cmake/build/CMakeCache.txt"), "x").unwrap();
        git(&repo, &["init", "-q"]);
        git(&repo, &["add", "package.json", ".gitignore", "dist"]);
        git(&repo, &["commit", "-qm", "init"]);
        let project = FoundProject { path: repo.clone(), git: true };
        let arts: Vec<PathBuf> = ["build", "dist", "node_modules", "out", "cmake/build"].iter().map(|d| repo.join(d)).collect();
        let facts = git_facts(&repo, &arts).expect("git facts");
        let v = |d: &str| verdict(&repo.join(d), Path::new(d).file_name().unwrap().to_str().unwrap(), &project, Some(&facts), false);
        assert!(matches!(v("build"), Verdict::Safe), "ignored build is safe");
        assert!(matches!(v("node_modules"), Verdict::Safe));
        assert!(matches!(v("dist"), Verdict::Soft(r) if r.contains("tracked")));
        assert!(matches!(v("out"), Verdict::Soft(r) if r.contains("not Git-ignored")));
        assert!(matches!(v("cmake/build"), Verdict::Safe), "CMake fingerprint proves it is generated");
        assert!(matches!(verdict(&repo.join("node_modules"), "node_modules", &project, Some(&facts), true), Verdict::Soft(r) if r.contains("dev server")));

        let loose = root.join("loose");
        fs::create_dir_all(loose.join("build")).unwrap();
        fs::create_dir_all(loose.join("node_modules/.git")).unwrap();
        let plain = FoundProject { path: loose.clone(), git: false };
        assert!(matches!(verdict(&loose.join("build"), "build", &plain, None, false), Verdict::Soft(_)));
        assert!(matches!(verdict(&loose.join("node_modules"), "node_modules", &plain, None, false), Verdict::Hard(_)));
        fs::remove_dir_all(root).unwrap();
    }
}
