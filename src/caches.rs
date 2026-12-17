//! Developer tool caches, AI model stores and "other" categories.

use crate::model::{Category, Group, Item, Method};
use crate::util::{expand, home, run};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

const REFETCH: &str = "Re-downloaded automatically when needed.";

fn children(path: &str) -> Vec<PathBuf> {
    fs::read_dir(expand(path)).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default()
}

fn located(cmd: &[&str], fallback: &str) -> PathBuf {
    run(cmd, Duration::from_secs(5))
        .and_then(|out| out.lines().last().map(PathBuf::from))
        .unwrap_or_else(|| expand(fallback))
}

fn exists(path: &PathBuf) -> bool {
    fs::symlink_metadata(path).is_ok()
}

struct Spec {
    key: &'static str,
    title: &'static str,
    what: &'static str,
    after: &'static str,
    command: Option<&'static [&'static str]>,
    default_on: bool,
    paths: fn() -> Vec<PathBuf>,
}

const DEV: &[Spec] = &[
    Spec { key: "dev:uv", title: "uv cache", what: "Python packages downloaded by uv.",
        after: "Emptied completely; uv re-downloads packages on the next sync. Your .venv folders and installed Pythons are not affected.",
        command: Some(&["uv", "cache", "clean"]), default_on: true,
        paths: || vec![located(&["uv", "cache", "dir"], "~/.cache/uv")] },
    Spec { key: "dev:npm", title: "npm cache", what: "Packages downloaded by npm.", after: REFETCH,
        command: Some(&["npm", "cache", "clean", "--force"]), default_on: true,
        paths: || vec![expand("~/.npm/_cacache")] },
    Spec { key: "dev:pnpm", title: "pnpm store", what: "pnpm's shared package store.",
        after: "Only packages no project uses are pruned.",
        command: Some(&["pnpm", "store", "prune"]), default_on: true,
        paths: || vec![located(&["pnpm", "store", "path"], "~/Library/pnpm/store")] },
    Spec { key: "dev:brew", title: "Homebrew downloads", what: "Homebrew downloads and old package versions.",
        after: "Installed software is not touched.",
        command: Some(&["brew", "cleanup", "--prune=all", "-s"]), default_on: true,
        paths: || vec![located(&["brew", "--cache"], "~/Library/Caches/Homebrew")] },
    Spec { key: "dev:yarn", title: "Yarn cache", what: "Packages downloaded by Yarn.", after: REFETCH,
        command: None, default_on: true,
        paths: || [children("~/Library/Caches/Yarn"), children("~/.yarn/berry/cache")].concat() },
    Spec { key: "dev:bun", title: "Bun cache", what: "Packages downloaded by Bun.", after: REFETCH,
        command: None, default_on: true, paths: || children("~/.bun/install/cache") },
    Spec { key: "dev:pip", title: "pip cache", what: "Packages downloaded by pip.", after: REFETCH,
        command: None, default_on: true, paths: || children("~/Library/Caches/pip") },
    Spec { key: "dev:pods", title: "CocoaPods cache", what: "Pods downloaded by CocoaPods.", after: REFETCH,
        command: None, default_on: true, paths: || children("~/Library/Caches/CocoaPods") },
    Spec { key: "dev:go", title: "Go build cache", what: "Go compiler build cache.",
        after: "The next Go build is slower once.", command: None, default_on: true,
        paths: || children("~/Library/Caches/go-build") },
    Spec { key: "dev:cargo", title: "Cargo download cache", what: "Crates downloaded by Cargo.", after: REFETCH,
        command: None, default_on: true,
        paths: || [children("~/.cargo/registry/cache"), children("~/.cargo/registry/src")].concat() },
    Spec { key: "dev:gradle", title: "Gradle caches", what: "Gradle's dependency and build caches, downloaded Gradle versions, auto-downloaded JDKs and daemon logs.",
        after: "The next Gradle/Android build re-downloads what it needs and is slower once. Skipped while a Gradle daemon is running (stop it with ./gradlew --stop).",
        command: None, default_on: true,
        paths: || ["~/.gradle/caches", "~/.gradle/wrapper/dists", "~/.gradle/jdks", "~/.gradle/daemon"].iter().map(|p| expand(p)).collect() },
    Spec { key: "dev:nuget", title: "NuGet packages", what: "Packages downloaded by NuGet/.NET, and its HTTP cache.",
        after: "Restored on the next dotnet restore or build.",
        command: Some(&["dotnet", "nuget", "locals", "all", "--clear"]), default_on: true,
        paths: || vec![expand("~/.nuget/packages"), expand("~/.local/share/NuGet/http-cache"), expand("~/.local/share/NuGet/v3-cache")] },
    Spec { key: "dev:pio", title: "PlatformIO cache", what: "PlatformIO download cache.", after: REFETCH,
        command: None, default_on: true, paths: || children("~/.platformio/.cache") },
    Spec { key: "dev:arduino", title: "Toolchain downloads & temp files",
        what: "Downloaded installer archives and temp files of Arduino, ESP-IDF and the Android SDK.",
        after: "Installed boards, libraries, toolchains and SDK packages stay.", command: None, default_on: true,
        paths: || [
            children("~/Library/Arduino15/staging"), children("~/Library/Arduino15/tmp"), children("~/.espressif/dist"),
            children("~/Library/Android/sdk/.temp"), children("~/Library/Android/sdk/.downloadIntermediates"),
        ].concat() },
    Spec { key: "dev:maven", title: "Maven repository", what: "Java libraries downloaded by Maven (~/.m2/repository).",
        after: "Re-downloaded on the next build. Libraries you installed only locally (mvn install) must be rebuilt.",
        command: None, default_on: false, paths: || children("~/.m2/repository") },
    Spec { key: "dev:jvm", title: "Scala & Kotlin/Native caches",
        what: "Ivy, sbt and Coursier download caches, and Kotlin/Native dependencies and caches.", after: REFETCH,
        command: None, default_on: true,
        paths: || [
            children("~/.ivy2/cache"), children("~/.sbt/boot"), children("~/.cache/coursier"),
            children("~/Library/Caches/Coursier"), children("~/.konan/cache"), children("~/.konan/dependencies"),
        ].concat() },
    Spec { key: "dev:dart", title: "Dart & Flutter package cache", what: "Packages downloaded by pub (~/.pub-cache).",
        after: "Restored on the next flutter pub get / dart pub get. Globally activated tools stay.",
        command: None, default_on: true,
        paths: || [children("~/.pub-cache/hosted"), children("~/.pub-cache/git")].concat() },
    Spec { key: "dev:editors", title: "Code editor caches & logs",
        what: "Downloaded extension packages and logs of VS Code, Cursor, Windsurf and VSCodium.",
        after: "Installed extensions and settings stay.", command: None, default_on: true,
        paths: || ["Code", "Code - Insiders", "Cursor", "Windsurf", "VSCodium"]
            .iter()
            .flat_map(|app| {
                let base = format!("~/Library/Application Support/{app}");
                [children(&format!("{base}/CachedExtensionVSIXs")), children(&format!("{base}/logs"))].concat()
            })
            .collect() },
    Spec { key: "dev:derived", title: "Xcode DerivedData", what: "Xcode build products and indexes.",
        after: "The next Xcode build is slower once.", command: None, default_on: true,
        paths: || children("~/Library/Developer/Xcode/DerivedData") },
    Spec { key: "dev:simcache", title: "Simulator caches", what: "iOS Simulator caches.",
        after: "Recreated by the simulator.", command: None, default_on: true,
        paths: || children("~/Library/Developer/CoreSimulator/Caches") },
    Spec { key: "dev:devsupport", title: "Xcode device support",
        what: "Debug symbols Xcode copied from your iPhone, iPad or Watch.",
        after: "Copied again (takes minutes) the next time you connect that device.", command: None,
        default_on: false,
        paths: || ["iOS", "watchOS", "tvOS", "visionOS"]
            .iter()
            .flat_map(|os| children(&format!("~/Library/Developer/Xcode/{os} DeviceSupport")))
            .collect() },
];

const AI: &[Spec] = &[
    Spec { key: "ai:hf", title: "Hugging Face models", what: "Models and datasets downloaded by Hugging Face libraries.",
        after: "Re-downloaded (often GBs) the next time they are used.", command: None, default_on: false,
        paths: || children("~/.cache/huggingface/hub")
            .into_iter()
            .filter(|p| p.file_name().is_some_and(|n| {
                let n = n.to_string_lossy();
                n.starts_with("models--") || n.starts_with("datasets--")
            }))
            .chain(children("~/.cache/huggingface/xet"))
            .collect() },
    Spec { key: "ai:ollama", title: "Ollama models", what: "All models pulled with Ollama (~/.ollama/models).",
        after: "Pull them again with `ollama pull`.", command: None, default_on: false,
        paths: || vec![expand("~/.ollama/models")] },
    Spec { key: "ai:lmstudio", title: "LM Studio models", what: "Models downloaded in LM Studio.",
        after: "Download them again in LM Studio.", command: None, default_on: false,
        paths: || ["~/.lmstudio/models", "~/.cache/lm-studio/models"]
            .iter()
            .flat_map(|d| children(d))
            .flat_map(|publisher| fs::read_dir(&publisher).map(|rd| rd.flatten().map(|e| e.path()).collect::<Vec<_>>()).unwrap_or_default())
            .collect() },
    Spec { key: "ai:torch", title: "PyTorch & Whisper models", what: "Checkpoints downloaded by torch.hub and Whisper.",
        after: "Re-downloaded the next time they are used.", command: None, default_on: false,
        paths: || [children("~/.cache/torch/hub"), children("~/.cache/whisper")].concat() },
];

fn build(spec: &Spec, group: Group) -> Option<Category> {
    if let Some(cmd) = spec.command {
        crate::util::which(cmd[0])?;
    }
    let mut cat = Category::new(spec.key, group, spec.title, spec.what, spec.after);
    cat.default_on = spec.default_on;
    if let Some(cmd) = spec.command {
        cat.method = Method::Command(cmd.iter().map(|s| s.to_string()).collect());
    }
    let label = spec.title.to_string();
    cat.items = (spec.paths)().into_iter().filter(exists).map(|p| Item::new(p, label.clone())).collect();
    (!cat.items.is_empty()).then_some(cat)
}

pub fn dev_and_ai() -> Vec<Category> {
    let mut cats: Vec<Category> = std::thread::scope(|scope| {
        let versions = scope.spawn(crate::toolchains::category);
        let handles: Vec<_> = DEV
            .iter()
            .map(|s| (s, Group::Dev))
            .chain(AI.iter().map(|s| (s, Group::Ai)))
            .map(|(spec, group)| scope.spawn(move || build(spec, group)))
            .collect();
        let mut cats: Vec<Category> = handles.into_iter().filter_map(|h| h.join().ok().flatten()).collect();
        cats.extend(versions.join().ok().flatten());
        cats
    });
    // Gradle's daemon (a java process) uses these folders while it runs.
    for cat in cats.iter_mut().filter(|c| c.key == "dev:gradle") {
        for item in &mut cat.items {
            item.app = Some("Gradle".into());
        }
    }
    cats.sort_by_key(|c| c.group);
    cats
}

pub fn other() -> Vec<Category> {
    let mut cats: Vec<Category> = crate::clones::category().into_iter().collect();
    if let Some(out) = run(&["docker", "system", "df", "--format", "{{.Reclaimable}}"], Duration::from_secs(8)) {
        let mut cat = Category::new(
            "other:docker",
            Group::Other,
            "Docker unused data",
            "Stopped containers, unused networks, dangling images and build cache.",
            "Stopped containers are gone for good.",
        );
        cat.default_on = false;
        cat.method = Method::Command(vec!["docker".into(), "system".into(), "prune".into(), "-f".into()]);
        cat.estimate = Some(out.lines().map(parse_size).sum());
        cats.push(cat);
    }
    let trash = home().join(".Trash");
    let mut cat = Category::new(
        "other:trash",
        Group::Other,
        "Trash",
        "Files already in your Trash.",
        "Gone for good, cannot be recovered.",
    );
    cat.default_on = false;
    match fs::read_dir(&trash) {
        Ok(rd) => cat.items = rd.flatten().map(|e| Item::new(e.path(), "Trash")).collect(),
        Err(_) => {
            // macOS hides ~/.Trash from terminals without Full Disk Access; Finder can still
            // list it and empty it (its folder sizes stay unknown).
            let names = run(&["osascript", "-e", FINDER_TRASH_NAMES], Duration::from_secs(10)).unwrap_or_default();
            let names: Vec<&str> = names.lines().filter(|l| !l.trim().is_empty()).collect();
            if names.is_empty() {
                cats.push(cat); // empty Trash: hidden (0 B, nothing found)
                return cats;
            }
            cat.items = names.iter().map(|n| Item::new(trash.join(n), "in the Trash")).collect();
            cat.method = Method::Command(vec![
                "osascript".into(),
                "-e".into(),
                "tell application \"Finder\" to empty trash".into(),
            ]);
            cat.size_known = false;
            cat.what = format!(
                "{} item{} in your Trash. macOS hides their size from this terminal: to see it, add your terminal app in System Settings → Privacy & Security → Full Disk Access.",
                names.len(),
                if names.len() == 1 { "" } else { "s" }
            );
        }
    }
    cats.push(cat);
    cats
}

const FINDER_TRASH_NAMES: &str = r#"tell application "Finder"
set out to ""
repeat with f in (get items of trash)
set out to out & (name of f) & linefeed
end repeat
return out
end tell"#;

/// "1.2GB (50%)" → bytes.
fn parse_size(text: &str) -> u64 {
    let text = text.split_whitespace().next().unwrap_or("");
    let digits: String = text.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let value: f64 = digits.parse().unwrap_or(0.0);
    let unit = text[digits.len()..].to_ascii_uppercase();
    let scale = match unit.as_str() {
        "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        "TB" => 1e12,
        _ => 1.0,
    };
    (value * scale) as u64
}
