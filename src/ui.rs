//! Terminal interface: overview → per-category path list → review & Mole-style cleaning.

use crate::clean::{self, Step, StepState};
use crate::model::{Category, Group, Method, Selection};
use crate::scan::{scan, ScanOutput};
use crate::util::{disk_space, free_space, home, human, tilde};
use crate::walk::Progress;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Padding, Paragraph, Row, Table, TableState, Wrap};
use ratatui::{DefaultTerminal, Frame};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ACCENT: Color = Color::Rgb(217, 119, 87);
const MUTED: Color = Color::Rgb(128, 128, 128);
const DIM: Color = Color::Rgb(85, 85, 85);
const OK: Color = Color::Rgb(152, 195, 121);
const WARN: Color = Color::Rgb(229, 192, 123);
const BAD: Color = Color::Rgb(224, 108, 117);
const INFO: Color = Color::Rgb(97, 175, 239);
const SPIN: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const RULE: &str = "════════════════════════════════════════════════════════════════";

fn fg(color: Color) -> Style {
    Style::new().fg(color)
}
fn bold(color: Color) -> Style {
    Style::new().fg(color).add_modifier(Modifier::BOLD)
}
fn span<'a>(text: impl Into<String>, style: Style) -> Span<'a> {
    Span::styled(text.into(), style)
}
fn hints<'a>(pairs: &[(&str, &str)]) -> Line<'a> {
    let mut spans = Vec::new();
    for (i, (key, label)) in pairs.iter().enumerate() {
        if i > 0 {
            spans.push(span("   ", Style::new()));
        }
        spans.push(span(*key, bold(ACCENT)));
        spans.push(span(format!(" {label}"), fg(MUTED)));
    }
    Line::from(spans)
}

enum RowKind {
    Group(Group),
    Cat(usize),
}

#[derive(PartialEq, Clone, Copy)]
enum EntryKind {
    Item,
    Protected,
    Locked,
    Info,
}

struct Entry {
    kind: EntryKind,
    path: PathBuf,
    size: u64,
    note: String,
}

struct ItemsView {
    cat: usize,
    entries: Vec<Entry>,
    table: TableState,
}

#[derive(PartialEq, Clone, Copy)]
enum Phase {
    Confirm,
    Empty,
    Running,
    Done,
}

struct ReviewView {
    steps: Arc<Mutex<Vec<Step>>>,
    phase: Phase,
    scroll: usize,
    free_before: u64,
    free_after: u64,
    started: Instant,
    elapsed: Duration,
    finished: Arc<AtomicBool>,
    dry: bool,
}

struct UsageView {
    dir: PathBuf,
    size: u64,
    /// Cleanable below `dir`, and protected paths there that could be forced.
    cleanable: u64,
    protected: u64,
    /// (path, size, is folder, cleanable below it, protected below it);
    /// a None path is the "smaller items" row.
    entries: Vec<(Option<PathBuf>, u64, bool, u64, u64)>,
    table: TableState,
}

enum ScanMsg {
    Update(Vec<Category>),
    Done(ScanOutput),
}

enum View {
    Overview,
    Usage(UsageView),
    Items(ItemsView),
    Review(ReviewView),
}

pub struct App {
    progress: Arc<Progress>,
    scan_rx: Option<Receiver<ScanMsg>>,
    macos_volumes: u64,
    fda: bool,
    scan_started: Instant,
    cats: Vec<Category>,
    projects: usize,
    home_size: u64,
    scan_time: Duration,
    sel: Selection,
    seen: HashSet<String>,
    rows: Vec<RowKind>,
    table: TableState,
    view: View,
    frame: usize,
    quit: bool,
    /// Started with --dry-run: cleaning only simulates.
    dry: bool,
    /// The review was confirmed and the admin password must be asked first.
    need_sudo: bool,
    /// Scan the whole disk instead of the home folder.
    full: bool,
    usage: std::collections::HashMap<PathBuf, (u64, bool)>,
    usage_root: PathBuf,
    walked: u64,
}

impl App {
    fn new(dry: bool, full: bool) -> Self {
        let mut app = App {
            dry,
            need_sudo: false,
            full,
            usage: Default::default(),
            usage_root: home(),
            walked: 0,
            progress: Arc::new(Progress::default()),
            scan_rx: None,
            macos_volumes: 0,
            fda: crate::util::full_disk_access(),
            scan_started: Instant::now(),
            cats: Vec::new(),
            projects: 0,
            home_size: 0,
            scan_time: Duration::ZERO,
            sel: Selection::default(),
            seen: HashSet::new(),
            rows: Vec::new(),
            table: TableState::default(),
            view: View::Overview,
            frame: 0,
            quit: false,
        };
        app.start_scan();
        app
    }

    fn start_scan(&mut self) {
        let progress = Arc::new(Progress::default());
        self.progress = progress.clone();
        let (tx, rx) = channel();
        let full = self.full;
        std::thread::spawn(move || {
            let live = Mutex::new(tx.clone());
            let out = scan(&progress, full, &|cats| {
                let _ = live.lock().unwrap().send(ScanMsg::Update(cats));
            });
            let _ = tx.send(ScanMsg::Done(out));
        });
        self.scan_rx = Some(rx);
        self.scan_started = Instant::now();
    }

    fn scanning(&self) -> bool {
        self.scan_rx.is_some()
    }

    fn poll_scan(&mut self) {
        // Take only the newest update; partial lists replace each other.
        let mut latest = None;
        let mut done = None;
        if let Some(rx) = &self.scan_rx {
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    ScanMsg::Update(cats) => latest = Some(cats),
                    ScanMsg::Done(out) => done = Some(out),
                }
            }
        }
        if let Some(out) = done {
            self.scan_rx = None;
            self.usage = out.usage;
            self.usage_root = out.root;
            self.walked = out.walked;
            self.projects = out.projects.len();
            self.home_size = out.home_size;
            self.scan_time = out.elapsed;
            self.macos_volumes = out.macos_volumes;
            self.fda = out.fda;
            self.sel.forced.retain(|p| std::fs::symlink_metadata(p).is_ok());
            self.sel.excluded.retain(|p| std::fs::symlink_metadata(p).is_ok());
            self.apply_categories(out.categories);
        } else if let Some(cats) = latest {
            self.apply_categories(cats);
        }
    }

    /// Show a new list of categories, keeping the cursor, selections and an open path list.
    fn apply_categories(&mut self, cats: Vec<Category>) {
        let first = self.cats.is_empty();
        let current = self.current_cat().map(|c| c.key.clone());
        let open = match &self.view {
            View::Items(v) => Some((self.cats[v.cat].key.clone(), v.table.selected())),
            _ => None,
        };
        self.cats = cats;
        for cat in &self.cats {
            if self.seen.insert(cat.key.clone()) && cat.default_on {
                self.sel.marked.insert(cat.key.clone());
            }
        }
        self.rebuild_rows();
        let row = current
            .and_then(|key| self.rows.iter().position(|r| matches!(r, RowKind::Cat(i) if self.cats[*i].key == key)))
            .or_else(|| if first { None } else { self.table.selected() })
            .unwrap_or(1)
            .min(self.rows.len().saturating_sub(1));
        self.table.select(Some(row));
        if let Some((key, selected)) = open {
            match self.cats.iter().position(|c| c.key == key).and_then(|ci| self.items_view(ci)) {
                Some(mut view) => {
                    view.table.select(selected.map(|s| s.min(view.entries.len().saturating_sub(1))));
                    self.view = View::Items(view);
                }
                None => self.view = View::Overview,
            }
        }
    }

    fn visible(&self) -> Vec<usize> {
        let mut idx: Vec<usize> = (0..self.cats.len())
            .filter(|&i| {
                let c = &self.cats[i];
                c.found() > 0
                    || (c.admin && !c.items.is_empty())
                    || !c.size_known
                    || !c.protected.is_empty()
                    || (c.group.audit() && !c.items.is_empty())
                    || c.group == Group::Projects
            })
            .collect();
        idx.sort_by_key(|&i| (self.cats[i].group, std::cmp::Reverse(self.cats[i].found())));
        idx
    }

    fn rebuild_rows(&mut self) {
        let visible = self.visible();
        self.rows.clear();
        for group in Group::ALL {
            let in_group: Vec<usize> = visible.iter().copied().filter(|&i| self.cats[i].group == group).collect();
            if !in_group.is_empty() {
                self.rows.push(RowKind::Group(group));
                self.rows.extend(in_group.into_iter().map(RowKind::Cat));
            }
        }
    }

    fn current_row(&self) -> Option<&RowKind> {
        self.table.selected().and_then(|i| self.rows.get(i))
    }

    fn current_cat(&self) -> Option<&Category> {
        match self.current_row() {
            Some(RowKind::Cat(i)) => self.cats.get(*i),
            _ => None,
        }
    }

    fn visible_idx(&self) -> Vec<usize> {
        self.rows
            .iter()
            .filter_map(|r| match r {
                RowKind::Cat(i) => Some(*i),
                _ => None,
            })
            .collect()
    }

    fn visible_cats(&self) -> impl Iterator<Item = &Category> {
        self.rows.iter().filter_map(|r| match r {
            RowKind::Cat(i) => Some(&self.cats[*i]),
            _ => None,
        })
    }

    // ── keys ────────────────────────────────────────────────────────────────

    fn on_key(&mut self, code: KeyCode, ctrl: bool) {
        if ctrl && code == KeyCode::Char('c') {
            if !matches!(&self.view, View::Review(r) if r.phase == Phase::Running) {
                self.quit = true;
            }
            return;
        }
        match self.view {
            View::Overview => self.overview_key(code),
            View::Usage(_) => self.usage_key(code),
            View::Items(_) => self.items_key(code),
            View::Review(_) => self.review_key(code),
        }
    }

    fn overview_key(&mut self, code: KeyCode) {
        let len = self.rows.len();
        match code {
            KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
            KeyCode::Down | KeyCode::Char('j') => move_cursor(&mut self.table, len, 1),
            KeyCode::Up | KeyCode::Char('k') => move_cursor(&mut self.table, len, -1),
            KeyCode::PageDown => move_cursor(&mut self.table, len, 10),
            KeyCode::PageUp => move_cursor(&mut self.table, len, -10),
            KeyCode::Home => self.table.select(Some(0)),
            KeyCode::End => self.table.select(Some(len.saturating_sub(1))),
            KeyCode::Char(' ') => self.toggle_row(),
            KeyCode::Char('a') => {
                let keys: Vec<String> = self.visible_cats().map(|c| c.key.clone()).collect();
                let all = keys.iter().all(|k| self.sel.marked.contains(k));
                for key in keys {
                    if all {
                        self.sel.marked.remove(&key);
                    } else {
                        self.sel.marked.insert(key);
                    }
                }
            }
            KeyCode::Enter | KeyCode::Right => self.open_items(),
            KeyCode::Char('c') => self.open_review(),
            KeyCode::Char('r') if !self.scanning() => self.start_scan(),
            KeyCode::Char('u') if !self.scanning() => {
                let root = self.usage_root.clone();
                self.open_usage(root, None);
            }
            KeyCode::Char('F') if !self.scanning() => {
                self.full = !self.full;
                self.start_scan();
            }
            _ => {}
        }
    }

    /// (cleanable, protected but forceable) found at or below `path`, whatever is selected.
    fn cleanable_under(&self, path: &std::path::Path) -> (u64, u64) {
        let cleanable = self
            .cats
            .iter()
            .flat_map(|c| c.items.iter())
            .filter(|i| i.path.starts_with(path))
            .map(|i| i.net)
            .sum();
        let protected = self
            .cats
            .iter()
            .flat_map(|c| c.protected.iter())
            .filter(|p| p.forceable && p.path.starts_with(path))
            .map(|p| p.size)
            .sum();
        (cleanable, protected)
    }

    /// Show what is inside `dir`; `select` puts the cursor on that child (when going back up).
    fn open_usage(&mut self, dir: PathBuf, select: Option<PathBuf>) {
        let size = self.usage.get(&dir).map(|u| u.0).unwrap_or(0);
        let children = crate::scan::usage_children(&self.usage, &dir);
        let listed: u64 = children.iter().map(|c| c.1).sum();
        let (cleanable, protected) = self.cleanable_under(&dir);
        let mut entries: Vec<(Option<PathBuf>, u64, bool, u64, u64)> = children
            .into_iter()
            .map(|(p, s, d)| {
                let (c, pr) = self.cleanable_under(&p);
                (Some(p), s, d, c, pr)
            })
            .collect();
        if size > listed {
            let c: u64 = cleanable.saturating_sub(entries.iter().map(|e| e.3).sum());
            let pr: u64 = protected.saturating_sub(entries.iter().map(|e| e.4).sum());
            entries.push((None, size - listed, false, c, pr));
        }
        let index = select.and_then(|s| entries.iter().position(|e| e.0.as_ref() == Some(&s))).unwrap_or(0);
        self.view = View::Usage(UsageView {
            dir,
            size,
            cleanable,
            protected,
            entries,
            table: TableState::default().with_selected(Some(index)),
        });
    }

    fn usage_key(&mut self, code: KeyCode) {
        let View::Usage(view) = &mut self.view else { return };
        let len = view.entries.len();
        match code {
            KeyCode::Down | KeyCode::Char('j') => move_cursor(&mut view.table, len, 1),
            KeyCode::Up | KeyCode::Char('k') => move_cursor(&mut view.table, len, -1),
            KeyCode::PageDown => move_cursor(&mut view.table, len, 10),
            KeyCode::PageUp => move_cursor(&mut view.table, len, -10),
            KeyCode::Home => view.table.select(Some(0)),
            KeyCode::End => view.table.select(Some(len.saturating_sub(1))),
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
                let entry = view.table.selected().and_then(|i| view.entries.get(i));
                if let Some((Some(path), _, true, _, _)) = entry {
                    let path = path.clone();
                    self.open_usage(path, None);
                }
            }
            KeyCode::Left | KeyCode::Backspace | KeyCode::Char('h') => {
                if view.dir != self.usage_root {
                    let child = view.dir.clone();
                    let parent = child.parent().map(PathBuf::from).unwrap_or_else(|| self.usage_root.clone());
                    self.open_usage(parent, Some(child));
                }
            }
            KeyCode::Char('o') => {
                if let Some((Some(path), ..)) = view.table.selected().and_then(|i| view.entries.get(i)) {
                    let _ = std::process::Command::new("/usr/bin/open")
                        .arg("-R")
                        .arg(path)
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn();
                }
            }
            KeyCode::Char('P') => crate::util::open_full_disk_access_settings(),
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('u') => self.view = View::Overview,
            _ => {}
        }
    }

    fn toggle_row(&mut self) {
        match self.current_row() {
            Some(RowKind::Group(group)) => {
                let group = *group;
                let idx: Vec<usize> = self.visible_idx().into_iter().filter(|&i| self.cats[i].group == group).collect();
                let all = idx.iter().all(|&i| self.cat_state(i) == 2);
                for i in idx {
                    if all {
                        self.sel.marked.remove(&self.cats[i].key);
                    } else {
                        self.mark_on(i);
                    }
                }
            }
            Some(RowKind::Cat(i)) => {
                let i = *i;
                let key = self.cats[i].key.clone();
                if !self.sel.marked.remove(&key) {
                    self.mark_on(i);
                }
                move_cursor(&mut self.table, self.rows.len(), 1);
            }
            None => {}
        }
    }

    fn open_items(&mut self) {
        let Some(RowKind::Cat(ci)) = self.current_row() else { return };
        let ci = *ci;
        if let Some(view) = self.items_view(ci) {
            self.view = View::Items(view);
        }
    }

    fn items_view(&self, ci: usize) -> Option<ItemsView> {
        let cat = &self.cats[ci];
        let mut items: Vec<_> = cat.items.iter().collect();
        items.sort_by_key(|i| std::cmp::Reverse(i.net));
        let kind = if cat.is_command() { EntryKind::Info } else { EntryKind::Item };
        let mut entries: Vec<Entry> = items
            .into_iter()
            .map(|i| Entry {
                kind,
                path: i.path.clone(),
                size: i.net,
                note: if i.label != cat.title { i.label.clone() } else { String::new() },
            })
            .collect();
        entries.extend(cat.protected.iter().map(|p| Entry {
            kind: if p.forceable { EntryKind::Protected } else { EntryKind::Locked },
            path: p.path.clone(),
            size: p.size,
            note: p.reason.clone(),
        }));
        if entries.is_empty() {
            return None;
        }
        Some(ItemsView { cat: ci, entries, table: TableState::default().with_selected(Some(0)) })
    }

    /// What will really be cleaned: a path counts only when its category is selected too.
    fn entry_selected(&self, ci: usize, entry: &Entry) -> bool {
        if !self.sel.marked.contains(&self.cats[ci].key) {
            return false;
        }
        match entry.kind {
            EntryKind::Item => !self.sel.excluded.contains(&entry.path),
            EntryKind::Protected => self.sel.forced.contains(&entry.path),
            EntryKind::Info => true,
            EntryKind::Locked => false,
        }
    }

    /// Does the category have anything picked (normal paths not excluded, or forced ones)?
    fn has_picks(&self, ci: usize) -> bool {
        let cat = &self.cats[ci];
        cat.is_command()
            || cat.estimate.is_some()
            || cat.items.iter().any(|i| !self.sel.excluded.contains(&i.path))
            || cat.protected.iter().any(|p| self.sel.forced.contains(&p.path))
    }

    /// Select a category; if every path in it had been unpicked, pick them all again.
    fn mark_on(&mut self, ci: usize) {
        if !self.has_picks(ci) {
            for item in &self.cats[ci].items {
                self.sel.excluded.remove(&item.path);
            }
        }
        self.sel.marked.insert(self.cats[ci].key.clone());
    }

    /// 2 = all of it, 1 = only some paths, 0 = nothing.
    fn cat_state(&self, ci: usize) -> u8 {
        let cat = &self.cats[ci];
        if !self.sel.marked.contains(&cat.key) {
            0
        } else if !cat.is_command() && cat.items.iter().any(|i| self.sel.excluded.contains(&i.path)) {
            1
        } else {
            2
        }
    }

    fn set_entry(&mut self, kind: EntryKind, path: &PathBuf, on: bool, cat_key: &str) {
        let Some(ci) = self.cats.iter().position(|c| c.key == cat_key) else { return };
        if on && !self.sel.marked.contains(cat_key) {
            // The category was off, so nothing showed as picked: start from just this path.
            for item in &self.cats[ci].items {
                self.sel.excluded.insert(item.path.clone());
            }
            for p in &self.cats[ci].protected {
                self.sel.forced.remove(&p.path);
            }
            self.sel.marked.insert(cat_key.to_string());
        }
        match kind {
            EntryKind::Item => {
                if on {
                    self.sel.excluded.remove(path);
                } else {
                    self.sel.excluded.insert(path.clone());
                }
            }
            EntryKind::Protected => {
                if on {
                    self.sel.forced.insert(path.clone());
                } else {
                    self.sel.forced.remove(path);
                }
            }
            _ => return,
        }
        if !on && !self.has_picks(ci) {
            self.sel.marked.remove(cat_key); // nothing left picked: the category is off
        }
    }

    fn items_key(&mut self, code: KeyCode) {
        let View::Items(view) = &mut self.view else { return };
        let len = view.entries.len();
        match code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') | KeyCode::Left | KeyCode::Backspace => {
                self.view = View::Overview;
            }
            KeyCode::Down | KeyCode::Char('j') => move_cursor(&mut view.table, len, 1),
            KeyCode::Up | KeyCode::Char('k') => move_cursor(&mut view.table, len, -1),
            KeyCode::PageDown => move_cursor(&mut view.table, len, 10),
            KeyCode::PageUp => move_cursor(&mut view.table, len, -10),
            KeyCode::Home => view.table.select(Some(0)),
            KeyCode::End => view.table.select(Some(len.saturating_sub(1))),
            KeyCode::Char(' ') => {
                let index = view.table.selected().unwrap_or(0);
                move_cursor(&mut view.table, len, 1);
                let (kind, path, ci) = (view.entries[index].kind, view.entries[index].path.clone(), view.cat);
                let on = !self.entry_selected(ci, &Entry { kind, path: path.clone(), size: 0, note: String::new() });
                let key = self.cats[ci].key.clone();
                self.set_entry(kind, &path, on, &key);
            }
            KeyCode::Char('a') => {
                let ci = view.cat;
                let items: Vec<PathBuf> =
                    view.entries.iter().filter(|e| e.kind == EntryKind::Item).map(|e| e.path.clone()).collect();
                let key = self.cats[ci].key.clone();
                let all = self.sel.marked.contains(&key) && items.iter().all(|p| !self.sel.excluded.contains(p));
                if all {
                    for path in &items {
                        self.set_entry(EntryKind::Item, path, false, &key);
                    }
                } else {
                    for path in &items {
                        self.sel.excluded.remove(path);
                    }
                    self.sel.marked.insert(key);
                }
            }
            _ => {}
        }
    }

    fn open_review(&mut self) {
        if self.scanning() {
            return;
        }
        let selected: Vec<&Category> = self.visible_cats().filter(|c| self.sel.marked.contains(&c.key)).collect();
        if selected.is_empty() {
            return;
        }
        let steps = clean::plan(&selected, &self.sel);
        let phase = if steps.iter().any(Step::runnable) { Phase::Confirm } else { Phase::Empty };
        self.view = View::Review(ReviewView {
            steps: Arc::new(Mutex::new(steps)),
            phase,
            scroll: 0,
            free_before: free_space(),
            free_after: 0,
            started: Instant::now(),
            elapsed: Duration::ZERO,
            finished: Arc::new(AtomicBool::new(false)),
            dry: self.dry,
        });
    }

    /// Start cleaning (or the dry run). `admin_ok`: sudo is ready for system folders.
    fn begin_clean(&mut self, dry: bool, admin_ok: bool) {
        let View::Review(view) = &mut self.view else { return };
        if view.phase != Phase::Confirm {
            return;
        }
        if !dry && !admin_ok {
            clean::drop_admin(&mut view.steps.lock().unwrap());
        }
        view.dry = dry;
        view.phase = Phase::Running;
        view.started = Instant::now();
        view.scroll = 0;
        let steps = view.steps.clone();
        let finished = view.finished.clone();
        std::thread::spawn(move || {
            clean::execute(&steps, dry);
            finished.store(true, Ordering::SeqCst);
        });
    }

    fn review_key(&mut self, code: KeyCode) {
        let View::Review(view) = &mut self.view else { return };
        match code {
            KeyCode::Down | KeyCode::Char('j') => view.scroll += 1,
            KeyCode::Up | KeyCode::Char('k') => view.scroll = view.scroll.saturating_sub(1),
            KeyCode::PageDown | KeyCode::Char(' ') => view.scroll += 15,
            KeyCode::PageUp => view.scroll = view.scroll.saturating_sub(15),
            KeyCode::Home => view.scroll = 0,
            KeyCode::Char('y') if view.phase == Phase::Confirm => {
                let admin = view.steps.lock().unwrap().iter().any(|s| s.needs_admin());
                if self.dry {
                    self.begin_clean(true, false);
                } else if admin {
                    self.need_sudo = true; // run() suspends the screen to ask for the password
                } else {
                    self.begin_clean(false, false);
                }
            }
            KeyCode::Char('d') if view.phase == Phase::Confirm => self.begin_clean(true, false),
            KeyCode::Char('n') | KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter | KeyCode::Left => match view.phase {
                Phase::Running => {}
                Phase::Done => {
                    let dry = view.dry;
                    self.view = View::Overview;
                    if !dry {
                        self.start_scan();
                    }
                }
                _ => self.view = View::Overview,
            },
            _ => {}
        }
    }

    fn tick(&mut self) {
        self.frame = self.frame.wrapping_add(1);
        self.poll_scan();
        if let View::Review(view) = &mut self.view {
            if view.phase == Phase::Running && view.finished.load(Ordering::SeqCst) {
                view.phase = Phase::Done;
                view.free_after = free_space();
                view.elapsed = view.started.elapsed();
            }
        }
    }

    // ── drawing ─────────────────────────────────────────────────────────────

    fn draw(&mut self, f: &mut Frame) {
        match self.view {
            View::Overview => self.draw_overview(f),
            View::Usage(_) => self.draw_usage(f),
            View::Items(_) => self.draw_items(f),
            View::Review(_) => self.draw_review(f),
        }
    }

    fn spinner(&self) -> &'static str {
        SPIN[self.frame % SPIN.len()]
    }

    fn draw_overview(&mut self, f: &mut Frame) {
        let area = f.area().inner(ratatui::layout::Margin { horizontal: 1, vertical: 0 });
        let [header, body, status, keys] =
            Layout::vertical([Constraint::Length(4), Constraint::Min(5), Constraint::Length(2), Constraint::Length(2)])
                .areas(area);

        let (total, free) = disk_space(&home());
        let mut lines = vec![
            Line::default(),
            Line::from(vec![
                span("◆ ", fg(ACCENT)),
                span("pcleaner", Style::new().add_modifier(Modifier::BOLD)),
                span(if self.dry { "  DRY RUN · nothing will be deleted" } else { "" }, bold(WARN)),
                span(if self.full { "  FULL DISK" } else { "" }, bold(INFO)),
                span(format!("   {} free of {}", human(free), human(total)), fg(MUTED)),
                span(
                    if self.full && self.walked > 0 {
                        format!("   disk measured {} · home folder {}", human(self.walked), human(self.home_size))
                    } else if self.home_size > 0 {
                        format!("   home folder {}", human(self.home_size))
                    } else {
                        String::new()
                    },
                    fg(MUTED),
                ),
            ]),
        ];
        if self.scanning() {
            let p = &self.progress;
            lines.push(Line::from(vec![
                span(format!("  {} ", self.spinner()), fg(ACCENT)),
                span(format!("{}… ", *p.phase.lock().unwrap()), fg(WARN)),
                span(
                    format!(
                        "{} files · {} · {:.1}s   ",
                        group_digits(p.files.load(Ordering::Relaxed)),
                        human(p.bytes.load(Ordering::Relaxed)),
                        self.scan_started.elapsed().as_secs_f32()
                    ),
                    fg(MUTED),
                ),
                span("found so far ", Style::new()),
                span(human(self.visible_cats().map(Category::found).sum()), bold(OK)),
                span("  (you can browse; cleaning opens when the scan is done)", fg(DIM)),
            ]));
        } else {
            let found: u64 = self.visible_cats().map(Category::found).sum();
            let chosen: Vec<&Category> = self.visible_cats().filter(|c| self.sel.marked.contains(&c.key)).collect();
            let chosen_size: u64 = chosen.iter().map(|c| c.selected_size(&self.sel)).sum();
            lines.push(Line::from(vec![
                span("  Found ", Style::new()),
                span(human(found), bold(OK)),
                span(" you can free.  Selected: ", Style::new()),
                span(human(chosen_size), bold(ACCENT)),
                span(format!(" in {} categories", chosen.len()), fg(MUTED)),
                span(
                    format!("   (scanned in {:.1}s, {} projects)", self.scan_time.as_secs_f32(), self.projects),
                    fg(DIM),
                ),
            ]));
        }
        f.render_widget(Paragraph::new(lines), header);

        let wide = body.width >= 110;
        let [left, right] = if wide {
            Layout::horizontal([Constraint::Percentage(56), Constraint::Percentage(44)]).areas(body)
        } else {
            [body, Rect::default()]
        };
        let rows: Vec<Row> = self.rows.iter().map(|r| self.overview_row(r)).collect();
        let table = Table::new(rows, [Constraint::Length(1), Constraint::Min(18), Constraint::Length(15), Constraint::Length(9)])
            .header(Row::new(vec![
                Cell::from(""),
                Cell::from(span("What can be cleaned", fg(MUTED))),
                Cell::from(Line::from(span("Found", fg(MUTED))).right_aligned()),
                Cell::from(Line::from(span("Size", fg(MUTED))).right_aligned()),
            ]))
            .row_highlight_style(bold(ACCENT))
            .highlight_symbol("❯ ")
            .column_spacing(1);
        f.render_stateful_widget(table, left, &mut self.table);
        if wide {
            let detail = match self.current_row() {
                Some(RowKind::Cat(i)) => describe(&self.cats[*i], &self.sel, right.width.saturating_sub(22) as usize),
                Some(RowKind::Group(g)) => self.describe_group(*g),
                None => vec![Line::from(span("Scanning…", fg(MUTED)))],
            };
            let block = Block::default().borders(Borders::LEFT).border_style(fg(DIM)).padding(Padding::horizontal(2));
            f.render_widget(Paragraph::new(detail).wrap(Wrap { trim: false }).block(block), right);
        }

        let status_line = Line::from(vec![
            span("● ", fg(ACCENT)),
            span("selected   ", fg(MUTED)),
            span("○ ", fg(DIM)),
            span("not selected   ", fg(MUTED)),
            span("Nothing is deleted until you review the full list and press y.", fg(MUTED)),
        ]);
        f.render_widget(Paragraph::new(vec![Line::default(), status_line]), status);
        f.render_widget(
            Paragraph::new(hints(&[
                ("space", "select"),
                ("a", "all/none"),
                ("enter", "pick paths"),
                ("c", "review & clean"),
                ("u", "disk usage"),
                ("r", "rescan"),
                ("F", if self.full { "home only" } else { "full disk" }),
                ("q", "quit"),
            ])),
            keys,
        );
    }

    fn overview_row(&self, row: &RowKind) -> Row<'static> {
        match row {
            RowKind::Group(group) => {
                let size: u64 = self.visible_cats().filter(|c| c.group == *group).map(Category::found).sum();
                let states: Vec<u8> =
                    self.visible_idx().into_iter().filter(|&i| self.cats[i].group == *group).map(|i| self.cat_state(i)).collect();
                let mark = if states.iter().all(|&s| s == 2) {
                    span("●", bold(ACCENT))
                } else if states.iter().all(|&s| s == 0) {
                    span("○", fg(DIM))
                } else {
                    span("◐", bold(ACCENT))
                };
                Row::new(vec![
                    Cell::from(mark),
                    Cell::from(span(group.label().to_uppercase(), bold(MUTED))),
                    Cell::from(""),
                    Cell::from(Line::from(span(human(size), fg(MUTED))).right_aligned()),
                ])
            }
            RowKind::Cat(i) => {
                let cat = &self.cats[*i];
                let mark = match self.cat_state(*i) {
                    2 => span("●", bold(ACCENT)),
                    1 => span("◐", bold(ACCENT)),
                    _ => span("○", fg(DIM)),
                };
                let size = if cat.size_known { cat.selected_size(&self.sel) } else { 0 };
                let size_cell = if !cat.size_known {
                    span("?", fg(MUTED))
                } else if size == 0 {
                    span("—", fg(DIM))
                } else {
                    span(human(size), fg(OK))
                };
                Row::new(vec![
                    Cell::from(mark),
                    Cell::from(format!("  {}", cat.title)),
                    Cell::from(found_text(cat, &self.sel).right_aligned()),
                    Cell::from(Line::from(size_cell).right_aligned()),
                ])
            }
        }
    }

    fn describe_group(&self, group: Group) -> Vec<Line<'static>> {
        let mut lines = vec![
            Line::from(span(group.label(), bold(ACCENT))),
            Line::default(),
            Line::from(group.info()),
            Line::default(),
        ];
        for cat in self.visible_cats().filter(|c| c.group == group) {
            let on = self.sel.marked.contains(&cat.key);
            lines.push(Line::from(vec![
                span(if on { "● " } else { "○ " }, fg(if on { ACCENT } else { DIM })),
                span(format!("{:<34}", cat.title), Style::new()),
                span(human(cat.found()), fg(OK)),
            ]));
        }
        lines.push(Line::default());
        lines.push(Line::from(span("space on this header selects or unselects the whole group", fg(DIM))));
        lines
    }

    fn draw_usage(&mut self, f: &mut Frame) {
        let area = f.area().inner(ratatui::layout::Margin { horizontal: 1, vertical: 0 });
        let [header, body, footer] =
            Layout::vertical([Constraint::Length(5), Constraint::Min(3), Constraint::Length(3)]).areas(area);
        let (total, free) = disk_space(&home());
        let at_root = matches!(&self.view, View::Usage(v) if v.dir == self.usage_root);
        let View::Usage(view) = &mut self.view else { return };
        let mut lines = vec![
            Line::default(),
            Line::from(vec![
                span("Disk usage  ", bold(ACCENT)),
                span(tilde(&view.dir), Style::new().add_modifier(Modifier::BOLD)),
                span(format!("   {}", human(view.size)), Style::new().add_modifier(Modifier::BOLD)),
                span("   cleanable here: ", fg(MUTED)),
                span(human(view.cleanable), bold(OK)),
                span(
                    if view.size > 0 { format!(" ({:.1}%)", view.cleanable as f64 * 100.0 / view.size as f64) } else { String::new() },
                    fg(MUTED),
                ),
                span(if view.protected > 0 { format!("   ⚠ +{} protected", human(view.protected)) } else { String::new() }, fg(WARN)),
            ]),
        ];
        if at_root && self.full {
            let used = total.saturating_sub(free);
            let hidden = used.saturating_sub(self.walked + self.macos_volumes);
            let mut spans = vec![span(
                format!(
                    "Disk: {} used of {} = {} measured here + {} macOS boot/recovery/swap volumes (never cleanable) + {} ",
                    human(used),
                    human(total),
                    human(self.walked),
                    human(self.macos_volumes),
                    human(hidden)
                ),
                fg(MUTED),
            )];
            if self.fda {
                spans.push(span("snapshots and purgeable space.", fg(MUTED)));
            } else {
                spans.push(span("macOS keeps unreadable (app containers, Mail, Messages, Photos, Trash). ", fg(MUTED)));
                spans.push(span("Press P to give Full Disk Access, then rescan.", bold(WARN)));
            }
            lines.push(Line::from(spans));
        } else if at_root {
            let mut spans = vec![span("Home folder only (start with --full or press F in the overview for the whole disk). ", fg(MUTED))];
            if self.fda {
                spans.push(span("Not measured: cloud drives.", fg(MUTED)));
            } else {
                spans.push(span("Not measured: Trash, app containers, Mail, Messages, Photos. ", fg(MUTED)));
                spans.push(span("Press P to give Full Disk Access.", bold(WARN)));
            }
            lines.push(Line::from(spans));
        }
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), header);

        let biggest = view.entries.iter().map(|e| e.1).max().unwrap_or(1).max(1);
        let rows: Vec<Row> = view
            .entries
            .iter()
            .map(|(path, size, is_dir, cleanable, protected)| {
                let filled = ((*size as f64 / biggest as f64) * 20.0).round() as usize;
                let bar = format!("{}{}", "█".repeat(filled), "░".repeat(20 - filled.min(20)));
                let share = if view.size > 0 { *size as f64 * 100.0 / view.size as f64 } else { 0.0 };
                let name = match path {
                    Some(p) => {
                        let n = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| tilde(p));
                        if *is_dir { format!("{n}/") } else { n }
                    }
                    None => "(smaller files and folders)".into(),
                };
                let name_style = if path.is_none() { fg(DIM) } else if *is_dir { Style::new() } else { fg(MUTED) };
                let clean_cell = if *cleanable > 0 {
                    let pct = *cleanable as f64 * 100.0 / (*size).max(1) as f64;
                    Line::from(vec![span(human(*cleanable), bold(OK)), span(format!(" {pct:>3.0}%"), fg(MUTED))])
                } else {
                    Line::from(span("—", fg(DIM)))
                };
                Row::new(vec![
                    Cell::from(Line::from(span(human(*size), Style::new())).right_aligned()),
                    Cell::from(clean_cell.right_aligned()),
                    Cell::from(span(format!("{share:>5.1}%"), fg(MUTED))),
                    Cell::from(span(bar, fg(if path.is_none() { DIM } else { ACCENT }))),
                    Cell::from(span(name, name_style)),
                    Cell::from(if *protected > 0 {
                        span(format!("⚠ +{} protected", human(*protected)), fg(WARN))
                    } else {
                        span("", Style::new())
                    }),
                ])
            })
            .collect();
        let table = Table::new(
            rows,
            [
                Constraint::Length(9),
                Constraint::Length(14),
                Constraint::Length(6),
                Constraint::Length(20),
                Constraint::Fill(3),
                Constraint::Length(22),
            ],
        )
        .header(Row::new(vec![
            Cell::from(Line::from(span("Size", fg(MUTED))).right_aligned()),
            Cell::from(Line::from(span("Cleanable", fg(MUTED))).right_aligned()),
            Cell::from(span("Share", fg(MUTED))),
            Cell::from(""),
            Cell::from(span("Name", fg(MUTED))),
            Cell::from(""),
        ]))
        .row_highlight_style(bold(ACCENT))
        .highlight_symbol("❯ ")
        .column_spacing(2);
        f.render_stateful_widget(table, body, &mut view.table);
        f.render_widget(
            Paragraph::new(vec![
                Line::default(),
                Line::from(span(
                    format!(
                        "Cleanable = everything the scan found there, selected or not; ⚠ protected can be forced from its category. Items under {} are grouped in the last row.",
                        human(crate::walk::USAGE_MIN)
                    ),
                    fg(DIM),
                )),
                if self.fda {
                    hints(&[("enter/→", "open folder"), ("←/backspace", "up"), ("o", "show in Finder"), ("esc", "back")])
                } else {
                    hints(&[
                        ("enter/→", "open folder"),
                        ("←/backspace", "up"),
                        ("o", "show in Finder"),
                        ("P", "Full Disk Access settings"),
                        ("esc", "back"),
                    ])
                },
            ]),
            footer,
        );
    }

    fn draw_items(&mut self, f: &mut Frame) {
        let area = f.area().inner(ratatui::layout::Margin { horizontal: 1, vertical: 0 });
        let View::Items(view) = &self.view else { return };
        let cat = &self.cats[view.cat];
        let [header, body, footer] =
            Layout::vertical([Constraint::Length(6), Constraint::Min(3), Constraint::Length(3)]).areas(area);

        let mut lines = vec![
            Line::default(),
            Line::from(vec![span(cat.title.clone(), bold(ACCENT)), span(format!("   {}", cat.how()), fg(MUTED))]),
            Line::from(vec![span(cat.what.clone(), Style::new()), span(format!("  {}", cat.after), fg(MUTED))]),
        ];
        if cat.is_command() {
            lines.push(Line::from(span(
                "The tool decides which files go, so these paths can't be picked one by one.",
                fg(WARN),
            )));
        }
        if view.entries.iter().any(|e| e.kind == EntryKind::Protected) {
            lines.push(Line::from(span(
                "⚠ Protected paths are not selected. Selecting one forces it: it is moved to the Trash, so you can restore it.",
                fg(WARN),
            )));
        }
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), header);

        let rows: Vec<Row> = view
            .entries
            .iter()
            .map(|e| {
                let on = self.entry_selected(view.cat, e);
                let mark = match e.kind {
                    EntryKind::Locked => span("✗", fg(DIM)),
                    EntryKind::Info => span("·", fg(DIM)),
                    EntryKind::Protected if on => span("●", bold(WARN)),
                    _ if on => span("●", bold(ACCENT)),
                    _ => span("○", fg(DIM)),
                };
                let note = match e.kind {
                    EntryKind::Protected => span(format!("⚠ {}", e.note), fg(WARN)),
                    EntryKind::Locked => span(format!("✗ {}: can't be selected", e.note), fg(DIM)),
                    _ => span(e.note.clone(), fg(DIM)),
                };
                let path_style = if on || e.kind == EntryKind::Info { Style::new() } else { fg(MUTED) };
                Row::new(vec![
                    Cell::from(mark),
                    Cell::from(Line::from(span(human(e.size), fg(OK))).right_aligned()),
                    Cell::from(span(tilde(&e.path), path_style)),
                    Cell::from(note),
                ])
            })
            .collect();
        let table = Table::new(
            rows,
            [Constraint::Length(1), Constraint::Length(9), Constraint::Fill(3), Constraint::Fill(2)],
        )
        .row_highlight_style(bold(ACCENT))
        .highlight_symbol("❯ ")
        .column_spacing(2);
        let View::Items(view) = &mut self.view else { return };
        f.render_stateful_widget(table, body, &mut view.table);

        let View::Items(view) = &self.view else { return };
        let pickable: Vec<&Entry> =
            view.entries.iter().filter(|e| matches!(e.kind, EntryKind::Item | EntryKind::Protected)).collect();
        let chosen: Vec<&&Entry> = pickable.iter().filter(|e| self.entry_selected(view.cat, e)).collect();
        let forced = chosen.iter().filter(|e| e.kind == EntryKind::Protected).count();
        let summary = Line::from(vec![
            span(format!("{} of {} selected · ", chosen.len(), pickable.len()), fg(MUTED)),
            span(human(chosen.iter().map(|e| e.size).sum()), bold(OK)),
            span(if forced > 0 { format!(" · {forced} forced → Trash") } else { String::new() }, bold(WARN)),
        ]);
        f.render_widget(
            Paragraph::new(vec![
                Line::default(),
                summary,
                hints(&[("space", "select / unselect"), ("a", "all/none (not protected)"), ("enter/esc", "back")]),
            ]),
            footer,
        );
    }

    fn draw_review(&mut self, f: &mut Frame) {
        let area = f.area().inner(ratatui::layout::Margin { horizontal: 2, vertical: 0 });
        let spinner = self.spinner();
        let View::Review(view) = &mut self.view else { return };
        let steps = view.steps.lock().unwrap().clone();
        let [header, body, footer] =
            Layout::vertical([Constraint::Length(4), Constraint::Min(3), Constraint::Length(6)]).areas(area);

        let app_dry = self.dry;
        let sub = match view.phase {
            Phase::Confirm if app_dry => Line::from(vec![
                span("Dry run: ", bold(WARN)),
                span("press y to check everything below without deleting anything (↑/↓ to scroll).", fg(MUTED)),
            ]),
            Phase::Confirm => Line::from(vec![
                span("Review: nothing has been deleted yet. ", bold(WARN)),
                span("Every path below is removed when you press y; d does a dry run first (↑/↓ to scroll).", fg(MUTED)),
            ]),
            Phase::Empty => Line::from(span("Nothing in the selection can be removed right now.", fg(MUTED))),
            Phase::Running if view.dry => Line::from(span("Dry run: checking, nothing is deleted…", fg(WARN))),
            Phase::Running => Line::from(span("Cleaning…", fg(MUTED))),
            Phase::Done if view.dry => Line::from(span("Dry run finished: nothing was deleted", bold(WARN))),
            Phase::Done => Line::from(span("Finished", fg(MUTED))),
        };
        let dry_view = view.dry;
        f.render_widget(
            Paragraph::new(vec![Line::default(), Line::from(span("Clean Your Mac", bold(ACCENT))), Line::default(), sub]),
            header,
        );

        let mut lines: Vec<Line> = Vec::new();
        let mut group = None;
        for step in &steps {
            if group != Some(step.group) {
                group = Some(step.group);
                lines.push(Line::default());
                lines.push(Line::from(vec![span("➤ ", fg(ACCENT)), span(step.group.label(), Style::new().add_modifier(Modifier::BOLD))]));
            }
            if matches!(view.phase, Phase::Confirm | Phase::Empty) {
                review_lines(step, &mut lines);
            } else {
                progress_lines(step, spinner, dry_view, &mut lines);
            }
        }
        let height = body.height as usize;
        let max_scroll = lines.len().saturating_sub(height);
        if matches!(view.phase, Phase::Running) {
            // Follow the step that is running.
            let running = lines.len().saturating_sub(height);
            view.scroll = running;
        }
        view.scroll = view.scroll.min(max_scroll);
        f.render_widget(Paragraph::new(lines).scroll((view.scroll as u16, 0)), body);

        let total: u64 = steps.iter().filter(|s| s.runnable()).map(|s| s.size).sum();
        let freed: u64 = steps.iter().map(|s| s.freed).sum();
        let paths: usize = steps.iter().map(|s| s.targets.len()).sum();
        let commands = steps.iter().filter(|s| matches!(s.method, Method::Command(_)) && s.runnable()).count();
        let foot = match view.phase {
            Phase::Confirm => vec![
                Line::from(span(RULE, fg(DIM))),
                Line::from(vec![
                    span("Will free about ", Style::new()),
                    span(human(total), bold(OK)),
                    span(format!(" | Paths to delete: {paths} | Commands to run: {commands}"), fg(MUTED)),
                ]),
                Line::from(span(RULE, fg(DIM))),
                if app_dry {
                    hints(&[("y", "run the dry run"), ("n", "go back")])
                } else {
                    hints(&[("y", &format!("yes, clean {}", human(total))), ("d", "dry run"), ("n", "no, go back")])
                },
                if steps.iter().any(|s| s.needs_admin()) && !app_dry {
                    Line::from(span("System folders are included: you'll be asked for your admin password.", fg(WARN)))
                } else {
                    Line::default()
                },
            ],
            Phase::Empty => vec![Line::default(), hints(&[("esc", "back")])],
            Phase::Running => vec![Line::from(vec![span("cleaning… freed ", fg(MUTED)), span(human(freed), bold(OK))])],
            Phase::Done if view.dry => {
                let failed: usize = steps.iter().map(|s| s.errors.len()).sum();
                vec![
                    Line::from(span(RULE, fg(DIM))),
                    Line::from(span("Dry run complete: nothing was deleted", Style::new().add_modifier(Modifier::BOLD))),
                    Line::from(vec![
                        span("Would free: ", Style::new()),
                        span(human(freed), bold(OK)),
                        span(format!(" | Paths checked: {paths} | Categories: {}", steps.len()), fg(MUTED)),
                        span(if failed > 0 { format!(" | Would fail: {failed}") } else { String::new() }, fg(BAD)),
                    ]),
                    Line::from(span(RULE, fg(DIM))),
                    hints(&[("enter", "back")]),
                ]
            }
            Phase::Done => {
                let failed: usize = steps.iter().map(|s| s.errors.len()).sum();
                let removed: usize = steps
                    .iter()
                    .filter(|s| matches!(s.method, Method::Delete))
                    .map(|s| s.done.saturating_sub(s.errors.len()))
                    .sum();
                let gained = view.free_after.saturating_sub(view.free_before);
                vec![
                    Line::from(span(RULE, fg(DIM))),
                    Line::from(span(
                        if failed == 0 { "Cleanup complete" } else { "Cleanup finished with errors" },
                        Style::new().add_modifier(Modifier::BOLD),
                    )),
                    Line::from(vec![
                        span("Space freed: ", Style::new()),
                        span(human(freed), bold(OK)),
                        span(format!(" | Paths removed: {removed} | Categories: {}", steps.len()), fg(MUTED)),
                        span(if failed > 0 { format!(" | Failed: {failed}") } else { String::new() }, fg(BAD)),
                    ]),
                    Line::from(vec![
                        span("Free space now: ", Style::new()),
                        span(human(view.free_after), Style::new().add_modifier(Modifier::BOLD)),
                        span(format!(" (+{} on disk, {:.0}s)", human(gained), view.elapsed.as_secs_f32()), fg(MUTED)),
                    ]),
                    Line::from(span(RULE, fg(DIM))),
                    hints(&[("enter", "back (rescans)")]),
                ]
            }
        };
        f.render_widget(Paragraph::new(foot), footer);
    }
}

fn move_cursor(state: &mut TableState, len: usize, delta: isize) {
    if len == 0 {
        return;
    }
    let current = state.selected().unwrap_or(0) as isize;
    state.select(Some((current + delta).clamp(0, len as isize - 1) as usize));
}

fn group_digits(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn found_text(cat: &Category, sel: &Selection) -> Line<'static> {
    if cat.is_command() {
        let text = match cat.items.len() {
            0 => "via tool".to_string(),
            1 if cat.size_known => "1 tool".to_string(),
            n => format!("{n} item{}", if n == 1 { "" } else { "s" }),
        };
        return Line::from(span(text, fg(MUTED)));
    }
    let total = cat.items.len();
    let chosen = cat.items.iter().filter(|i| !sel.excluded.contains(&i.path)).count();
    let label = if chosen == total { format!("{total}") } else { format!("{chosen}/{total}") };
    let mut spans = vec![span(format!("{label} path{}", if total == 1 { "" } else { "s" }), fg(MUTED))];
    let forced = cat.protected.iter().filter(|p| sel.forced.contains(&p.path)).count();
    let waiting = cat.protected.len() - forced;
    if forced > 0 {
        spans.push(span(format!(" +{forced}"), bold(WARN)));
    } else if waiting > 0 {
        spans.push(span(format!(" ⚠{waiting}"), fg(DIM)));
    }
    Line::from(spans)
}

/// Plain-language card for the detail panel.
/// Shorten a path from the left so the meaningful end stays visible.
fn fit(path: &str, width: usize) -> String {
    let count = path.chars().count();
    if width < 8 || count <= width {
        return path.to_string();
    }
    let tail: String = path.chars().skip(count - (width - 1)).collect();
    format!("…{tail}")
}

fn describe(cat: &Category, sel: &Selection, width: usize) -> Vec<Line<'static>> {
    let on = sel.marked.contains(&cat.key);
    let size = if cat.size_known { human(cat.selected_size(sel)) } else { "size unknown".into() };
    let mut lines = vec![
        Line::from(vec![span(cat.title.clone(), bold(ACCENT)), span(format!("   {size}"), bold(OK))]),
        Line::default(),
    ];
    for (label, text) in [("What   ", cat.what.clone()), ("After  ", cat.after.clone()), ("How    ", cat.how())] {
        if !text.is_empty() {
            lines.push(Line::from(vec![span(label, fg(MUTED)), span(text, Style::new())]));
        }
    }
    lines.push(Line::from(vec![
        span("Status ", fg(MUTED)),
        if on {
            span("● selected: included when you press c", fg(ACCENT))
        } else {
            span("○ not selected: press space to include", fg(MUTED))
        },
    ]));
    lines.push(Line::default());

    let mut items: Vec<_> = cat.items.iter().collect();
    items.sort_by_key(|i| std::cmp::Reverse(i.net));
    if !items.is_empty() {
        let chosen = if on { items.iter().filter(|i| !sel.excluded.contains(&i.path)).count() } else { 0 };
        let mut head = format!("{} location{} found", items.len(), if items.len() == 1 { "" } else { "s" });
        if chosen != items.len() && !cat.is_command() {
            head.push_str(&format!(", {chosen} selected"));
        }
        lines.push(Line::from(span(head, Style::new().add_modifier(Modifier::BOLD))));
        for item in items.iter().take(150) {
            let picked = on && (cat.is_command() || !sel.excluded.contains(&item.path));
            lines.push(Line::from(vec![
                span(if picked { "● " } else { "○ " }, fg(if picked { ACCENT } else { DIM })),
                span(format!("{:>9}  ", human(item.net)), fg(OK)),
                span(fit(&tilde(&item.path), width), if picked { Style::new() } else { fg(MUTED) }),
            ]));
        }
        if items.len() > 150 {
            lines.push(Line::from(span(format!("… {} more, press enter to see all", items.len() - 150), fg(DIM))));
        }
    } else if cat.estimate.is_some() {
        lines.push(Line::from(span("Size reported by the tool itself.", fg(MUTED))));
    } else if cat.protected.is_empty() {
        lines.push(Line::from(span("Nothing found to clean.", fg(MUTED))));
    }
    if !cat.protected.is_empty() {
        let forced = cat.protected.iter().filter(|p| sel.forced.contains(&p.path)).count();
        lines.push(Line::default());
        lines.push(Line::from(span(
            format!(
                "⚠ {} protected{}",
                cat.protected.len(),
                if forced > 0 { format!(", {forced} force-selected") } else { ", not selected".into() }
            ),
            bold(WARN),
        )));
        for p in cat.protected.iter().take(60) {
            let picked = on && sel.forced.contains(&p.path);
            lines.push(Line::from(vec![
                span(if picked { "● " } else if p.forceable { "○ " } else { "✗ " }, fg(if picked { WARN } else { DIM })),
                span(fit(&tilde(&p.path), width), if picked { Style::new() } else { fg(MUTED) }),
            ]));
            lines.push(Line::from(vec![
                span(format!("    {}", p.reason), fg(DIM)),
            ]));
        }
    }
    if !cat.is_command() && (!cat.items.is_empty() || !cat.protected.is_empty()) {
        lines.push(Line::default());
        lines.push(Line::from(span("enter: pick individual paths (protected ones too)", fg(DIM))));
    }
    lines
}

fn review_lines(step: &Step, lines: &mut Vec<Line<'static>>) {
    let is_command = matches!(step.method, Method::Command(_));
    if !step.runnable() && step.protected.is_empty() && step.skipped.is_empty() {
        lines.push(Line::from(vec![span("  ✓ ", fg(OK)), span(step.title.clone(), Style::new().add_modifier(Modifier::BOLD)), span(" · nothing to clean", fg(MUTED))]));
        return;
    }
    let how = match &step.method {
        Method::Command(cmd) => format!("runs `{}`", cmd.join(" ")),
        Method::Delete if step.trash => "moves to the Trash (recoverable)".into(),
        Method::Delete => "deletes permanently".into(),
    };
    let count = if is_command { "up to ".to_string() } else { format!("{} item{}, ", step.targets.len(), if step.targets.len() == 1 { "" } else { "s" }) };
    lines.push(Line::from(vec![
        span("  → ", fg(INFO)),
        span(step.title.clone(), Style::new().add_modifier(Modifier::BOLD)),
        span(format!(" · {count}{} · {how}", human(step.size)), fg(MUTED)),
    ]));
    for t in &step.targets {
        let mut spans = vec![span(format!("      {:>9}  ", human(t.size)), fg(OK)), span(tilde(&t.path), Style::new())];
        if t.trash {
            spans.push(span("   → Trash (restorable)", bold(WARN)));
        } else if t.forced {
            spans.push(span("   → Trash (forced)", bold(WARN)));
        }
        lines.push(Line::from(spans));
    }
    if is_command && step.skipped.is_empty() {
        for (path, size) in &step.command_paths {
            lines.push(Line::from(vec![
                span(format!("      {:>9}  ", human(*size)), fg(OK)),
                span(tilde(path), Style::new()),
                span("   (the tool decides what to remove)", fg(DIM)),
            ]));
        }
    }
    for path in &step.keep {
        lines.push(Line::from(span(format!("      kept       {}   (not selected)", tilde(path)), fg(DIM))));
    }
    for (path, reason, forceable) in &step.protected {
        if *forceable {
            lines.push(Line::from(span(format!("      ⚠ protected, not selected  {}   {reason}", tilde(path)), fg(WARN))));
        } else {
            lines.push(Line::from(span(format!("      ✗ cannot be removed  {}   {reason}", tilde(path)), fg(DIM))));
        }
    }
    for note in &step.skipped {
        lines.push(Line::from(span(format!("      ◎ skipped  {note}"), fg(WARN))));
    }
}

fn progress_lines(step: &Step, spinner: &str, dry: bool, lines: &mut Vec<Line<'static>>) {
    let title = step.title.clone();
    match step.state {
        StepState::Pending => lines.push(Line::from(vec![span("  · ", fg(DIM)), span(title, fg(MUTED)), span(" · waiting", fg(DIM))])),
        StepState::Running => {
            let progress = match step.method {
                Method::Command(_) => "running".to_string(),
                Method::Delete => format!("{}/{}", step.done, step.targets.len()),
            };
            lines.push(Line::from(vec![
                span(format!("  {spinner} "), fg(ACCENT)),
                span(title, Style::new().add_modifier(Modifier::BOLD)),
                span(format!(" · {progress} · freed "), fg(MUTED)),
                span(human(step.freed), fg(OK)),
            ]));
            if !step.current.is_empty() {
                lines.push(Line::from(span(format!("    ↳ {}", step.current), fg(DIM))));
            }
        }
        StepState::Done => {
            if !step.runnable() {
                lines.push(Line::from(vec![span("  ✓ ", fg(OK)), span(title, Style::new()), span(" · nothing to clean", fg(MUTED))]));
                return;
            }
            let (icon, color) = if !step.errors.is_empty() {
                ("!", WARN)
            } else if dry {
                ("→", INFO)
            } else {
                ("✓", OK)
            };
            let count = match step.method {
                Method::Command(_) => " · ".to_string(),
                Method::Delete => format!(" · {} items · ", step.done.saturating_sub(step.errors.len())),
            };
            let amount = if step.size_known {
                span(human(step.freed), bold(OK))
            } else {
                let n = step.command_paths.len();
                let verb = if dry { "would empty" } else { "emptied" };
                span(format!("{verb} {n} item{} (size hidden by macOS)", if n == 1 { "" } else { "s" }), bold(OK))
            };
            lines.push(Line::from(vec![
                span(format!("  {icon} "), fg(color)),
                span(title, Style::new()),
                span(count, fg(MUTED)),
                amount,
            ]));
            for error in step.errors.iter().take(5) {
                lines.push(Line::from(span(format!("    ✗ {error}"), fg(BAD))));
            }
            if step.errors.len() > 5 {
                lines.push(Line::from(span(format!("    … {} more failed", step.errors.len() - 5), fg(BAD))));
            }
        }
    }
}

pub fn run(dry: bool, full: bool) -> std::io::Result<()> {
    let mut terminal: DefaultTerminal = ratatui::init();
    let mut app = App::new(dry, full);
    let result = (|| -> std::io::Result<()> {
        while !app.quit {
            app.tick();
            terminal.draw(|f| app.draw(f))?;
            if event::poll(Duration::from_millis(80))? {
                if let Event::Key(key) = event::read()? {
                    if key.kind == KeyEventKind::Press {
                        app.on_key(key.code, key.modifiers.contains(KeyModifiers::CONTROL));
                    }
                }
            }
            if app.need_sudo {
                app.need_sudo = false;
                ratatui::restore();
                println!("\n  ➤ System caches & logs need admin rights.");
                let ok = crate::system::authenticate();
                if !ok {
                    println!("  Skipping system folders; cleaning the rest.");
                    std::thread::sleep(Duration::from_millis(1200));
                }
                terminal = ratatui::init();
                terminal.clear()?;
                app.begin_clean(false, ok);
            }
        }
        Ok(())
    })();
    ratatui::restore();
    result
}
