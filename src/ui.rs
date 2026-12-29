//! The window. Slow work runs on threads that report back through a channel,
//! so the interface never stalls.

use crate::chrome;
use crate::theme::{self, Palette, accent_button, card, check, danger_button, icon, palette, strong};
use eframe::egui::{self, Align, Align2, FontId, Layout, RichText, Sense, Stroke, vec2};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;
use vanish::env::Env;
use vanish::model::*;
use vanish::orphans;
use vanish::remove::{self, Backup};
use vanish::scan::{self, Identity, ScanResult};
use vanish::sys::{self, Process};
use vanish::uninstall::{self, Running};
use vanish::update::{self, Release};
use vanish::inventory;

/// The parts of the app, as named on the title bar.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Section {
    Applications,
    Registry,
    AppData,
    Backups,
    Settings,
}

enum Update {
    /// Not checked yet.
    Unknown,
    Checking,
    Current,
    Available(Release),
    Downloading(f32),
    /// In place; this exe has to be started again.
    Ready(std::path::PathBuf),
    Failed(String),
}

enum Msg {
    Update(Update),
    Apps(Vec<App>),
    Icon(String, egui::ColorImage),
    Started(Box<Identity>, Result<Running, String>),
    Step(Section, &'static str),
    Scanned(Section, ScanResult, Vec<Process>),
    Progress(Section, usize, usize),
    Removed(Section, Result<Backup, String>),
    Backups(Vec<Backup>),
    /// Result of undoing or deleting a backup.
    Settled(String),
}

type Step = String;

/// How far a section has got. Registry and AppData start at `Scanning`.
enum Flow {
    Overview,
    Starting,
    Uninstalling(Box<Identity>, Running),
    /// The uninstaller ended but the app is still registered.
    StillThere(Box<Identity>),
    Failed(String),
    Scanning(Step),
    Review(Review),
    Removing(usize, usize),
    Done(Done),
}

struct Review {
    result: ScanResult,
    ticked: Vec<bool>,
    processes: Vec<Process>,
    /// Running programs in the ticked folders, and the ticks that is based on.
    closing: Vec<String>,
    closing_for: Vec<bool>,
    /// Asked for removal without a backup; waiting for a second click.
    confirming: bool,
}

impl Review {
    fn new(result: ScanResult, processes: Vec<Process>) -> Self {
        Self {
            ticked: result.items.iter().map(|i| i.sure).collect(),
            result,
            processes,
            closing: Vec::new(),
            closing_for: Vec::new(),
            confirming: false,
        }
    }

    fn update_closing(&mut self) {
        if self.closing_for == self.ticked {
            return;
        }
        self.closing_for = self.ticked.clone();
        let folders: Vec<&Target> = self
            .result
            .items
            .iter()
            .zip(&self.ticked)
            .filter(|(i, t)| **t && matches!(i.target, Target::Path(_)))
            .map(|(i, _)| &i.target)
            .collect();
        self.closing = self
            .processes
            .iter()
            .filter(|p| folders.iter().any(|t| t.contains(&Target::Path(p.path.clone()))))
            .filter_map(|p| p.path.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        self.closing.sort();
        self.closing.dedup();
    }
}

struct Done {
    backup: Backup,
    /// Set once the backup was undone or deleted.
    settled: Option<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Sort {
    Name,
    Size,
    Newest,
}

pub struct Ui {
    env: Arc<Env>,
    ctx: egui::Context,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    apps: Vec<App>,
    loading: bool,
    icons: HashMap<String, egui::TextureHandle>,
    logo: Option<egui::TextureHandle>,
    wide_fonts: bool,
    search: String,
    sort: Sort,
    /// A copy, because the app leaves the list while we still talk about it.
    selected: Option<App>,
    section: Section,
    flow: Flow,
    /// Empty until the section is first opened.
    registry: Option<Flow>,
    appdata: Option<Flow>,
    keep_backup: bool,
    update: Update,
    backups: Vec<Backup>,
    /// A backup operation is running.
    busy: bool,
    notice: Option<String>,
    confirm_delete: Option<String>,
}

impl Ui {
    pub fn new(env: Env, cc: &eframe::CreationContext<'_>) -> Self {
        let ctx = &cc.egui_ctx;
        theme::install(ctx);
        chrome::install(cc);
        let (tx, rx) = channel();
        let ui = Self {
            env: Arc::new(env),
            ctx: ctx.clone(),
            tx,
            rx,
            apps: Vec::new(),
            loading: true,
            icons: HashMap::new(),
            logo: own_icon(32).map(|i| {
                let size = [i.width as usize, i.height as usize];
                let image = egui::ColorImage::from_rgba_unmultiplied(size, &i.rgba);
                ctx.load_texture("logo", image, Default::default())
            }),
            wide_fonts: false,
            search: String::new(),
            sort: Sort::Name,
            selected: None,
            section: Section::Applications,
            flow: Flow::Overview,
            registry: None,
            appdata: None,
            keep_backup: true,
            update: Update::Unknown,
            backups: Vec::new(),
            busy: false,
            notice: None,
            confirm_delete: None,
        };
        ui.reload();
        ui
    }

    fn set_flow(&mut self, section: Section, flow: Flow) {
        match section {
            Section::Registry => self.registry = Some(flow),
            Section::AppData => self.appdata = Some(flow),
            _ => self.flow = flow,
        }
    }

    fn current(&self) -> &Flow {
        match self.section {
            Section::Registry => self.registry.as_ref().unwrap_or(&Flow::Overview),
            Section::AppData => self.appdata.as_ref().unwrap_or(&Flow::Overview),
            _ => &self.flow,
        }
    }

    // ---- background work --------------------------------------------------

    fn spawn(&self, work: impl FnOnce(&Env, &dyn Fn(Msg)) + Send + 'static) {
        let (env, tx, ctx) = (self.env.clone(), self.tx.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            work(&env, &|msg| {
                let _ = tx.send(msg);
                ctx.request_repaint();
            })
        });
    }

    fn reload(&self) {
        let have: HashSet<String> = self.icons.keys().cloned().collect();
        self.spawn(move |env, send| {
            send(Msg::Backups(remove::backups(env)));
            let apps = inventory::list(env);
            let wanted: Vec<(String, String)> = apps
                .iter()
                .filter(|a| !a.hidden && !have.contains(&a.key.path))
                .map(|a| {
                    let exe = inventory::exe_in(&a.uninstall).filter(|_| a.msi_code.is_none());
                    let fallback = exe.map(|e| e.display().to_string()).unwrap_or_default();
                    let icon = if a.icon.is_empty() { fallback } else { a.icon.clone() };
                    (a.key.path.clone(), icon)
                })
                .collect();
            send(Msg::Apps(apps));
            for (key, source) in wanted {
                if let Some((w, h, px)) = sys::load_icon(&source, 48) {
                    send(Msg::Icon(key, egui::ColorImage::from_rgba_unmultiplied([w, h], &px)));
                }
            }
        });
    }

    fn start_uninstall(&mut self) {
        let Some(app) = self.selected.clone() else { return };
        self.flow = Flow::Starting;
        let apps_env = move |env: &Env, send: &dyn Fn(Msg)| {
            // Must come first: once the app is gone, so is most of this.
            let id = Box::new(Identity::new(env, &app));
            let running = uninstall::start(env, &app);
            send(Msg::Started(id, running));
        };
        self.spawn(apps_env);
    }

    /// `known` is the identity from before the uninstaller ran, if it did.
    fn start_scan(&mut self, known: Option<Box<Identity>>) {
        let Some(app) = self.selected.clone() else { return };
        self.flow = Flow::Scanning("Getting ready".into());
        self.spawn(move |env, send| {
            let id = known.unwrap_or_else(|| Box::new(Identity::new(env, &app)));
            // Read again: the uninstaller may have taken related entries along.
            let installed = inventory::list(env);
            let result = scan::scan(env, &id, &installed, &|step| {
                // The steps are fixed strings; match them to avoid leaking memory.
                const STEPS: [&str; 5] = [
                    "Looking through folders",
                    "Checking shortcuts",
                    "Searching the registry",
                    "Checking startup, services and tasks",
                    "Measuring sizes",
                ];
                if let Some(s) = STEPS.iter().find(|s| **s == step) {
                    send(Msg::Step(Section::Applications, s));
                }
            });
            send(Msg::Scanned(Section::Applications, result, sys::processes()));
        });
    }

    /// Looks for what earlier apps left in the registry or AppData.
    fn start_cleanup_scan(&mut self, section: Section) {
        self.set_flow(section, Flow::Scanning("Getting ready".into()));
        self.spawn(move |env, send| {
            let step = |s| send(Msg::Step(section, s));
            let result = match section {
                Section::AppData => orphans::scan_appdata(env, &step),
                _ => orphans::scan(env, &step),
            };
            send(Msg::Scanned(section, result, sys::processes()));
        });
    }

    fn start_removal(&mut self, items: Vec<Leftover>) {
        let section = self.section;
        let name = match (section, &self.selected) {
            (Section::Registry, _) => "Registry cleanup".to_string(),
            (Section::AppData, _) => "AppData cleanup".to_string(),
            (_, Some(app)) => app.name.clone(),
            _ => return,
        };
        let keep = self.keep_backup;
        self.set_flow(section, Flow::Removing(0, items.len()));
        self.spawn(move |env, send| {
            let step = |n, of| send(Msg::Progress(section, n, of));
            let result = remove::remove(env, &name, &items, keep, &step);
            send(Msg::Removed(section, result.map_err(|e| e.to_string())));
        });
    }

    fn undo(&mut self, mut backup: Backup) {
        self.busy = true;
        self.spawn(move |env, send| {
            let text = match remove::restore(env, &mut backup) {
                Ok(p) if p.is_empty() => {
                    let services =
                        backup.entries.iter().any(|e| matches!(e.target, Target::Service(_)));
                    let more = if services { " Restart Windows to bring its services back." } else { "" };
                    format!("Everything from {} is back in place.{more}", backup.app)
                }
                Ok(p) => {
                    let lines: Vec<String> =
                        p.iter().map(|(what, why)| format!("{what}: {why}.")).collect();
                    format!(
                        "Restored, except for {}. The backup keeps the rest.\n{}",
                        count(p.len(), "item"),
                        lines.join("\n")
                    )
                }
                Err(e) => format!("The backup could not be restored: {e}"),
            };
            send(Msg::Settled(text));
        });
    }

    fn delete_backup(&mut self, backup: Backup) {
        self.busy = true;
        self.confirm_delete = None;
        self.spawn(move |env, send| {
            send(Msg::Settled(match remove::delete_backup(env, &backup) {
                Ok(()) if backup.size > 0 => {
                    format!("Backup deleted. {} freed.", bytes(backup.size))
                }
                Ok(()) => "Backup deleted.".into(),
                Err(e) => format!("The backup could not be deleted: {e}"),
            }));
        });
    }

    fn receive(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Apps(apps) => {
                    let exotic = apps.iter().any(|a| a.name.chars().any(|c| c as u32 >= 0x1100 && !('\u{2000}'..'\u{2E80}').contains(&c)));
                    if exotic && !self.wide_fonts {
                        self.wide_fonts = true;
                        theme::install_fonts(&self.ctx, true);
                    }
                    self.apps = apps;
                    self.loading = false;
                }
                Msg::Icon(key, image) => {
                    let texture = self.ctx.load_texture(&key, image, Default::default());
                    self.icons.insert(key, texture);
                }
                Msg::Started(id, Ok(running)) => self.flow = Flow::Uninstalling(id, running),
                Msg::Started(_, Err(why)) => self.flow = Flow::Failed(why),
                Msg::Step(section, step) => {
                    self.set_flow(section, Flow::Scanning(step.into()));
                }
                Msg::Scanned(section, result, processes) => {
                    self.set_flow(section, Flow::Review(Review::new(result, processes)));
                    if section == Section::Applications {
                        self.reload();
                    }
                }
                Msg::Progress(section, n, of) => self.set_flow(section, Flow::Removing(n, of)),
                Msg::Removed(section, Ok(backup)) => {
                    self.set_flow(section, Flow::Done(Done { backup, settled: None }));
                    self.reload();
                }
                Msg::Removed(section, Err(e)) => {
                    let why = format!("Removal stopped because the backup could not be written: {e}");
                    self.set_flow(section, Flow::Failed(why));
                    self.reload();
                }
                Msg::Update(u) => self.update = u,
                Msg::Backups(b) => self.backups = b,
                Msg::Settled(text) => {
                    self.busy = false;
                    let flow = match self.section {
                        Section::Applications => Some(&mut self.flow),
                        Section::Registry => self.registry.as_mut(),
                        Section::AppData => self.appdata.as_mut(),
                        Section::Backups | Section::Settings => None,
                    };
                    match flow {
                        Some(Flow::Done(done)) => done.settled = Some(text),
                        _ => self.notice = Some(text),
                    }
                    self.reload();
                }
            }
        }

        if let Flow::Uninstalling(_, running) = &self.flow {
            if running.is_active() {
                self.ctx.request_repaint_after(Duration::from_millis(400));
            } else {
                self.uninstaller_ended();
            }
        }
    }

    fn uninstaller_ended(&mut self) {
        let Flow::Uninstalling(id, _) = std::mem::replace(&mut self.flow, Flow::Overview) else {
            return;
        };
        if uninstall::still_registered(&self.env, &id.app) {
            self.flow = Flow::StillThere(id);
        } else {
            self.start_scan(Some(id));
        }
    }

    /// While something is being worked on, everything else stays put.
    fn locked(&self) -> bool {
        self.busy
            || matches!(
                self.current(),
                Flow::Starting | Flow::Uninstalling(..) | Flow::Scanning(_) | Flow::Removing(..)
            )
    }

    fn leave(&mut self) {
        self.selected = None;
        self.flow = Flow::Overview;
    }

    // ---- title bar --------------------------------------------------------

    fn title_bar(&mut self, ui: &mut egui::Ui) {
        let bar = ui.max_rect();
        let locked = self.locked();
        let mut controls = Vec::new();
        let mut open = None;
        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.add_space(16.0);
            let (rect, _) = ui.allocate_exact_size(vec2(16.0, 16.0), Sense::hover());
            if let Some(logo) = &self.logo {
                ui.painter().image(logo.id(), rect, WHOLE, egui::Color32::WHITE);
            }
            ui.add_space(8.0);
            ui.label(RichText::new("Vanish").size(12.0));
            ui.add_space(22.0);
            for (section, glyph, name) in [
                (Section::Applications, icon::APPS, "Applications"),
                (Section::Registry, icon::REGISTRY, "Registry"),
                (Section::AppData, icon::FOLDER, "AppData"),
                (Section::Backups, icon::HISTORY, "Backups"),
                (Section::Settings, icon::SETTINGS, "Settings"),
            ] {
                let current = self.section == section;
                let r = theme::tab(ui, glyph, name, current, !locked);
                controls.push(r.rect);
                if r.clicked() && !current {
                    open = Some(section);
                }
            }
        });

        let button = |i: f32| {
            let right = bar.right() - theme::CAPTION_WIDTH * i;
            egui::Rect::from_min_max(
                egui::pos2(right - theme::CAPTION_WIDTH, bar.top()),
                egui::pos2(right, bar.top() + 32.0),
            )
        };
        let maximised = ui.input(|i| i.viewport().maximized.unwrap_or(false));
        let ctx = ui.ctx().clone();
        if theme::caption_button(ui, button(0.0), icon::CLOSE, "Close", None).clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        let (glyph, name) =
            if maximised { (icon::RESTORE, "Restore") } else { (icon::MAXIMISE, "Maximise") };
        let state = Some(chrome::maximise_state());
        if theme::caption_button(ui, button(1.0), glyph, name, state).clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximised));
        }
        if theme::caption_button(ui, button(2.0), icon::MINIMISE, "Minimise", None).clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
        controls.extend([button(0.0), button(2.0)]);
        chrome::set_zones(&ctx, bar.bottom(), button(1.0), &controls);

        if let Some(section) = open {
            self.section = section;
            self.notice = None;
            self.confirm_delete = None;
            let fresh = match section {
                Section::Registry => self.registry.is_none(),
                Section::AppData => self.appdata.is_none(),
                _ => false,
            };
            if fresh {
                self.start_cleanup_scan(section);
            }
        }
    }

    // ---- left side --------------------------------------------------------

    fn sidebar(&mut self, ui: &mut egui::Ui) {
        let p = palette(ui);
        let locked = self.locked();
        theme::search(ui, &mut self.search, "Search apps");
        ui.add_space(4.0);

        let needle = self.search.trim().to_lowercase();
        let mut shown: Vec<&App> = self
            .apps
            .iter()
            .filter(|a| !a.hidden)
            .filter(|a| {
                needle.is_empty()
                    || a.name.to_lowercase().contains(&needle)
                    || a.publisher.to_lowercase().contains(&needle)
            })
            .collect();
        match self.sort {
            Sort::Name => {}
            Sort::Size => shown.sort_by_key(|a| std::cmp::Reverse(a.size_kb)),
            Sort::Newest => shown.sort_by(|a, b| b.installed_on.cmp(&a.installed_on)),
        }
        ui.horizontal(|ui| {
            let total = if self.loading { "Loading".into() } else { count(shown.len(), "app") };
            ui.label(RichText::new(total).small().color(p.muted));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let label = |s| match s {
                    Sort::Name => "By name",
                    Sort::Size => "Largest first",
                    Sort::Newest => "Newest first",
                };
                egui::ComboBox::from_id_salt("sort").selected_text(label(self.sort)).show_ui(
                    ui,
                    |ui| {
                        for s in [Sort::Name, Sort::Size, Sort::Newest] {
                            ui.selectable_value(&mut self.sort, s, label(s));
                        }
                    },
                );
            });
        });

        ui.add_space(4.0);

        let mut chosen = None;
        ui.spacing_mut().item_spacing.y = 4.0;
        egui::ScrollArea::vertical().auto_shrink(false).show_rows(ui, APP_ROW, shown.len(), |ui, rows| {
            for app in &shown[rows] {
                let selected = self.selected.as_ref().is_some_and(|s| s.key == app.key);
                let icon = self.icons.get(&app.key.path);
                if app_row(ui, &p, app, icon, selected, !locked).clicked() {
                    chosen = Some((*app).clone());
                }
            }
        });
        if !self.loading && shown.is_empty() {
            ui.label(RichText::new("No app matches that search.").color(p.muted));
        }
        if let Some(app) = chosen {
            self.selected = Some(app);
            self.flow = Flow::Overview;
        }
    }

    // ---- right side -------------------------------------------------------

    fn main_area(&mut self, ui: &mut egui::Ui) {
        let p = palette(ui);
        let Some(app) = self.selected.clone() else {
            ui.add_space(ui.available_height() * 0.36);
            ui.vertical_centered(|ui| {
                title(ui, "Choose an app to remove");
                ui.label(
                    RichText::new(
                        "Vanish runs its uninstaller, then finds what the uninstaller left behind.",
                    )
                    .color(p.muted),
                );
            });
            return;
        };

        self.app_header(ui, &p, &app);
        ui.add_space(20.0);
        match &mut self.flow {
            Flow::Overview => self.overview(ui, &p, &app),
            Flow::Starting => waiting(ui, &p, "Starting the uninstaller", ""),
            Flow::Uninstalling(..) => {
                waiting(
                    ui,
                    &p,
                    "Follow the uninstaller's own window",
                    "Vanish continues by itself when the uninstaller closes. If it opened a web page or stays open, continue here once it says it is done.",
                );
                ui.add_space(16.0);
                if ui.button("The uninstaller is done").clicked() {
                    self.uninstaller_ended();
                }
            }
            Flow::StillThere(_) => {
                title(ui, "The app still looks installed");
                note(ui, &p, "Its uninstaller was cancelled, did not finish, or is still working in the background.");
                ui.add_space(16.0);
                let mut act = 0;
                ui.horizontal(|ui| {
                    if ui.button("Check again").clicked() {
                        act = 1;
                    }
                    if ui.button("Run the uninstaller again").clicked() {
                        act = 2;
                    }
                    if ui.button("Remove it without the uninstaller").clicked() {
                        act = 3;
                    }
                });
                if act > 0
                    && let Flow::StillThere(id) = std::mem::replace(&mut self.flow, Flow::Overview)
                {
                    match act {
                        1 if uninstall::still_registered(&self.env, &id.app) => {
                            self.flow = Flow::StillThere(id)
                        }
                        2 => self.start_uninstall(),
                        _ => self.start_scan(Some(id)),
                    }
                }
            }
            Flow::Failed(why) => {
                title(ui, "That did not work");
                note(ui, &p, why);
                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    if ui.button("Back").clicked() {
                        self.flow = Flow::Overview;
                    }
                    if ui.button("Remove it without the uninstaller").clicked() {
                        self.start_scan(None);
                    }
                });
            }
            Flow::Scanning(step) => waiting(ui, &p, "Looking for leftovers", step),
            Flow::Review(_) => self.review(ui, &p),
            Flow::Removing(n, of) => progress(ui, &p, *n, *of),
            Flow::Done(_) => self.done(ui, &p),
        }
    }

    /// The Registry and AppData sections.
    fn cleanup_page(&mut self, ui: &mut egui::Ui) {
        let p = palette(ui);
        let section = self.section;
        let (heading, about) = match section {
            Section::AppData => (
                "AppData",
                "Folders in AppData that no installed app seems to own. Portable apps and games also keep settings and saves here, so tick only what you recognise.",
            ),
            _ => (
                "Registry",
                "Registry entries left by apps that are no longer on this PC.",
            ),
        };
        let rescan = ui
            .horizontal(|ui| {
                ui.heading(heading);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_enabled(!self.locked(), egui::Button::new("Scan again")).clicked()
                })
                .inner
            })
            .inner;
        note(ui, &p, about);
        ui.add_space(22.0);
        if rescan {
            return self.start_cleanup_scan(section);
        }
        match self.current() {
            Flow::Scanning(step) => waiting(ui, &p, "Scanning", step),
            Flow::Review(_) => self.review(ui, &p),
            Flow::Removing(n, of) => progress(ui, &p, *n, *of),
            Flow::Done(_) => self.done(ui, &p),
            Flow::Failed(why) => {
                title(ui, "That did not work");
                note(ui, &p, why);
            }
            _ => {}
        }
    }

    fn app_header(&self, ui: &mut egui::Ui, p: &Palette, app: &App) {
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(40.0, 40.0), Sense::hover());
            paint_icon(ui, p, rect, app, self.icons.get(&app.key.path));
            ui.add_space(6.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.add(egui::Label::new(RichText::new(&app.name).heading()).truncate());
                let facts: Vec<String> = [
                    app.publisher.clone(),
                    if app.version.is_empty() { String::new() } else { format!("Version {}", app.version) },
                    if app.size_kb > 0 { bytes(app.size_kb * 1024) } else { String::new() },
                    installed_on(app),
                ]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect();
                ui.add(egui::Label::new(RichText::new(facts.join("  ·  ")).color(p.muted)).truncate());
            });
        });
    }

    fn overview(&mut self, ui: &mut egui::Ui, p: &Palette, app: &App) {
        let command = uninstall::command(&self.env, app);
        if shared_component(app) {
            note(ui, p, "Other software may depend on this. Remove it only if you know nothing needs it.");
            ui.add_space(6.0);
        }
        ui.horizontal(|ui| {
            if command.is_ok() {
                if accent_button(ui, "Uninstall", true).clicked() {
                    self.start_uninstall();
                }
                let skip = ui.button("Remove without uninstaller").on_hover_text(
                    "For apps whose uninstaller is broken. You see everything before it is removed.",
                );
                if skip.clicked() {
                    self.start_scan(None);
                }
            } else if accent_button(ui, "Find and remove", true).clicked() {
                self.start_scan(None);
            }
        });
        if let Err(why) = &command {
            note(ui, p, &format!("{why} Vanish can still find the app's files and settings and remove those."));
        }
        ui.add_space(20.0);
        let mut fact = |name: &str, value: &str| {
            card(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.label(name);
                let value = RichText::new(value).small().color(p.muted);
                ui.add(egui::Label::new(value).wrap().selectable(true));
            });
        };
        match &app.install_dir {
            Some(dir) => fact("Folder", &dir.display().to_string()),
            None => fact("Folder", "Not registered"),
        }
        if let Ok(command) = &command {
            fact("Uninstaller", command);
        }
        fact("Registered at", &app.key.to_string());
    }

    fn review(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let section = self.section;
        let mut keep = self.keep_backup;
        let flow = match section {
            Section::Registry => self.registry.as_mut(),
            Section::AppData => self.appdata.as_mut(),
            _ => Some(&mut self.flow),
        };
        let Some(Flow::Review(review)) = flow else { return };
        let is_app = section == Section::Applications;

        if review.result.items.is_empty() {
            title(ui, if is_app { "Nothing left behind" } else { "All clean" });
            if is_app {
                note(ui, p, "Vanish found no files, folders or registry entries from this app.");
            } else {
                note(ui, p, "Vanish found nothing here that belongs to an app you no longer have.");
            }
            kept(ui, p, &review.result.kept);
            ui.add_space(16.0);
            if is_app && ui.button("Back to apps").clicked() {
                self.leave();
            }
            return;
        }

        review.update_closing();
        let picked = || review.result.items.iter().zip(&review.ticked).filter(|(_, t)| **t);
        let n = picked().count();
        let size: u64 = picked().map(|(i, _)| i.size).sum();
        let amount =
            if size > 0 { format!("{} ({})", count(n, "item"), bytes(size)) } else { count(n, "item") };
        let mut remove = false;
        let mut cancel = false;
        egui::Panel::bottom("actions")
            .frame(egui::Frame::NONE.inner_margin(egui::Margin { top: 18, ..Default::default() }))
            .show_separator_line(false)
            .show(ui, |ui| {
                if !review.closing.is_empty() {
                    let names = review.closing.join(", ");
                    let text = format!(
                        "Still running and will be closed: {names}. Save your work there first."
                    );
                    ui.add(egui::Label::new(text).wrap());
                }
                if review.confirming && !keep {
                    ui.label(format!("{amount} will be deleted for good. This cannot be undone."));
                    ui.horizontal(|ui| {
                        remove = danger_button(ui, "Delete for good", n > 0).clicked();
                        if ui.button("Go back").clicked() {
                            review.confirming = false;
                        }
                    });
                    return;
                }
                let what = if n > 0 { format!(" {amount}") } else { String::new() };
                let mut backup_choice = |ui: &mut egui::Ui| {
                    let text = RichText::new("Make a backup first, so this can be undone");
                    check(ui, &mut keep, false, text);
                    keep
                };
                let mut buttons = |ui: &mut egui::Ui, keep: bool| {
                    if keep {
                        remove = accent_button(ui, &format!("Remove{what}"), n > 0).clicked();
                    } else if danger_button(ui, &format!("Delete{what}"), n > 0).clicked() {
                        review.confirming = true;
                    }
                    if is_app {
                        cancel = ui.button("Leave everything").clicked();
                    }
                };
                if ui.available_width() < 600.0 {
                    let keep = backup_choice(ui);
                    ui.horizontal(|ui| buttons(ui, keep));
                } else {
                    ui.horizontal(|ui| {
                        let keep_now = backup_choice(ui);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| buttons(ui, keep_now));
                    });
                }
            });

        title(ui, &format!("{} found", count(review.result.items.len(), "item")));
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            for sure in [true, false] {
                if !review.result.items.iter().any(|i| i.sure == sure) {
                    continue;
                }
                let (heading, text) = match (section, sure) {
                    (Section::AppData, _) => ("", ""),
                    (Section::Registry, true) => ("Points to something that is gone", ""),
                    (_, true) => ("Belongs to the app", ""),
                    (Section::Registry, false) => (
                        "Check these yourself",
                        "No installed app matches these, but portable apps and games keep settings here too.",
                    ),
                    (_, false) => (
                        "Check these yourself",
                        "These look related, but Vanish cannot be certain. Tick what you recognise.",
                    ),
                };
                if !heading.is_empty() {
                    ui.add_space(if sure { 8.0 } else { 20.0 });
                    ui.label(RichText::new(heading).family(strong()));
                }
                if !text.is_empty() {
                    note(ui, p, text);
                }
                for group in Group::ALL {
                    let rows: Vec<usize> = (0..review.result.items.len())
                        .filter(|&i| {
                            let item = &review.result.items[i];
                            item.sure == sure && item.group == group
                        })
                        .collect();
                    if !rows.is_empty() {
                        ui.add_space(4.0);
                        let name = match section {
                            Section::AppData => "Select all",
                            _ => group.title(),
                        };
                        card(ui, |ui| group_rows(ui, p, group, name, &rows, review));
                    }
                }
            }
            kept(ui, p, &review.result.kept);
            ui.add_space(8.0);
        });

        let picked: Vec<Leftover> = if remove {
            let all = review.result.items.iter().zip(&review.ticked);
            all.filter(|(_, t)| **t).map(|(i, _)| i.clone()).collect()
        } else {
            Vec::new()
        };
        self.keep_backup = keep;
        if remove {
            self.start_removal(picked);
        } else if cancel {
            self.leave();
        }
    }

    fn done(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let Flow::Done(done) = self.current() else { return };
        let backup = done.backup.clone();
        let settled = done.settled.clone();
        if let Some(text) = &settled {
            title(ui, "Done");
            note(ui, p, text);
        } else {
            let n = backup.removed();
            title(ui, &if n > 0 { format!("{} removed", count(n, "item")) } else { "Nothing was removed".into() });
            if backup.needs_restart() {
                note(ui, p, "Some files are in use. Windows deletes them the next time you restart.");
            }
            if n > 0 && !backup.kept {
                note(ui, p, "Deleted for good, without a backup.");
            } else if n > 0 {
                let what = if backup.size > 0 {
                    format!(
                        "The backup holds {}. Delete it to free the space once everything works as it should.",
                        bytes(backup.size)
                    )
                } else {
                    "A backup is kept until you delete it.".into()
                };
                note(ui, p, &what);
            }
        }
        ui.add_space(16.0);
        ui.horizontal(|ui| {
            if self.section == Section::Applications
                && ui.add_enabled(!self.busy, egui::Button::new("Back to apps")).clicked()
            {
                self.leave();
            }
            if settled.is_none() && backup.kept && backup.removed() > 0 {
                if ui.add_enabled(!self.busy, egui::Button::new("Undo")).clicked() {
                    self.undo(backup.clone());
                }
                self.delete_button(ui, &backup);
            }
            if self.busy {
                ui.spinner();
            }
        });
        let failures: Vec<(String, String)> =
            backup.failures().map(|(a, b)| (a, b.to_string())).collect();
        if settled.is_none() && !failures.is_empty() {
            ui.add_space(14.0);
            ui.label(RichText::new("Could not be removed").font(FontId::new(14.0, strong())));
            egui::ScrollArea::vertical().show(ui, |ui| {
                for (what, why) in &failures {
                    ui.add(egui::Label::new(what).wrap());
                    note(ui, p, why);
                }
            });
        }
    }

    /// Two clicks, because this is the one step that cannot be undone.
    fn delete_button(&mut self, ui: &mut egui::Ui, backup: &Backup) {
        if self.confirm_delete.as_deref() == Some(&backup.id) {
            if danger_button(ui, "Delete for good", !self.busy).clicked() {
                self.delete_backup(backup.clone());
            }
            if ui.button("Keep").clicked() {
                self.confirm_delete = None;
            }
        } else if ui.add_enabled(!self.busy, egui::Button::new("Delete backup")).clicked() {
            self.confirm_delete = Some(backup.id.clone());
        }
    }

    fn check_for_update(&mut self) {
        self.update = Update::Checking;
        self.spawn(|_, send| {
            send(Msg::Update(match update::check() {
                Ok(Some(release)) => Update::Available(release),
                Ok(None) => Update::Current,
                Err(e) => Update::Failed(e),
            }))
        });
    }

    fn install_update(&mut self, release: Release) {
        self.update = Update::Downloading(0.0);
        self.spawn(move |_, send| {
            let step = |share| send(Msg::Update(Update::Downloading(share)));
            send(Msg::Update(match update::install(&release, &step) {
                Ok(exe) => Update::Ready(exe),
                Err(e) => Update::Failed(e),
            }))
        });
    }

    fn settings_page(&mut self, ui: &mut egui::Ui) {
        let p = palette(ui);
        ui.heading("Settings");
        ui.add_space(22.0);
        ui.label(RichText::new("Updates").family(strong()));
        let status = match &self.update {
            Update::Unknown => "Vanish only looks for updates when you ask it to.".to_string(),
            Update::Checking => "Checking".into(),
            Update::Current => "You have the latest version.".into(),
            Update::Available(r) => format!("Version {} is available.", r.version()),
            Update::Downloading(share) => format!("Downloading, {:.0}%", share * 100.0),
            Update::Ready(_) => "The update is in place. Restart Vanish to use it.".into(),
            Update::Failed(why) => why.clone(),
        };
        let mut check = false;
        let mut install = None;
        let mut restart = None;
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.set_width((ui.available_width() - 200.0).max(120.0));
                    ui.label(format!("Vanish {}", update::VERSION));
                    let status = RichText::new(status).small().color(p.muted);
                    ui.add(egui::Label::new(status).wrap());
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| match &self.update {
                    Update::Checking | Update::Downloading(_) => {
                        ui.spinner();
                    }
                    Update::Available(release) => {
                        if accent_button(ui, "Update now", true).clicked() {
                            install = Some(release.clone());
                        }
                    }
                    Update::Ready(exe) => {
                        if accent_button(ui, "Restart now", !self.locked()).clicked() {
                            restart = Some(exe.clone());
                        }
                    }
                    _ => check = ui.button("Check for updates").clicked(),
                });
            });
        });
        ui.add_space(22.0);
        ui.label(RichText::new("About").family(strong()));
        card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            ui.label("Made by dabhans");
            let address = RichText::new(format!("github.com/{}", update::REPO)).small().color(p.muted);
            ui.add(egui::Label::new(address).selectable(true));
        });

        if check {
            self.check_for_update();
        } else if let Some(release) = install {
            self.install_update(release);
        } else if let Some(exe) = restart {
            match std::process::Command::new(exe).spawn() {
                Ok(_) => ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close),
                Err(e) => self.update = Update::Failed(format!("Vanish could not be restarted: {e}")),
            }
        }
    }

    fn backups_page(&mut self, ui: &mut egui::Ui) {
        let p = palette(ui);
        ui.heading("Backups");
        note(ui, &p, "What Vanish removed stays here until you delete it.");
        ui.add_space(22.0);
        if let Some(text) = &self.notice {
            ui.label(text);
            ui.add_space(16.0);
        }
        if self.backups.is_empty() {
            note(ui, &p, "There are no backups.");
        }
        let backups = self.backups.clone();
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            for b in &backups {
                card(ui, |ui| ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 4.0;
                        ui.set_width((ui.available_width() - 260.0).max(120.0));
                        ui.add(egui::Label::new(RichText::new(&b.app).family(strong())).truncate());
                        let facts =
                            format!("{}  ·  {}  ·  {}", b.created, count(b.entries.len(), "item"), bytes(b.size));
                        ui.label(RichText::new(facts).small().color(p.muted));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        self.delete_button(ui, b);
                        if self.confirm_delete.as_deref() != Some(&b.id)
                            && ui.add_enabled(!self.busy, egui::Button::new("Restore")).clicked()
                        {
                            self.undo(b.clone());
                        }
                    });
                }));
            }
        });
    }
}

impl eframe::App for Ui {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.receive();
        // Closing mid-removal is recoverable, but there is no reason to allow it.
        let working = self.busy
            || matches!(self.current(), Flow::Removing(..))
            || matches!(self.update, Update::Downloading(_));
        if working && ui.input(|i| i.viewport().close_requested()) {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }

        let p = palette(ui);
        egui::Panel::top("title")
            .exact_size(48.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(egui::Frame::NONE.fill(p.base))
            .show(ui, |ui| self.title_bar(ui));
        let apps = self.section == Section::Applications;
        if apps {
            egui::Panel::left("apps")
                .exact_size(320.0)
                .resizable(false)
                .show_separator_line(false)
                .frame(egui::Frame::NONE.fill(p.base).inner_margin(egui::Margin {
                    left: 12,
                    right: 8,
                    top: 10,
                    bottom: 12,
                }))
                .show(ui, |ui| self.sidebar(ui));
        }
        // The content sits on its own layer, rounded where it meets the list.
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(p.base))
            .show(ui, |ui| {
                let nw = if apps { 8 } else { 0 };
                let radius = egui::CornerRadius { nw, ..Default::default() };
                let area = ui.max_rect();
                ui.painter().rect_filled(area, radius, p.layer);
                let mut inner = area.shrink2(vec2(if apps { 36.0 } else { 48.0 }, 30.0));
                // Sizes and buttons should not drift away from what they belong to.
                inner.set_width(inner.width().min(1000.0));
                ui.scope_builder(egui::UiBuilder::new().max_rect(inner), |ui| match self.section {
                    Section::Applications => self.main_area(ui),
                    Section::Backups => self.backups_page(ui),
                    Section::Settings => self.settings_page(ui),
                    _ => self.cleanup_page(ui),
                });
            });
    }
}

const WHOLE: egui::Rect =
    egui::Rect { min: egui::Pos2 { x: 0.0, y: 0.0 }, max: egui::Pos2 { x: 1.0, y: 1.0 } };

// ---- pieces ---------------------------------------------------------------

const APP_ROW: f32 = 50.0;

fn app_row(
    ui: &mut egui::Ui,
    p: &Palette,
    app: &App,
    icon: Option<&egui::TextureHandle>,
    selected: bool,
    enabled: bool,
) -> egui::Response {
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), APP_ROW), sense);
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Button, enabled, selected, &app.name)
    });
    if !ui.is_rect_visible(rect) {
        return response;
    }
    if selected || (response.hovered() && enabled) {
        ui.painter().rect_filled(rect, 4.0, p.subtle);
    }
    if selected {
        let bar = egui::Rect::from_center_size(
            egui::pos2(rect.left() + 1.5, rect.center().y),
            vec2(3.0, 18.0),
        );
        ui.painter().rect_filled(bar, 1.5, p.accent);
    }
    if response.has_focus() {
        ui.painter().rect_stroke(rect, 4.0, Stroke::new(2.0, p.ink), egui::StrokeKind::Inside);
    }
    let icon_rect =
        egui::Rect::from_center_size(egui::pos2(rect.left() + 26.0, rect.center().y), vec2(24.0, 24.0));
    paint_icon(ui, p, icon_rect, app, icon);

    let detail = [app.publisher.as_str(), &if app.size_kb > 0 { bytes(app.size_kb * 1024) } else { String::new() }]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("  ·  ");
    let left = rect.left() + 52.0;
    let width = rect.right() - left - 10.0;
    let line = |text: &str, size: f32, color, y: f32| {
        let mut job = egui::text::LayoutJob::simple_singleline(
            text.to_string(),
            FontId::proportional(size),
            color,
        );
        job.wrap = egui::text::TextWrapping::truncate_at_width(width);
        let galley = ui.painter().layout_job(job);
        ui.painter().galley(egui::pos2(left, y - galley.size().y / 2.0), galley, color);
    };
    if detail.is_empty() {
        line(&app.name, 13.0, p.ink, rect.center().y);
    } else {
        line(&app.name, 13.0, p.ink, rect.center().y - 9.0);
        line(&detail, 11.5, p.muted, rect.center().y + 9.0);
    }
    response
}

fn paint_icon(
    ui: &egui::Ui,
    p: &Palette,
    rect: egui::Rect,
    app: &App,
    icon: Option<&egui::TextureHandle>,
) {
    if let Some(texture) = icon {
        ui.painter().image(texture.id(), rect, WHOLE, egui::Color32::WHITE);
        return;
    }
    ui.painter().rect_filled(rect, 6.0, p.line);
    let letter: String = app.name.chars().take(1).flat_map(char::to_uppercase).collect();
    let font = FontId::new(rect.height() * 0.5, strong());
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, letter, font, p.muted);
}

/// How many rows with the same explanation are listed one by one.
const FOLD_ABOVE: usize = 6;

fn group_rows(
    ui: &mut egui::Ui,
    p: &Palette,
    group: Group,
    name: &str,
    rows: &[usize],
    review: &mut Review,
) {
    {
        let on = rows.iter().filter(|&&i| review.ticked[i]).count();
        let mut all = on == rows.len();
        let text = RichText::new(format!("{name} ({})", rows.len())).family(strong());
        let mixed = on > 0 && !all;
        if check(ui, &mut all, mixed, text).changed() {
            rows.iter().for_each(|&i| review.ticked[i] = all);
        }
    }

    // Some apps register hundreds of near-identical entries.
    let mut by_reason: Vec<(String, Vec<usize>)> = Vec::new();
    for &i in rows {
        let reason = &review.result.items[i].reason;
        // Files and folders are never folded, and keep the order of the scan.
        match by_reason.iter_mut().find(|(r, _)| r == reason || group == Group::Files) {
            Some((_, list)) => list.push(i),
            None => by_reason.push((reason.clone(), vec![i])),
        }
    }
    ui.indent((group, rows[0]), |ui| {
        ui.spacing_mut().interact_size.y = 20.0;
        ui.spacing_mut().item_spacing.y = 2.0;
        for (reason, list) in by_reason {
            ui.add_space(4.0);
            if list.len() <= FOLD_ABOVE || group == Group::Files {
                list.iter().for_each(|&i| leftover_row(ui, p, i, review, true));
                continue;
            }
            egui::CollapsingHeader::new(format!("{reason} ({})", list.len()))
                .id_salt((group, list[0]))
                .default_open(!review.result.items[list[0]].sure)
                .show(ui, |ui| list.iter().for_each(|&i| leftover_row(ui, p, i, review, false)));
        }
    });
}

fn leftover_row(ui: &mut egui::Ui, p: &Palette, i: usize, review: &mut Review, explain: bool) {
    let item = &review.result.items[i];
    let label = item.target.label();
    // For files, the name first and where it is below it.
    let (name, detail) = match &item.target {
        Target::Path(path) if explain => match (path.file_name(), path.parent()) {
            (Some(name), Some(folder)) => (
                name.to_string_lossy().into_owned(),
                format!("{}  ·  {}", folder.display(), item.reason),
            ),
            _ => (label.clone(), item.reason.clone()),
        },
        _ => (label.clone(), item.reason.clone()),
    };
    ui.horizontal(|ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if item.size > 0 {
                ui.label(RichText::new(bytes(item.size)).small().color(p.muted));
            }
            ui.with_layout(Layout::left_to_right(Align::Center).with_main_wrap(false), |ui| {
                let mut hover = label.clone();
                if explain {
                    hover += &format!("\n{}", item.reason);
                }
                let r = check(ui, &mut review.ticked[i], false, RichText::new(&name)).on_hover_text(hover);
                r.context_menu(|ui| {
                    if let Target::Path(path) = &item.target
                        && ui.button("Show in File Explorer").clicked()
                    {
                        show_in_explorer(path);
                        ui.close();
                    }
                    if ui.button("Copy location").clicked() {
                        ui.ctx().copy_text(label.clone());
                        ui.close();
                    }
                });
            });
        });
    });
    if explain {
        ui.scope(|ui| {
            ui.spacing_mut().interact_size.y = 0.0;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.add_space(theme::CHECK_INDENT);
                ui.add(egui::Label::new(RichText::new(&detail).small().color(p.muted)).truncate());
            });
        });
        ui.add_space(10.0);
    }
}

fn kept(ui: &mut egui::Ui, p: &Palette, kept: &[(String, String)]) {
    if kept.is_empty() {
        return;
    }
    ui.add_space(16.0);
    egui::CollapsingHeader::new(format!("Left alone on purpose ({})", kept.len())).show(ui, |ui| {
        for (what, why) in kept {
            ui.add(egui::Label::new(what).wrap());
            ui.label(RichText::new(why).small().color(p.muted));
        }
    });
}

fn show_in_explorer(path: &std::path::Path) {
    use std::os::windows::process::CommandExt;
    let explorer = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_default());
    let _ = std::process::Command::new(explorer.join("explorer.exe"))
        .raw_arg(format!("/select,\"{}\"", path.display()))
        .spawn();
}

fn title(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).font(FontId::new(16.0, strong())));
}

fn progress(ui: &mut egui::Ui, p: &Palette, n: usize, of: usize) {
    title(ui, "Removing");
    let done = n as f32 / of.max(1) as f32;
    ui.add(egui::ProgressBar::new(done).fill(p.accent).desired_height(4.0));
    note(ui, p, &format!("{n} of {of}"));
}

fn note(ui: &mut egui::Ui, p: &Palette, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).color(p.muted)).wrap());
}

fn waiting(ui: &mut egui::Ui, p: &Palette, heading: &str, text: &str) {
    ui.horizontal(|ui| {
        ui.spinner();
        title(ui, heading);
    });
    if !text.is_empty() {
        note(ui, p, text);
    }
}

fn shared_component(app: &App) -> bool {
    let n = app.name.to_lowercase();
    ["redistributable", "runtime", "webview", ".net", "driver", "directx"].iter().any(|w| n.contains(w))
}

fn installed_on(app: &App) -> String {
    let d = &app.installed_on;
    if d.len() == 8 && d.bytes().all(|b| b.is_ascii_digit()) {
        format!("Installed {}-{}-{}", &d[..4], &d[4..6], &d[6..])
    } else {
        String::new()
    }
}

fn count(n: usize, what: &str) -> String {
    if n == 1 { format!("1 {what}") } else { format!("{n} {what}s") }
}

fn bytes(n: u64) -> String {
    let mut value = n as f64;
    for unit in ["bytes", "KB", "MB", "GB"] {
        if value < 1000.0 || unit == "GB" {
            let digits = usize::from(unit != "bytes" && value < 10.0);
            return format!("{value:.digits$} {unit}");
        }
        value /= 1024.0;
    }
    unreachable!()
}

pub fn own_icon(size: u32) -> Option<egui::IconData> {
    let exe = std::env::current_exe().ok()?;
    let (width, height, rgba) = sys::load_icon(&format!("{},0", exe.display()), size)?;
    Some(egui::IconData { rgba, width: width as u32, height: height as u32 })
}
