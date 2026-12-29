//! Finds what an app left behind.
//!
//! Two kinds of evidence count. A reference *into the app's own folder*
//! (a shortcut, service, startup entry...) is strong. A *name* is strong only
//! if it is the app's full name in a place where apps keep their data; folder
//! names, program names and publisher names are weak and stay unticked.
//! Whatever another installed app still uses is kept.

use crate::env::Env;
use crate::inventory::{exe_in, same_product};
use crate::model::*;
use crate::safety::{self, FIREWALL_RULES, MUI_CACHE, SERVICES, SHELL_HOSTS};
use crate::sys;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Everything worth remembering about an app before its uninstaller runs.
#[derive(Clone, Debug)]
pub struct Identity {
    pub app: App,
    /// Full product name, simplified.
    names: Vec<String>,
    /// Product name without the publisher's. Strong only below the publisher.
    short_names: Vec<String>,
    /// Folder and program names. Always weak.
    hints: Vec<String>,
    vendors: Vec<String>,
    dir: Option<InstallDir>,
}

#[derive(Clone, Debug)]
struct InstallDir {
    path: PathBuf,
    /// Clearly a folder for this app alone, not something like `D:\Games`.
    dedicated: bool,
    /// Lowercase spellings to look for in registry data.
    spellings: Vec<String>,
}

pub struct ScanResult {
    pub items: Vec<Leftover>,
    /// Looked related but was left out, and why.
    pub kept: Vec<(String, String)>,
}

const GENERIC: &[&str] = &[
    "app", "apps", "application", "bin", "cache", "client", "common", "commonfiles", "config",
    "core", "crashpadhandler", "data", "desktop", "driver", "drivers", "elevate", "game", "games",
    "helper", "home", "install", "installer", "java", "launcher", "local", "main", "microsoft",
    "node", "package", "packages", "player", "plugins", "programs", "python", "runtime", "server",
    "service", "services", "settings", "setup", "software", "start", "studio", "support", "system",
    "temp", "tools", "unins000", "uninst", "uninstall", "uninstaller", "update", "updater", "user",
    "users", "vcredist", "windows", "x64", "x86",
];

/// Publishers whose own folder is shared by Windows or by many products.
const SHARED_VENDORS: &[&str] =
    &["microsoft", "windows", "intel", "amd", "nvidia", "realtek", "apple", "google", "adobe"];

/// Lowercase letters and digits only.
pub(crate) fn squash(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

/// Drops version numbers, bitness and bracketed notes from a display name.
fn product_name(name: &str, version: &str) -> String {
    let mut depth = 0;
    let plain: String = name
        .chars()
        .filter(|c| {
            match c {
                '(' | '[' => depth += 1,
                ')' | ']' => {
                    depth -= 1;
                    return false;
                }
                _ => {}
            }
            depth <= 0 && !['®', '™', '©'].contains(c)
        })
        .collect();
    let is_version = |w: &str| {
        let w = w.trim_start_matches(['v', 'V']);
        w == version
            || (w.contains('.')
                && w.starts_with(|c: char| c.is_ascii_digit())
                && w.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'))
    };
    let noise = ["x64", "x86", "64-bit", "32-bit", "amd64", "win64", "win32", "version", "-"];
    let words: Vec<&str> = plain.split_whitespace().collect();
    let kept: Vec<&str> = words
        .iter()
        .enumerate()
        .filter(|(i, w)| *i == 0 || !(is_version(w) || noise.contains(&w.to_lowercase().as_str())))
        .map(|(_, w)| *w)
        .collect();
    kept.join(" ")
}

pub(crate) fn vendor_name(publisher: &str) -> String {
    const SUFFIX: &[&str] = &[
        "inc", "llc", "ltd", "limited", "gmbh", "corporation", "corp", "co", "company", "sro", "srl",
        "sa", "ag", "bv", "ab", "oy", "eu", "team", "software", "technologies", "foundation",
        "community", "project", "contributors", "developers", "development", "the", "pty", "plc",
    ];
    let words: Vec<String> =
        publisher.split([' ', ',', '(']).map(squash).filter(|w| !w.is_empty()).collect();
    let start = usize::from(words.first().is_some_and(|w| w == "the"));
    let mut end = words.len();
    while end > start + 1 && SUFFIX.contains(&words[end - 1].as_str()) {
        end -= 1;
    }
    words.get(start..end).unwrap_or_default().concat()
}

fn usable(name: &str) -> bool {
    name.chars().count() >= 3 && !GENERIC.contains(&name)
}

pub(crate) fn full_name(app: &App) -> String {
    squash(&product_name(&app.name, &app.version))
}

impl Identity {
    pub fn new(env: &Env, app: &App) -> Self {
        let mut vendors = vec![vendor_name(&app.publisher), squash(&app.publisher)];
        let mut hints = Vec::new();
        let full = full_name(app);

        if !safety::is_guid(app.key.leaf()) {
            hints.push(squash(app.key.leaf().trim_end_matches("_is1")));
        }
        if let Some(dir) = &app.install_dir {
            hints.extend(dir.file_name().map(|n| squash(&n.to_string_lossy())));
            // `Program Files\Vendor\App`
            let vendor_dir = dir.parent().filter(|p| {
                p.parent().is_some_and(|root| env.dirs.program_files.iter().any(|pf| pf == root))
            });
            vendors.extend(
                vendor_dir.and_then(Path::file_name).map(|n| squash(&n.to_string_lossy())),
            );
            // A few programs identify an app; a folder full of them does not.
            let exes: Vec<String> = std::fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")))
                .filter_map(|p| p.file_stem().map(|s| squash(&s.to_string_lossy())))
                .collect();
            if exes.len() <= 6 {
                hints.extend(exes);
            }
        }
        vendors.retain(|v| usable(v) || v == "microsoft");
        vendors.sort();
        vendors.dedup();

        let mut short_names: Vec<String> = vendors
            .iter()
            .filter_map(|v| full.strip_prefix(v.as_str()))
            .map(str::to_string)
            .filter(|s| usable(s))
            .collect();
        short_names.dedup();
        let names: Vec<String> = Some(full).filter(|n| usable(n)).into_iter().collect();
        hints.retain(|h| {
            h.chars().count() >= 4 && usable(h) && !names.contains(h) && !vendors.contains(h)
        });
        hints.sort();
        hints.dedup();

        // Some apps register their publisher's folder. Narrow that to their own.
        let home = app.install_dir.as_ref().map(|d| {
            let is_vendor = d.file_name().is_some_and(|n| vendors.contains(&squash(&n.to_string_lossy())));
            let own = subfolders(d).into_iter().find(|s| {
                let s = squash(s);
                is_vendor && (names.contains(&s) || short_names.contains(&s))
            });
            own.map_or(d.clone(), |s| d.join(s))
        });
        let dir = home.as_ref().filter(|d| safety::check_path(env, d).is_ok()).map(|d| {
            let leaf = d.file_name().map(|n| squash(&n.to_string_lossy())).unwrap_or_default();
            let mut homes = env.dirs.program_files.clone();
            homes.extend([
                env.dirs.local.clone(),
                env.dirs.roaming.clone(),
                env.dirs.program_data.clone(),
            ]);
            let named = names
                .iter()
                .chain(&short_names)
                .any(|n| leaf.contains(n.as_str()) || (leaf.len() > 3 && n.contains(&leaf)));
            let mut spellings = vec![norm_path(d)];
            spellings.extend(sys::short_path(d).map(|s| s.to_lowercase()));
            spellings.dedup();
            InstallDir {
                path: d.clone(),
                // `Epic Games` holds the launcher, but also every game.
                dedicated: names.contains(&leaf)
                    || (!vendors.contains(&leaf) && (named || homes.iter().any(|h| within(d, h)))),
                spellings,
            }
        });
        Self { app: app.clone(), names, short_names, hints, vendors, dir }
    }
}

struct Scanner<'a> {
    env: &'a Env,
    id: &'a Identity,
    /// Folders of other installed apps, normalised, with the app's name.
    others: Vec<(String, String)>,
    /// Another installed app that goes by the same name.
    namesake: Option<String>,
    /// Publishers of other installed apps.
    other_vendors: HashMap<String, String>,
    items: Vec<Leftover>,
    kept: Vec<(String, String)>,
}

pub fn scan(env: &Env, id: &Identity, installed: &[App], step: &dyn Fn(&str)) -> ScanResult {
    let others: Vec<&App> = installed.iter().filter(|a| a.key != id.app.key).collect();
    let mut s = Scanner {
        env,
        id,
        others: others
            .iter()
            .filter(|a| !(a.hidden && same_product(a, &id.app)))
            .flat_map(|a| {
                // An entry whose folder is gone protects nothing.
                let dir = a
                    .install_dir
                    .clone()
                    .filter(|d| d.is_dir() && safety::check_path(env, d).is_ok());
                // Steam games are removed by Steam, so they need it, wherever they are.
                let uninstaller = exe_in(&a.uninstall).filter(|e| e.is_file());
                [dir, uninstaller].into_iter().flatten().map(|p| (norm_path(&p), a.name.clone()))
            })
            .collect(),
        namesake: others
            .iter()
            .filter(|a| !(a.hidden && same_product(a, &id.app)))
            .find(|a| id.names.contains(&full_name(a)))
            .map(|a| a.name.clone()),
        other_vendors: others
            .iter()
            .map(|a| (vendor_name(&a.publisher), a.name.clone()))
            .filter(|(v, _)| !v.is_empty())
            .collect(),
        items: Vec::new(),
        kept: Vec::new(),
    };
    step("Looking through folders");
    s.folders();
    step("Checking shortcuts");
    s.shortcuts();
    step("Searching the registry");
    s.registry_names();
    s.registered_places();
    s.classes();
    step("Checking startup, services and tasks");
    s.startup();
    s.services();
    s.tasks();
    s.path_variable();
    step("Measuring sizes");
    s.finish()
}

impl Scanner<'_> {
    fn add(&mut self, target: Target, group: Group, sure: bool, reason: impl Into<String>) {
        let mut veto = safety::check(self.env, &target).err();
        if let Target::Path(p) = &target {
            let p = norm_path(p);
            let own = self.id.dir.as_ref().map(|d| norm_path(&d.path));
            veto = veto.or_else(|| {
                self.others.iter().find_map(|(dir, name)| {
                    // An app may live inside another one's folder, as Steam games do.
                    let nested = own.as_ref().is_some_and(|o| {
                        o != dir && within_str(o, dir) && within_str(&p, o)
                    });
                    let clash = within_str(dir, &p) || (within_str(&p, dir) && !nested);
                    clash.then(|| format!("{name} uses it"))
                })
            });
        }
        if let Some(why) = veto {
            let label = target.label();
            if !self.kept.iter().any(|(l, _)| *l == label) {
                self.kept.push((label, why));
            }
            return;
        }
        let label = target.label().to_lowercase();
        if let Some(old) = self.items.iter_mut().find(|i| i.target.label().to_lowercase() == label) {
            if sure && !old.sure {
                old.sure = true;
                old.reason = reason.into();
            }
            return;
        }
        self.items.push(Leftover { target, group, reason: reason.into(), sure, size: 0 });
    }

    /// Does this text mention something inside the app's folder? The answer
    /// says whether the evidence is strong.
    fn points_in(&self, text: &str) -> Option<bool> {
        let dir = self.id.dir.as_ref()?;
        let text = sys::expand(text).to_lowercase().replace('/', "\\").replace("\\\\", "\\");
        for needle in &dir.spellings {
            for (at, _) in text.match_indices(needle.as_str()) {
                let before = text[..at].chars().next_back();
                let rest = &text[at + needle.len()..];
                let starts = before.is_none_or(|c| !c.is_alphanumeric());
                let ends = rest.chars().next().is_none_or(|c| "\\\"', ;|".contains(c));
                if !(starts && ends) {
                    continue;
                }
                let own = norm_path(&dir.path);
                let full = format!("{own}{rest}");
                let foreign = self
                    .others
                    .iter()
                    .any(|(d, _)| within_str(d, &own) && full.starts_with(d.as_str()));
                if !foreign {
                    return Some(dir.dedicated);
                }
            }
        }
        None
    }

    // ---- by name ----------------------------------------------------------

    /// Looks one level deep for the app and, inside the publisher's own
    /// folder or key, one level deeper.
    fn by_name(
        &mut self,
        group: Group,
        children: impl Fn(Option<&str>) -> Vec<String>,
        target: impl Fn(&str) -> Target,
    ) {
        let id = self.id;
        for child in children(None) {
            let n = squash(&child);
            let is_vendor = id.vendors.contains(&n);
            if id.names.contains(&n) {
                let shared = if is_vendor { self.other_vendors.get(&n) } else { None };
                match self.namesake.as_ref().or(shared).cloned() {
                    None => self.add(target(&child), group, true, "Has the app's full name"),
                    Some(other) => {
                        let why = format!("Has the app's name, but {other} may use it too");
                        self.add(target(&child), group, false, why);
                    }
                }
            } else if id.short_names.contains(&n) || id.hints.contains(&n) {
                self.add(target(&child), group, false, "Named like the app's folder or program");
            }
            if !is_vendor {
                continue;
            }

            let inner = children(Some(&child));
            for item in &inner {
                let n = squash(item);
                let path = format!("{child}\\{item}");
                if id.names.contains(&n) || id.short_names.contains(&n) {
                    match self.namesake.clone() {
                        None => {
                            self.add(target(&path), group, true, "The app's entry under its publisher")
                        }
                        Some(other) => {
                            let why = format!("Under the publisher, but {other} may use it too");
                            self.add(target(&path), group, false, why);
                        }
                    }
                } else if id.hints.contains(&n) {
                    self.add(target(&path), group, false, "Under the publisher, named like the program");
                }
            }
            let alone = !id.vendors.iter().any(|v| self.other_vendors.contains_key(v));
            if alone && !inner.is_empty() && !SHARED_VENDORS.contains(&n.as_str()) {
                let why = "The publisher's folder; none of its other apps are installed";
                self.add(target(&child), group, false, why);
            }
        }
    }

    fn folders(&mut self) {
        if let Some(dir) = &self.id.dir
            && dir.path.exists()
        {
            let why = if dir.dedicated {
                "The app was installed here"
            } else {
                "The app was installed here, but the folder may hold other things"
            };
            self.add(Target::Path(dir.path.clone()), Group::Files, dir.dedicated, why);
        }

        let d = &self.env.dirs;
        let mut roots = d.program_files.clone();
        roots.extend(d.program_files.iter().map(|p| p.join("Common Files")));
        roots.extend([
            d.program_data.clone(),
            d.local.clone(),
            d.local.join("Programs"),
            d.local_low.clone(),
            d.roaming.clone(),
        ]);
        let store = d.local.join("VirtualStore");
        roots.extend(d.program_files.iter().filter_map(|p| Some(store.join(p.file_name()?))));
        roots.push(store.join("ProgramData"));
        for root in roots {
            self.by_name(
                Group::Files,
                |sub| subfolders(&sub.map_or(root.clone(), |s| root.join(s))),
                |rel| Target::Path(root.join(rel)),
            );
        }

        // Settings folders such as `.vscode`. These may be hand-written, so ask.
        let profile = d.profile.clone();
        for name in subfolders(&profile).into_iter().filter(|n| n.starts_with('.')) {
            let n = squash(&name);
            if self.id.names.contains(&n) || self.id.hints.contains(&n) {
                let why = "Settings folder with the app's name";
                self.add(Target::Path(profile.join(name)), Group::Files, false, why);
            }
        }
    }

    fn registry_names(&mut self) {
        let key = self.id.app.key.clone();
        if self.env.exists(&key) {
            self.add(Target::Key(key), Group::Registry, true, "Entry in the list of installed apps");
        }
        for (hive, path) in [
            (Hive::User, "Software"),
            (Hive::User, r"Software\WOW6432Node"),
            (Hive::Machine, "SOFTWARE"),
            (Hive::Machine, r"SOFTWARE\WOW6432Node"),
        ] {
            let root = RegPath::new(hive, path);
            let env = self.env;
            self.by_name(
                Group::Registry,
                |sub| env.subkeys(&sub.map_or(root.clone(), |s| root.join(s))),
                |rel| Target::Key(root.join(rel)),
            );
        }
    }

    // ---- by location ------------------------------------------------------

    fn shortcuts(&mut self) {
        let Some(reader) = sys::LinkReader::new() else { return };
        let d = &self.env.dirs;
        let mut files = Vec::new();
        for menu in &d.start_menus {
            walk(menu, 5, &mut files);
        }
        for desktop in &d.desktops {
            walk(desktop, 1, &mut files);
        }
        walk(&safety::quick_launch(self.env), 5, &mut files);

        let steam = self.id.app.key.leaf().strip_prefix("Steam App ").map(str::to_string);
        for file in files {
            let ext = file.extension().unwrap_or_default().to_string_lossy().to_lowercase();
            let hit = match ext.as_str() {
                "lnk" => {
                    let text = reader.read(&file).unwrap_or_default();
                    let code = self.id.app.msi_code.as_ref();
                    let msi = code.is_some_and(|c| {
                        text.to_lowercase().contains(&c.to_lowercase())
                    });
                    if msi { Some(true) } else { self.points_in(&text) }
                }
                "url" => steam.as_ref().and_then(|id| {
                    let text = std::fs::read_to_string(&file).unwrap_or_default();
                    let want = format!("url=steam://rungameid/{id}");
                    text.lines().any(|l| l.trim().eq_ignore_ascii_case(&want)).then_some(true)
                }),
                _ => None,
            };
            if let Some(sure) = hit {
                self.add(Target::Path(file), Group::Shortcuts, sure, "Opens the app");
            }
        }
    }

    /// Flags values whose name or data points into the app's folder.
    fn values(&mut self, key: RegPath, group: Group, by_name: bool, why: &str) {
        for (name, data) in self.env.string_values(&key) {
            if let Some(sure) = self.points_in(if by_name { &name } else { &data }) {
                self.add(Target::Value { key: key.clone(), name }, group, sure, why);
            }
        }
    }

    fn registered_places(&mut self) {
        use Group::*;
        use Hive::*;
        for (hive, base) in
            [(User, "Software"), (Machine, "SOFTWARE"), (Machine, r"SOFTWARE\WOW6432Node")]
        {
            let paths =
                RegPath::new(hive, format!(r"{base}\Microsoft\Windows\CurrentVersion\App Paths"));
            for name in self.env.subkeys(&paths) {
                let key = paths.join(&name);
                let data = self.env.read_string(&key, "").unwrap_or_default();
                if let Some(sure) = self.points_in(&data) {
                    self.add(Target::Key(key), Registry, sure, "Lets Windows find the program by name");
                }
            }
        }
        for hive in [User, Machine] {
            let compat = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags";
            for sub in ["Layers", r"Compatibility Assistant\Store"] {
                let key = RegPath::new(hive, format!("{compat}\\{sub}"));
                self.values(key, Registry, true, "Compatibility record for the program");
            }
        }
        let cache = RegPath::new(User, MUI_CACHE);
        self.values(cache, Registry, true, "Cached name of the program");
        let firewall = RegPath::new(Machine, FIREWALL_RULES);
        self.values(firewall, System, false, "Firewall rule for the program");
    }

    fn classes(&mut self) {
        let mut com = Vec::new();
        let mut progids = Vec::new();
        let roots = [(Hive::User, r"Software\Classes"), (Hive::Machine, r"SOFTWARE\Classes")];

        for (hive, path) in roots {
            let root = RegPath::new(hive, path);
            for clsids in [root.join("CLSID"), root.join(r"WOW6432Node\CLSID")] {
                let Ok(parent) = self.env.open(&clsids) else { continue };
                for guid in parent.enum_keys().flatten() {
                    let hit = ["InprocServer32", "LocalServer32"].iter().find_map(|server| {
                        let key = parent.open_subkey(format!("{guid}\\{server}")).ok()?;
                        self.points_in(&key.get_value::<String, _>("").ok()?)
                    });
                    if let Some(sure) = hit {
                        com.push(guid.to_lowercase());
                        let why = "Component loaded from the app's folder";
                        self.add(Target::Key(clsids.join(&guid)), Group::Registry, sure, why);
                    }
                }
            }
        }

        for (hive, path) in roots {
            let root = RegPath::new(hive, path);
            let applications = root.join("Applications");
            let mut hosts: Vec<RegPath> = vec![applications];
            hosts.push(root.clone());
            for host in hosts {
                let Ok(parent) = self.env.open(&host) else { continue };
                for name in parent.enum_keys().flatten() {
                    if name.starts_with('.') {
                        continue;
                    }
                    let Ok(shell) = parent.open_subkey(format!("{name}\\shell")) else { continue };
                    let hit = shell.enum_keys().flatten().find_map(|verb| {
                        let command = shell.open_subkey(format!("{verb}\\command")).ok()?;
                        self.points_in(&command.get_value::<String, _>("").ok()?)
                    });
                    let Some(sure) = hit else { continue };
                    // Shared types can have one verb from this app; handled below.
                    if safety::check_key(&host.join(&name)).is_ok() {
                        progids.push(name.to_lowercase());
                        let why = "File type or link that opens with the app";
                        self.add(Target::Key(host.join(&name)), Group::Registry, sure, why);
                    }
                }
            }
            for host in SHELL_HOSTS {
                let verbs = root.join(host).join("shell");
                for verb in self.env.subkeys(&verbs) {
                    let key = verbs.join(&verb);
                    let command = self.env.read_string(&key.join("command"), "").unwrap_or_default();
                    if let Some(sure) = self.points_in(&command) {
                        self.add(Target::Key(key), Group::Registry, sure, "Right-click menu entry");
                    }
                }
                let handlers = root.join(host).join(r"shellex\ContextMenuHandlers");
                for name in self.env.subkeys(&handlers) {
                    let key = handlers.join(&name);
                    let guid = self.env.read_string(&key, "").unwrap_or_default().to_lowercase();
                    if com.contains(&guid) || com.contains(&name.to_lowercase()) {
                        self.add(Target::Key(key), Group::Registry, true, "Right-click menu entry");
                    }
                }
            }
        }

        // "Open with" lists naming a file type found above.
        if progids.is_empty() {
            return;
        }
        for (hive, path) in roots {
            let root = RegPath::new(hive, path);
            for ext in self.env.subkeys(&root).into_iter().filter(|n| n.starts_with('.')) {
                let key = root.join(&ext).join("OpenWithProgids");
                for (name, _) in self.env.string_values(&key) {
                    if progids.contains(&name.to_lowercase()) {
                        let target = Target::Value { key: key.clone(), name };
                        self.add(target, Group::Registry, true, "\"Open with\" suggestion for the app");
                    }
                }
            }
        }
    }

    fn startup(&mut self) {
        let cv = r"Microsoft\Windows\CurrentVersion";
        for (hive, base, approved) in [
            (Hive::User, "Software", "Run"),
            (Hive::Machine, "SOFTWARE", "Run"),
            (Hive::Machine, r"SOFTWARE\WOW6432Node", "Run32"),
        ] {
            for run in ["Run", "RunOnce"] {
                let key = RegPath::new(hive, format!("{base}\\{cv}\\{run}"));
                self.values(key, Group::Background, false, "Starts the app when you sign in");
            }
            // Windows keeps the on/off switch for each startup entry separately.
            let run = RegPath::new(hive, format!("{base}\\{cv}\\Run"));
            let flags =
                RegPath::new(hive, format!(r"Software\{cv}\Explorer\StartupApproved\{approved}"));
            for (name, _) in self.env.string_values(&flags) {
                let entry = Target::Value { key: run.clone(), name: name.clone() };
                if self.items.iter().any(|i| i.sure && i.target == entry) {
                    let target = Target::Value { key: flags.clone(), name };
                    self.add(target, Group::Background, true, "On/off switch for that startup entry");
                }
            }
        }

        let registered = [Hive::User, Hive::Machine]
            .map(|hive| RegPath::new(hive, r"SOFTWARE\RegisteredApplications"));
        for key in registered {
            for (name, data) in self.env.string_values(&key) {
                let capabilities = Target::Key(RegPath::new(key.hive, data));
                if self.items.iter().any(|i| i.sure && i.target.contains(&capabilities)) {
                    let target = Target::Value { key: key.clone(), name };
                    self.add(target, Group::Registry, true, "Offers the app as a default program");
                }
            }
        }
    }

    fn services(&mut self) {
        let root = RegPath::new(Hive::Machine, SERVICES);
        for name in self.env.subkeys(&root) {
            let image = self.env.read_string(&root.join(&name), "ImagePath").unwrap_or_default();
            if let Some(sure) = self.points_in(&image) {
                self.add(Target::Service(name), Group::Background, sure, "Service run from the app's folder");
            }
        }
    }

    fn tasks(&mut self) {
        let root = self.env.dirs.tasks.clone();
        let mut files = Vec::new();
        for entry in std::fs::read_dir(&root).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_file() {
                files.push(path);
            } else if !entry.file_name().eq_ignore_ascii_case("Microsoft") {
                walk(&path, 5, &mut files);
            }
        }
        for file in files {
            let Some(xml) = std::fs::read(&file).ok().map(|b| decode_text(&b)) else { continue };
            let runs = ["Command", "Arguments"].iter().flat_map(|tag| tag_texts(&xml, tag));
            let hit = runs.into_iter().find_map(|text| self.points_in(&text));
            if let (Some(sure), Ok(rel)) = (hit, file.strip_prefix(&root)) {
                let target = Target::Task(format!("\\{}", rel.display()));
                self.add(target, Group::Background, sure, "Scheduled to run the app");
            }
        }
    }

    fn path_variable(&mut self) {
        for hive in [Hive::User, Hive::Machine] {
            let path = self.env.read_string(&Env::path_variable_key(hive), "Path").unwrap_or_default();
            for entry in path.split(';').filter(|e| !e.trim().is_empty()) {
                if let Some(sure) = self.points_in(entry) {
                    let target = Target::PathEntry { hive, entry: entry.to_string() };
                    self.add(target, Group::System, sure, "Search path into the app's folder");
                }
            }
        }
    }

    fn finish(mut self) -> ScanResult {
        // A sure folder or key already covers what is inside it.
        let sure: Vec<Target> =
            self.items.iter().filter(|i| i.sure).map(|i| i.target.clone()).collect();
        self.items.retain(|i| !sure.iter().any(|s| *s != i.target && s.contains(&i.target)));
        for item in &mut self.items {
            if let Target::Path(p) = &item.target {
                item.size = size_of_tree(p);
            }
        }
        self.items.sort_by_cached_key(|i| (i.group, i.target.label().to_lowercase()));
        ScanResult { items: self.items, kept: self.kept }
    }
}

pub(crate) fn subfolders(p: &Path) -> Vec<String> {
    std::fs::read_dir(p)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

/// Files below `dir`, not following links.
pub(crate) fn walk(dir: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_file() {
            out.push(entry.path());
        } else if kind.is_dir() && depth > 1 {
            walk(&entry.path(), depth - 1, out);
        }
    }
}

pub fn size_of_tree(p: &Path) -> u64 {
    tree_facts(p).0
}

/// Total size, and when anything in there last changed.
pub fn tree_facts(p: &Path) -> (u64, SystemTime) {
    let mut newest = SystemTime::UNIX_EPOCH;
    let Ok(meta) = std::fs::symlink_metadata(p) else { return (0, newest) };
    if !meta.is_dir() || sys::is_reparse_point(&meta) {
        let size = if meta.is_file() { meta.len() } else { 0 };
        return (size, meta.modified().unwrap_or(newest));
    }
    let mut total = 0;
    let mut stack = vec![p.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            // On Windows this comes from the listing itself and does not follow links.
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_file() {
                total += meta.len();
                newest = newest.max(meta.modified().unwrap_or(newest));
            } else if meta.is_dir() && !sys::is_reparse_point(&meta) {
                stack.push(entry.path());
            }
        }
    }
    if newest == SystemTime::UNIX_EPOCH {
        newest = meta.modified().unwrap_or(newest);
    }
    (total, newest)
}

/// Task files are UTF-16 with a byte order mark, occasionally UTF-8.
fn decode_text(bytes: &[u8]) -> String {
    match bytes {
        [0xFF, 0xFE, rest @ ..] => {
            let units: Vec<u16> =
                rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

fn tag_texts(xml: &str, tag: &str) -> Vec<String> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    xml.split(&open)
        .skip(1)
        .filter_map(|rest| rest.split_once(&close))
        .map(|(text, _)| {
            text.replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_names_lose_versions_but_keep_sequel_numbers() {
        let name = |n, v| squash(&product_name(n, v));
        assert_eq!(name("7-Zip 26.06 (x64)", "26.06"), "7zip");
        assert_eq!(name("Euro Truck Simulator 2", ""), "eurotrucksimulator2");
        assert_eq!(name("Revo Uninstaller 2.7.0", "2.7.0"), "revouninstaller");
        assert_eq!(name("7 Days to Die", ""), "7daystodie");
        assert_eq!(name("Foo version 12", "12"), "foo");
        assert_eq!(name("Mozilla Firefox (x64 en-US)", "140.0"), "mozillafirefox");
    }

    #[test]
    fn vendor_names_lose_legal_suffixes() {
        assert_eq!(vendor_name("VS Revo Group, Ltd."), "vsrevogroup");
        assert_eq!(vendor_name("ShareX Team"), "sharex");
        assert_eq!(vendor_name("Microsoft Corporation"), "microsoft");
        assert_eq!(vendor_name("The Git Development Community"), "git");
        assert_eq!(vendor_name("Team"), "team");
        assert_eq!(vendor_name(""), "");
    }
}
