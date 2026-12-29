//! Finds what earlier apps left behind, whoever installed them: registry
//! entries whose program is gone, and AppData folders without an app.
//!
//! An entry is certain when the file it names is missing from a built-in
//! drive. Settings keys that merely match no installed app are guesses and
//! stay unticked.

use crate::env::Env;
use crate::model::*;
use crate::safety::{self, FIREWALL_RULES, MUI_CACHE, SERVICES, SHELL_HOSTS};
use crate::scan::{ScanResult, full_name, squash, subfolders, tree_facts, vendor_name, walk};
use crate::{inventory, sys};
use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use winreg::RegKey;

const CLASS_ROOTS: [(Hive, &str); 2] =
    [(Hive::User, r"Software\Classes"), (Hive::Machine, r"SOFTWARE\Classes")];
const SOFTWARE_ROOTS: [(Hive, &str); 3] =
    [(Hive::User, "Software"), (Hive::Machine, "SOFTWARE"), (Hive::Machine, r"SOFTWARE\WOW6432Node")];
const CV: &str = r"Microsoft\Windows\CurrentVersion";

enum Place {
    Gone(PathBuf),
    /// Exists, belongs to Windows, or cannot be judged. Never a leftover.
    Fine,
}

struct Search<'a> {
    env: &'a Env,
    items: Vec<Leftover>,
}

/// AppData folders that Windows or its frameworks made.
const APPDATA_WINDOWS: &[&str] = &[
    "applicationdata", "assemblydl", "cache", "comms", "connecteddevicesplatform", "crashdumps",
    "d3dscache", "dbg", "diagnostics", "digitalentitlements", "elevateddiagnostics", "fonts", "grouppolicy", "history",
    "identities", "inetcache", "isolatedstorage", "mediacenterprograms", "microsoft",
    "microsoftcorporation", "microsoftedge", "onedrive", "packages", "peerdistrepub",
    "placeholdertilelogofolder", "programs", "publishers", "speech", "temp",
    "temporaryinternetfiles", "toastnotificationmanagercompat", "virtualstore",
];

/// Something written to this recently is in use, whatever its name.
const RECENT: Duration = Duration::from_secs(30 * 86_400);

/// AppData folders no installed app seems to own. All of these are guesses.
pub fn scan_appdata(env: &Env, step: &dyn Fn(&'static str)) -> ScanResult {
    let mut s = Search { env, items: Vec::new() };
    let mut kept = Vec::new();
    step("Reading the list of installed apps");
    let apps = inventory::list(env);
    let mut known = s.known_names(&apps);
    for app in &apps {
        known.insert(squash(app.key.leaf().trim_end_matches("_is1")));
        known.extend(app.install_dir.iter().flat_map(|d| programs_in(d)));
    }
    known.retain(|k| k.chars().count() >= 3);
    step("Checking what is still in use");
    let used = s.used_paths();
    let recent = SystemTime::now() - RECENT;

    let d = &env.dirs;
    for root in [&d.local, &d.roaming, &d.local_low, &d.local.join("Programs")] {
        step("Measuring AppData folders");
        for name in subfolders(root) {
            let path = root.join(&name);
            let n = squash(&name);
            if APPDATA_WINDOWS.contains(&n.as_str())
                || safety::check_path(env, &path).is_err()
                || matches_known(&known, &n)
            {
                continue;
            }
            let label = path.display().to_string();
            let own = norm_path(&path);
            if used.iter().any(|u| within_str(u, &own)) {
                kept.push((label, "A shortcut, startup entry, PATH or running program uses it".into()));
                continue;
            }
            let (size, changed) = tree_facts(&path);
            if changed > recent {
                kept.push((label, format!("Changed on {}, so something still uses it", sys::date(changed))));
                continue;
            }
            let what = if size == 0 { "Empty".into() } else { format!("Last changed {}", sys::date(changed)) };
            s.add(Target::Path(path), Group::Files, false, what);
            if let Some(item) = s.items.last_mut() {
                item.size = size;
            }
        }
    }
    s.items.sort_by_key(|i| std::cmp::Reverse(i.size));
    ScanResult { items: s.items, kept }
}

/// Names of the programs directly in an app's folder.
fn programs_in(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")))
        .filter_map(|p| p.file_stem().map(|s| squash(&s.to_string_lossy())))
        .collect()
}

/// Generous on purpose: a loose match means "leave it alone".
fn matches_known(known: &HashSet<String>, name: &str) -> bool {
    name.chars().count() < 3
        || known.iter().any(|k| {
            k == name
                || (k.len().min(name.len()) >= 4 && (k.contains(name) || name.contains(k.as_str())))
        })
}

/// Registry entries that point nowhere.
pub fn scan(env: &Env, step: &dyn Fn(&'static str)) -> ScanResult {
    let mut s = Search { env, items: Vec::new() };
    step("Reading the list of installed apps");
    let apps = inventory::list(env);
    s.listed(&apps);
    step("Checking startup entries and services");
    s.startup();
    s.services();
    step("Checking file types, components and menus");
    s.classes();
    s.registered();
    step("Checking firewall rules and old records");
    s.firewall();
    s.history();
    step("Looking for settings of apps that are gone");
    s.settings(&apps);
    s.items.sort_by_cached_key(|i| (i.group, i.target.label().to_lowercase()));
    ScanResult { items: s.items, kept: Vec::new() }
}

impl Search<'_> {
    fn add(&mut self, target: Target, group: Group, sure: bool, reason: impl Into<String>) {
        if safety::check(self.env, &target).is_ok() {
            self.items.push(Leftover { target, group, reason: reason.into(), sure, size: 0 });
        }
    }

    fn expand(&self, text: &str) -> Option<String> {
        if text.contains('%') && self.env.is_other_user() {
            return None;
        }
        Some(sys::expand(text))
    }

    fn judge(&self, path: &Path) -> Place {
        let text = path.to_string_lossy();
        let b = text.as_bytes();
        let local = b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
        if !local || text[2..].contains(['%', '*', '?', '"', ':']) {
            return Place::Fine;
        }
        if safety::windows_place(self.env, &norm_path(path)) || !sys::on_fixed_drive(path) {
            return Place::Fine;
        }
        // Only a definite "not found" counts. "Access denied" does not.
        let missing =
            |p: &Path| p.symlink_metadata().is_err_and(|e| e.kind() == ErrorKind::NotFound);
        if missing(path) && missing(Path::new(&format!("{text}.exe"))) {
            Place::Gone(path.to_path_buf())
        } else {
            Place::Fine
        }
    }

    /// Judges text that is nothing but a path.
    fn path(&self, text: &str) -> Place {
        match self.expand(text.trim().trim_matches('"')) {
            Some(t) => self.judge(Path::new(&t.replace('/', "\\"))),
            None => Place::Fine,
        }
    }

    /// Judges the program at the start of a command line.
    fn command(&self, text: &str) -> Place {
        let Some(text) = self.expand(text.trim()) else { return Place::Fine };
        match program_in(&text) {
            Some(p) => self.judge(&p),
            None => Place::Fine,
        }
    }

    /// The missing program, if every one of these is missing.
    fn all_gone(&self, commands: &[String]) -> Option<PathBuf> {
        let mut gone = None;
        for c in commands {
            match self.command(c) {
                Place::Gone(p) => gone = Some(p),
                Place::Fine => return None,
            }
        }
        gone
    }

    fn listed(&mut self, apps: &[App]) {
        for app in apps {
            let folder = app.install_dir.as_ref().filter(|_| app.dir_declared);
            let folder_gone = folder.map(|d| matches!(self.judge(d), Place::Gone(_)));
            if let Some(code) = &app.msi_code {
                if !self.known_to_installer(code) && folder_gone != Some(false) {
                    let why = format!("{}: Windows Installer no longer knows it", app.name);
                    self.add(Target::Key(app.key.clone()), Group::Listed, true, why);
                }
                continue;
            }
            let uninstaller_gone =
                !app.uninstall.is_empty() && matches!(self.command(&app.uninstall), Place::Gone(_));
            match (uninstaller_gone, folder_gone) {
                (true, Some(true)) => {
                    let why = format!("{}: its folder and uninstaller are gone", app.name);
                    self.add(Target::Key(app.key.clone()), Group::Listed, true, why);
                }
                // The app itself may still be there.
                (true, None) => {
                    let why = format!("{}: its uninstaller is gone", app.name);
                    self.add(Target::Key(app.key.clone()), Group::Listed, false, why);
                }
                _ => {}
            }
        }
    }

    fn known_to_installer(&self, code: &str) -> bool {
        let Some(packed) = inventory::pack_guid(code) else { return true };
        let users = RegPath::new(
            Hive::Machine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData",
        );
        let sids = self.env.subkeys(&users);
        // Without that list there is nothing to compare with.
        sids.is_empty()
            || sids.iter().any(|s| {
                self.env.exists(&users.join(s).join("Products").join(&packed))
            })
    }

    fn startup(&mut self) {
        for (hive, base) in SOFTWARE_ROOTS {
            for run in ["Run", "RunOnce"] {
                let key = RegPath::new(hive, format!("{base}\\{CV}\\{run}"));
                for (name, data) in self.env.string_values(&key) {
                    if let Place::Gone(p) = self.command(&data) {
                        let target = Target::Value { key: key.clone(), name };
                        self.add(target, Group::Background, true, missing(&p));
                    }
                }
            }
        }
        for (hive, base, list) in [
            (Hive::User, "Software", "Run"),
            (Hive::Machine, "SOFTWARE", "Run"),
            (Hive::Machine, r"SOFTWARE\WOW6432Node", "Run32"),
        ] {
            let run = RegPath::new(hive, format!("{base}\\{CV}\\Run"));
            let entries: Vec<String> =
                self.env.string_values(&run).into_iter().map(|(n, _)| n.to_lowercase()).collect();
            let key = RegPath::new(hive, format!(r"Software\{CV}\Explorer\StartupApproved\{list}"));
            for (name, _) in self.env.string_values(&key) {
                if !name.is_empty() && !entries.contains(&name.to_lowercase()) {
                    let target = Target::Value { key: key.clone(), name };
                    let why = "On/off switch for a startup entry that no longer exists";
                    self.add(target, Group::Background, true, why);
                }
            }
        }
    }

    fn services(&mut self) {
        let root = RegPath::new(Hive::Machine, SERVICES);
        for name in self.env.subkeys(&root) {
            let image = self.env.read_string(&root.join(&name), "ImagePath").unwrap_or_default();
            if let Place::Gone(p) = self.command(&image) {
                self.add(Target::Service(name), Group::Background, false, missing(&p));
            }
        }
    }

    fn classes(&mut self) {
        let mut components = HashSet::new();
        for (hive, path) in CLASS_ROOTS {
            let root = RegPath::new(hive, path);
            for clsids in [root.join("CLSID"), root.join(r"WOW6432Node\CLSID")] {
                let Ok(parent) = self.env.open(&clsids) else { continue };
                for guid in parent.enum_keys().flatten() {
                    let servers: Vec<String> = ["InprocServer32", "LocalServer32"]
                        .iter()
                        .filter_map(|s| parent.open_subkey(format!("{guid}\\{s}")).ok())
                        .map(|k| k.get_value("").unwrap_or_default())
                        .collect();
                    if let Some(p) = self.all_gone(&servers) {
                        components.insert(guid.to_lowercase());
                        self.add(Target::Key(clsids.join(&guid)), Group::Types, true, missing(&p));
                    }
                }
            }
        }

        let mut types = HashSet::new();
        for (hive, path) in CLASS_ROOTS {
            let root = RegPath::new(hive, path);
            for host in [root.join("Applications"), root.clone()] {
                let Ok(parent) = self.env.open(&host) else { continue };
                for name in parent.enum_keys().flatten().filter(|n| !n.starts_with('.')) {
                    let Ok(shell) = parent.open_subkey(format!("{name}\\shell")) else { continue };
                    if let Some(p) = self.all_gone(&commands(&shell)) {
                        types.insert(name.to_lowercase());
                        self.add(Target::Key(host.join(&name)), Group::Types, true, missing(&p));
                    }
                }
            }
            for host in SHELL_HOSTS {
                let verbs = root.join(host).join("shell");
                for verb in self.env.subkeys(&verbs) {
                    let key = verbs.join(&verb);
                    let command = self.env.read_string(&key.join("command"), "").unwrap_or_default();
                    if let Place::Gone(p) = self.command(&command) {
                        self.add(Target::Key(key), Group::Menus, true, missing(&p));
                    }
                }
                let handlers = root.join(host).join(r"shellex\ContextMenuHandlers");
                for name in self.env.subkeys(&handlers) {
                    let key = handlers.join(&name);
                    let guid = self.env.read_string(&key, "").unwrap_or_default().to_lowercase();
                    if components.contains(&guid) || components.contains(&name.to_lowercase()) {
                        let why = "Uses a component whose file is gone";
                        self.add(Target::Key(key), Group::Menus, true, why);
                    }
                }
            }
        }

        for (hive, path) in CLASS_ROOTS {
            let root = RegPath::new(hive, path);
            for ext in self.env.subkeys(&root).into_iter().filter(|n| n.starts_with('.')) {
                let key = root.join(&ext).join("OpenWithProgids");
                for (name, _) in self.env.string_values(&key) {
                    if types.contains(&name.to_lowercase()) {
                        let target = Target::Value { key: key.clone(), name };
                        let why = "\"Open with\" suggestion for a program that is gone";
                        self.add(target, Group::Types, true, why);
                    }
                }
            }
        }
    }

    fn registered(&mut self) {
        for (hive, base) in SOFTWARE_ROOTS {
            let paths = RegPath::new(hive, format!("{base}\\{CV}\\App Paths"));
            for name in self.env.subkeys(&paths) {
                let key = paths.join(&name);
                let data = self.env.read_string(&key, "").unwrap_or_default();
                if let Place::Gone(p) = self.path(&data) {
                    self.add(Target::Key(key), Group::Types, true, missing(&p));
                }
            }
        }
        for hive in [Hive::User, Hive::Machine] {
            let key = RegPath::new(hive, r"SOFTWARE\RegisteredApplications");
            for (name, data) in self.env.string_values(&key) {
                // Windows keeps its own books on Store apps.
                if name.starts_with("AppX") {
                    continue;
                }
                let there = [Hive::User, Hive::Machine]
                    .iter()
                    .any(|h| self.env.exists(&RegPath::new(*h, data.trim_matches('\\'))));
                if !data.is_empty() && !there {
                    let target = Target::Value { key: key.clone(), name };
                    let why = "Offers a default program whose description is gone";
                    self.add(target, Group::Types, true, why);
                }
            }
        }
    }

    fn firewall(&mut self) {
        let key = RegPath::new(Hive::Machine, FIREWALL_RULES);
        for (name, rule) in self.env.string_values(&key) {
            let Some(app) = rule.split('|').find_map(|f| f.strip_prefix("App=")) else { continue };
            if let Place::Gone(p) = self.path(app) {
                let target = Target::Value { key: key.clone(), name };
                self.add(target, Group::Firewall, true, missing(&p));
            }
        }
    }

    fn history(&mut self) {
        let compat = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags";
        let mut keys = vec![RegPath::new(Hive::User, MUI_CACHE)];
        for hive in [Hive::User, Hive::Machine] {
            for sub in ["Layers", r"Compatibility Assistant\Store"] {
                keys.push(RegPath::new(hive, format!("{compat}\\{sub}")));
            }
        }
        for key in keys {
            for (name, _) in self.env.string_values(&key) {
                let path = name
                    .strip_suffix(".FriendlyAppName")
                    .or_else(|| name.strip_suffix(".ApplicationCompany"))
                    .unwrap_or(&name);
                if let Place::Gone(_) = self.path(path) {
                    let target = Target::Value { key: key.clone(), name };
                    let why = "Record of a program that is gone";
                    self.add(target, Group::History, true, why);
                }
            }
        }
    }

    /// `Software\Vendor` and `Software\Vendor\App` keys nobody seems to need.
    fn settings(&mut self, apps: &[App]) {
        let known = self.known_names(apps);
        let in_use = |name: &str| matches_known(&known, &squash(name));
        for (hive, base) in SOFTWARE_ROOTS {
            let root = RegPath::new(hive, base);
            for vendor in self.env.subkeys(&root) {
                let key = root.join(&vendor);
                if safety::is_closed_software(&vendor) {
                    continue;
                }
                if in_use(&vendor) {
                    // The publisher is still around, but this product may not be.
                    for product in self.env.subkeys(&key).into_iter().filter(|p| !in_use(p)) {
                        let key = key.join(&product);
                        if let Some(Some(p)) = self.paths_below(&key) {
                            self.add(Target::Key(key), Group::Settings, false, missing(&p));
                        }
                    }
                    continue;
                }
                match self.paths_below(&key) {
                    Some(Some(p)) => {
                        self.add(Target::Key(key), Group::Settings, false, missing(&p))
                    }
                    Some(None) => {
                        let why = "No installed app goes by this name";
                        self.add(Target::Key(key), Group::Settings, false, why);
                    }
                    None => {}
                }
            }
        }
    }

    /// Everything Windows would start from, normalised.
    fn used_paths(&self) -> Vec<String> {
        let mut commands = Vec::new();
        for (hive, base) in SOFTWARE_ROOTS {
            let run = RegPath::new(hive, format!("{base}\\{CV}\\Run"));
            commands.extend(self.env.string_values(&run).into_iter().map(|(_, data)| data));
        }
        let services = RegPath::new(Hive::Machine, SERVICES);
        for name in self.env.subkeys(&services) {
            commands.extend(self.env.read_string(&services.join(&name), "ImagePath"));
        }
        let d = &self.env.dirs;
        let mut files = Vec::new();
        d.start_menus.iter().for_each(|m| walk(m, 5, &mut files));
        d.desktops.iter().for_each(|m| walk(m, 1, &mut files));
        walk(&safety::quick_launch(self.env), 5, &mut files);
        if let Some(reader) = sys::LinkReader::new() {
            commands.extend(files.iter().filter_map(|f| reader.read(f)));
        }
        let mut paths: Vec<PathBuf> =
            commands.iter().filter_map(|c| program_in(&self.expand(c.trim())?)).collect();
        for hive in [Hive::User, Hive::Machine] {
            let list = self.env.read_string(&Env::path_variable_key(hive), "Path").unwrap_or_default();
            paths.extend(list.split(';').filter_map(|e| self.expand(e.trim())).map(PathBuf::from));
        }
        paths.extend(sys::processes().into_iter().map(|p| p.path));
        paths.iter().map(|p| norm_path(p)).filter(|p| !p.is_empty()).collect()
    }

    fn known_names(&self, apps: &[App]) -> HashSet<String> {
        let mut known = HashSet::new();
        for a in apps {
            known.extend([full_name(a), vendor_name(&a.publisher), squash(&a.publisher)]);
            let dir = a.install_dir.iter().flat_map(|d| d.iter().rev().take(2));
            known.extend(dir.map(|n| squash(&n.to_string_lossy())));
        }
        let d = &self.env.dirs;
        for root in &d.program_files {
            for name in subfolders(root) {
                known.extend(subfolders(&root.join(&name)).iter().map(|n| squash(n)));
                known.insert(squash(&name));
            }
        }
        for root in [d.local.join("Programs"), d.local.join("Packages")] {
            known.extend(subfolders(&root).iter().map(|n| squash(n)));
        }
        // Too common to say anything about who owns a key.
        let vague = ["", "bin", "app", "common", "commonfiles", "programs", "programfiles", "local",
            "programfilesx86", "data", "lib", "share", "resources", "plugins", "games", "application"];
        known.retain(|k| k.chars().count() >= 3 && !vague.contains(&k.as_str()));
        known
    }

    /// `None` if anything the key names still exists. Otherwise the last
    /// missing file it names, if it names any.
    fn paths_below(&self, key: &RegPath) -> Option<Option<PathBuf>> {
        let mut gone = None;
        let mut left = 400;
        let mut stack = vec![(self.env.open(key).ok()?, 0)];
        while let Some((k, depth)) = stack.pop() {
            for (name, _) in k.enum_values().flatten() {
                left -= 1;
                if left == 0 {
                    return None; // Too much to judge.
                }
                let Ok(text) = k.get_value::<String, _>(&name) else { continue };
                let Some(text) = self.expand(text.trim()) else { return None };
                let path = PathBuf::from(text.trim_matches('"').replace('/', "\\"));
                if !path.is_absolute() {
                    continue;
                }
                match self.judge(&path) {
                    Place::Gone(p) => gone = Some(p),
                    Place::Fine if path.exists() => return None,
                    Place::Fine => {}
                }
            }
            if depth < 3 {
                for name in k.enum_keys().flatten() {
                    // A part we may not read could say anything.
                    stack.push((k.open_subkey(name).ok()?, depth + 1));
                }
            }
        }
        Some(gone)
    }
}

fn missing(p: &Path) -> String {
    format!("{} is gone", p.display())
}

fn commands(shell: &RegKey) -> Vec<String> {
    shell
        .enum_keys()
        .flatten()
        .filter_map(|verb| shell.open_subkey(format!("{verb}\\command")).ok())
        .map(|k| k.get_value("").unwrap_or_default())
        .collect()
}

/// The program of a command line, which may be unquoted and contain spaces.
fn program_in(text: &str) -> Option<PathBuf> {
    let text = text.strip_prefix(r"\??\").unwrap_or(text).replace('/', "\\");
    if let Some(rest) = text.strip_prefix('"') {
        return rest.split('"').next().map(PathBuf::from);
    }
    let cuts = text.match_indices(' ').map(|(i, _)| i).chain([text.len()]);
    if let Some(cut) = cuts.into_iter().find(|&c| Path::new(&text[..c]).is_file()) {
        return Some(PathBuf::from(&text[..cut]));
    }
    let lower = text.to_ascii_lowercase();
    [".exe", ".dll", ".ocx", ".bat", ".cmd", ".scr", ".ax"]
        .iter()
        .flat_map(|ext| lower.match_indices(ext).map(|(i, e)| i + e.len()))
        .filter(|&end| lower[end..].chars().next().is_none_or(|c| " ,\"".contains(c)))
        .min()
        .and_then(|end| text.get(..end).map(PathBuf::from))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_program_of_a_command() {
        let p = |s| program_in(s).map(|p| p.display().to_string());
        assert_eq!(p(r#""C:\A b\x.exe" "%1""#).as_deref(), Some(r"C:\A b\x.exe"));
        assert_eq!(p(r"C:\A b\x.exe %1").as_deref(), Some(r"C:\A b\x.exe"));
        assert_eq!(p(r"C:\A b\x.exedir\y.dll,Run").as_deref(), Some(r"C:\A b\x.exedir\y.dll"));
        assert_eq!(p("{DelegateExecute}"), None);
    }
}
