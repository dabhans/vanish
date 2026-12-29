//! Removes leftovers by moving them into a backup, and puts them back.
//!
//! The backup's record is written *before* each item is touched, so a crash or
//! power cut never leaves something missing without a trace. The backup can be
//! skipped, in which case removal is final.

use crate::env::Env;
use crate::model::*;
use crate::{safety, sys};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use winreg::RegValue;
use winreg::enums::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Value {
    name: String,
    kind: u32,
    /// Hex, so the record stays readable and compact enough.
    data: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct KeyDump {
    values: Vec<Value>,
    keys: Vec<(String, KeyDump)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Saved {
    /// A file, folder or task definition, moved or copied here.
    File(PathBuf),
    Key(KeyDump),
    Value(Value),
    /// The target itself says everything needed.
    Nothing,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    /// Work began; if this is what we find on disk, Vanish was interrupted.
    Started,
    Removed,
    /// Backed up, but in use. Windows deletes it at the next restart.
    AtRestart,
    /// Untouched, or put back as it was.
    Failed(String),
    /// Partly removed and could not be put back. The backup is still needed.
    Partial(String),
    Restored,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub target: Target,
    pub saved: Saved,
    pub state: State,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Backup {
    pub id: String,
    pub app: String,
    pub created: String,
    pub size: u64,
    /// False when the user chose to delete without a way back. Such a record
    /// only exists in memory, to report what happened.
    #[serde(default = "yes")]
    pub kept: bool,
    pub entries: Vec<Entry>,
}

fn yes() -> bool {
    true
}

impl Backup {
    pub fn removed(&self) -> usize {
        self.entries.iter().filter(|e| matches!(e.state, State::Removed | State::AtRestart)).count()
    }

    pub fn failures(&self) -> impl Iterator<Item = (String, &str)> {
        self.entries.iter().filter_map(|e| match &e.state {
            State::Failed(why) | State::Partial(why) => Some((e.target.label(), why.as_str())),
            _ => None,
        })
    }

    pub fn needs_restart(&self) -> bool {
        self.entries.iter().any(|e| e.state == State::AtRestart)
    }

    fn restorable(&self) -> bool {
        self.kept && self.entries.iter().any(|e| can_restore(e))
    }

    fn save(&self, env: &Env) -> io::Result<()> {
        if !self.kept {
            return Ok(());
        }
        let dir = env.dirs.vault.join(&self.id);
        std::fs::create_dir_all(&dir)?;
        let tmp = dir.join("backup.tmp");
        std::fs::write(&tmp, serde_json::to_vec(self)?)?;
        std::fs::rename(tmp, dir.join("backup.json"))
    }
}

fn can_restore(e: &Entry) -> bool {
    match e.state {
        State::Removed | State::AtRestart | State::Partial(_) => true,
        State::Started => match &e.saved {
            Saved::File(p) => p.symlink_metadata().is_ok(),
            _ => true,
        },
        State::Failed(_) | State::Restored => false,
    }
}

// ---- removing -------------------------------------------------------------

/// Programs running from the selected folders. They have to close first.
pub fn running_programs(targets: &[Target]) -> Vec<sys::Process> {
    let me = std::process::id();
    sys::processes()
        .into_iter()
        .filter(|p| p.pid != me)
        .filter(|p| targets.iter().any(|t| t.contains(&Target::Path(p.path.clone()))))
        .collect()
}

fn order(t: &Target) -> u8 {
    match t {
        Target::Task(_) => 0,
        Target::Service(_) => 1,
        Target::Value { .. } | Target::PathEntry { .. } => 2,
        Target::Key(_) => 3,
        Target::Path(_) => 4,
    }
}

/// With `keep` everything goes into a backup; without, it is deleted for good.
pub fn remove(
    env: &Env,
    app: &str,
    selected: &[Leftover],
    keep: bool,
    step: &dyn Fn(usize, usize),
) -> io::Result<Backup> {
    if keep {
        prepare_vault(env)?;
    }
    let mut items: Vec<&Leftover> = selected
        .iter()
        .filter(|i| !selected.iter().any(|o| o.target != i.target && o.target.contains(&i.target)))
        .collect();
    items.sort_by_key(|i| order(&i.target));

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let mut backup = Backup {
        id: format!("{stamp}"),
        app: app.to_string(),
        created: sys::now(),
        size: items.iter().map(|i| i.size).sum(),
        kept: keep,
        entries: Vec::new(),
    };
    backup.save(env)?;

    let mut stopped = false;
    for (n, item) in items.iter().enumerate() {
        step(n, items.len());
        if matches!(item.target, Target::Path(_)) && !stopped {
            // Services are gone by now, so nothing restarts these.
            stopped = true;
            let targets: Vec<Target> = items.iter().map(|i| i.target.clone()).collect();
            for p in running_programs(&targets) {
                let _ = sys::end_process(&p);
            }
        }
        remove_one(env, &mut backup, item, n)?;
    }
    if items.iter().any(|i| matches!(i.target, Target::PathEntry { .. })) && !env.is_sandbox() {
        sys::broadcast_environment_change();
    }
    if keep && !backup.restorable() {
        delete_backup(env, &backup)?;
    }
    Ok(backup)
}

/// Only a failure to write the backup record itself is an `Err`; that must
/// stop the whole run. Anything else is noted on the entry.
fn remove_one(env: &Env, backup: &mut Backup, item: &Leftover, n: usize) -> io::Result<()> {
    let target = item.target.clone();
    let failed = |e: String| State::Failed(e);

    // Checked again here, right before acting, not just when scanning.
    let saved = match safety::check(env, &target) {
        Err(why) => Err(why),
        Ok(()) => save_copy(env, backup, &target, n).map_err(|e| e.to_string()),
    };
    let saved = match saved {
        Ok(saved) => saved,
        Err(why) => {
            backup.entries.push(Entry { target, saved: Saved::Nothing, state: failed(why) });
            return backup.save(env);
        }
    };
    backup.entries.push(Entry { target: target.clone(), saved: saved.clone(), state: State::Started });
    backup.save(env)?;

    let state = match delete(env, &target, &saved) {
        Ok(state) => state,
        Err(e) => {
            // A half-deleted key is worse than an untouched one.
            let put_back = match (&target, &saved) {
                (Target::Key(key), Saved::Key(dump)) => write_key(env, key, dump),
                _ => Ok(()),
            };
            if put_back.is_ok() { failed(e.to_string()) } else { State::Partial(e.to_string()) }
        }
    };
    if state == State::Removed {
        prune_empty_parents(env, &target);
    }
    if let Some(entry) = backup.entries.last_mut() {
        entry.state = state;
    }
    backup.save(env)
}

fn save_copy(env: &Env, backup: &Backup, target: &Target, n: usize) -> io::Result<Saved> {
    let id = &backup.id;
    Ok(match target {
        Target::Path(p) if !backup.kept => p.symlink_metadata().map(|_| Saved::Nothing)?,
        Target::Task(_) if !backup.kept => Saved::Nothing,
        // Only decides where it will go. Deleting is what moves it.
        Target::Path(p) => {
            p.symlink_metadata()?;
            let name = p.file_name().unwrap_or(OsStr::new("item"));
            Saved::File(store_for(env, p)?.join(id).join(n.to_string()).join(name))
        }
        Target::Task(name) => {
            let source = env.dirs.tasks.join(name.trim_start_matches('\\'));
            let dest = env.dirs.vault.join(id).join(format!("{n}.xml"));
            std::fs::copy(source, &dest)?;
            Saved::File(dest)
        }
        Target::Key(k) => Saved::Key(read_key(env, k)?),
        Target::Service(name) => Saved::Key(read_key(env, &service_key(name))?),
        Target::Value { key, name } => {
            Saved::Value(dump_value(name.clone(), &env.open(key)?.get_raw_value(name)?))
        }
        Target::PathEntry { .. } => Saved::Nothing,
    })
}

fn delete(env: &Env, target: &Target, saved: &Saved) -> io::Result<State> {
    match (target, saved) {
        (Target::Path(p), Saved::File(dest)) => return move_away(p, dest),
        (Target::Path(p), _) => return Ok(delete_for_good(p)),
        (Target::Key(k), _) => env.delete_tree(k)?,
        (Target::Value { key, name }, _) => env.open_write(key)?.delete_value(name)?,
        (Target::PathEntry { hive, entry }, _) => edit_path(env, *hive, |entries| {
            entries.retain(|e| e != entry);
        })?,
        (Target::Service(name), _) if env.is_sandbox() => env.delete_tree(&service_key(name))?,
        (Target::Service(name), _) => sys::delete_service(name)?,
        (Target::Task(name), _) if env.is_sandbox() => {
            std::fs::remove_file(env.dirs.tasks.join(name.trim_start_matches('\\')))?
        }
        (Target::Task(name), _) => {
            let args = ["/Delete", "/F", "/TN", name].map(OsStr::new);
            sys::run_tool(&env.dirs.windows.join(r"System32\schtasks.exe"), &args)?
        }
    }
    Ok(State::Removed)
}

fn service_key(name: &str) -> RegPath {
    RegPath::new(Hive::Machine, format!("{}\\{name}", safety::SERVICES))
}

/// Vendor folders and keys that are empty now that the app is out of them.
fn prune_empty_parents(env: &Env, target: &Target) {
    match target {
        Target::Path(p) => {
            let d = &env.dirs;
            let mut homes = d.program_files.clone();
            homes.extend([&d.program_data, &d.local, &d.local_low, &d.roaming].map(Clone::clone));
            homes.extend(d.start_menus.iter().cloned());
            let mut dir = p.parent();
            while let Some(d) = dir {
                let ours = homes.iter().any(|h| within(d, h)) && safety::check_path(env, d).is_ok();
                // `remove_dir` refuses anything that is not empty.
                if !ours || std::fs::remove_dir(d).is_err() {
                    break;
                }
                dir = d.parent();
            }
        }
        Target::Key(k) => {
            let Some(parent) = k.parent() else { return };
            let empty = env
                .open(&parent)
                .and_then(|p| p.query_info())
                .is_ok_and(|i| i.sub_keys == 0 && i.values == 0);
            if empty && safety::check_key(&parent).is_ok() {
                let _ = env.delete_leaf(&parent);
            }
        }
        _ => {}
    }
}

fn edit_path(env: &Env, hive: Hive, change: impl FnOnce(&mut Vec<String>)) -> io::Result<()> {
    let key = env.open_write(&Env::path_variable_key(hive))?;
    let kind = key.get_raw_value("Path")?.vtype;
    let text: String = key.get_value("Path")?;
    let mut entries: Vec<String> = text.split(';').map(str::to_string).collect();
    change(&mut entries);
    let bytes: Vec<u8> =
        sys::wide(entries.join(";")).iter().flat_map(|u| u.to_le_bytes()).collect();
    key.set_raw_value("Path", &RegValue { bytes: bytes.into(), vtype: kind })
}

// ---- files ----------------------------------------------------------------

fn move_away(from: &Path, to: &Path) -> io::Result<State> {
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if std::fs::rename(from, to).is_ok() {
        return Ok(State::Removed);
    }
    // Something in there is open. Copy everything first; only when the copy is
    // complete start deleting.
    if let Err(e) = copy_tree(from, to) {
        let _ = delete_tree(to, &mut Vec::new());
        return Err(e);
    }
    match delete_or_schedule(from) {
        Ok(state) => Ok(state),
        Err(e) => {
            // Some files are gone by now. Undo that before giving up on the item.
            if fill_missing(to, from).is_err() {
                return Ok(State::Partial(e.to_string()));
            }
            let _ = delete_tree(to, &mut Vec::new());
            Err(e)
        }
    }
}

fn delete_for_good(p: &Path) -> State {
    delete_or_schedule(p).unwrap_or_else(|e| State::Partial(e.to_string()))
}

/// Deletes a tree; what is in use goes at the next restart.
fn delete_or_schedule(p: &Path) -> io::Result<State> {
    let mut locked = Vec::new();
    delete_tree(p, &mut locked)?;
    for path in &locked {
        sys::delete_at_restart(path)
            .map_err(|e| io::Error::other(format!("{} is in use ({e})", path.display())))?;
    }
    Ok(if locked.is_empty() { State::Removed } else { State::AtRestart })
}

/// Copies back only what no longer exists at the destination.
fn fill_missing(from: &Path, to: &Path) -> io::Result<()> {
    let meta = from.symlink_metadata()?;
    if !meta.is_dir() {
        return if to.symlink_metadata().is_ok() { Ok(()) } else { std::fs::copy(from, to).map(drop) };
    }
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        fill_missing(&entry.path(), &to.join(entry.file_name()))?;
    }
    Ok(())
}

fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    let meta = from.symlink_metadata()?;
    if sys::is_reparse_point(&meta) {
        return Err(io::Error::other(format!(
            "{} is in use and contains a link that cannot be backed up",
            from.display()
        )));
    }
    if !meta.is_dir() {
        return std::fs::copy(from, to).map(drop).map_err(|e| {
            io::Error::new(e.kind(), format!("{} is in use ({e})", from.display()))
        });
    }
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        copy_tree(&entry.path(), &to.join(entry.file_name()))?;
    }
    Ok(())
}

/// Deletes what it can. Paths still in use end up in `locked`, children
/// before parents, which is the order Windows needs at restart.
fn delete_tree(p: &Path, locked: &mut Vec<PathBuf>) -> io::Result<()> {
    let meta = match p.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    let is_link = sys::is_reparse_point(&meta);
    if meta.is_dir() && !is_link {
        for entry in std::fs::read_dir(p)? {
            delete_tree(&entry?.path(), locked)?;
        }
    }
    if meta.permissions().readonly() {
        let mut perms = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(p, perms);
    }
    let gone = if meta.is_dir() || (is_link && p.is_dir()) {
        std::fs::remove_dir(p)
    } else {
        std::fs::remove_file(p)
    };
    if gone.is_err() {
        locked.push(p.to_path_buf());
    }
    Ok(())
}

// ---- backup storage -------------------------------------------------------

fn prepare_vault(env: &Env) -> io::Result<()> {
    if sys::is_elevated() && !env.is_sandbox() {
        let home = env.dirs.vault.parent().unwrap_or(&env.dirs.vault);
        sys::create_admin_dir(home)?;
    }
    std::fs::create_dir_all(&env.dirs.vault)
}

/// Backups stay on the drive the files came from: moving a 100 GB game within
/// a drive is instant, copying it to C: is not.
fn store_for(env: &Env, p: &Path) -> io::Result<PathBuf> {
    let drive = |p: &Path| p.to_string_lossy().chars().next().map(|c| c.to_ascii_lowercase());
    if drive(p) == drive(&env.dirs.vault) {
        return Ok(env.dirs.vault.clone());
    }
    let root: PathBuf = p.components().take(2).collect();
    let store = root.join("Vanish Backups");
    if sys::is_elevated() {
        sys::create_admin_dir(&store)?;
    }
    std::fs::create_dir_all(&store)?;
    Ok(store)
}

pub fn backups(env: &Env) -> Vec<Backup> {
    let mut all: Vec<Backup> = std::fs::read_dir(&env.dirs.vault)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let backup: Backup =
                serde_json::from_slice(&std::fs::read(e.path().join("backup.json")).ok()?).ok()?;
            // The id becomes part of a path that gets deleted.
            (e.file_name().to_str() == Some(&backup.id)).then_some(backup)
        })
        .filter(Backup::restorable)
        .collect();
    all.sort_by(|a, b| b.id.cmp(&a.id));
    all
}

/// Permanently deletes a backup, which is what finally frees the space.
pub fn delete_backup(env: &Env, backup: &Backup) -> io::Result<()> {
    let mut dirs = vec![env.dirs.vault.join(&backup.id)];
    for entry in &backup.entries {
        // `<store>\<id>\<n>\<name>`
        if let Saved::File(p) = &entry.saved
            && let Some(dir) = p.ancestors().find(|a| a.file_name() == Some(OsStr::new(&backup.id)))
            && !dirs.iter().any(|d| d == dir)
        {
            dirs.push(dir.to_path_buf());
        }
    }
    // The record goes last, so a failure half-way can be retried.
    for dir in dirs.iter().rev() {
        let mut locked = Vec::new();
        delete_tree(dir, &mut locked)?;
        if let Some(p) = locked.first() {
            return Err(io::Error::other(format!("{} is in use", p.display())));
        }
        if let Some(store) = dir.parent() {
            // Leave nothing of our own behind once the last backup is gone.
            let _ = std::fs::remove_dir(store);
            if store == env.dirs.vault {
                let _ = store.parent().map(std::fs::remove_dir);
            }
        }
    }
    Ok(())
}

// ---- restoring ------------------------------------------------------------

/// Puts everything back. Returns what could not be, and why. Never overwrites
/// something that has appeared in the meantime.
pub fn restore(env: &Env, backup: &mut Backup) -> io::Result<Vec<(String, String)>> {
    let mut problems = Vec::new();
    for i in (0..backup.entries.len()).rev() {
        if !can_restore(&backup.entries[i]) {
            continue;
        }
        match restore_one(env, &backup.entries[i]) {
            Ok(()) => {
                backup.entries[i].state = State::Restored;
                backup.save(env)?;
            }
            Err(e) => problems.push((backup.entries[i].target.label(), e.to_string())),
        }
    }
    if backup.entries.iter().any(|e| matches!(e.target, Target::PathEntry { .. })) && !env.is_sandbox()
    {
        sys::broadcast_environment_change();
    }
    if !backup.restorable() {
        delete_backup(env, backup)?;
    }
    Ok(problems)
}

fn restore_one(env: &Env, e: &Entry) -> io::Result<()> {
    let taken = || io::Error::other("something else is there now");
    match (&e.target, &e.saved) {
        (Target::Path(p), Saved::File(stored)) => {
            if e.state == State::AtRestart && deletion_pending(p) {
                return Err(io::Error::other(
                    "Windows still has to finish removing it. Restart, then try again",
                ));
            }
            if p.symlink_metadata().is_ok() {
                if !matches!(e.state, State::Started | State::Partial(_)) {
                    return Err(taken());
                }
                fill_missing(stored, p)?;
                let _ = delete_tree(stored, &mut Vec::new());
                return Ok(());
            }
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if std::fs::rename(stored, p).is_err() {
                copy_tree(stored, p).inspect_err(|_| {
                    let _ = delete_tree(p, &mut Vec::new());
                })?;
                let _ = delete_tree(stored, &mut Vec::new());
            }
            Ok(())
        }
        (Target::Key(k), Saved::Key(dump)) => {
            // An interrupted run may have left part of the key.
            if !matches!(e.state, State::Started | State::Partial(_)) && env.exists(k) {
                return Err(taken());
            }
            write_key(env, k, dump)
        }
        (Target::Service(name), Saved::Key(dump)) => {
            let key = service_key(name);
            if env.exists(&key) {
                return if e.state == State::Started { Ok(()) } else { Err(taken()) };
            }
            write_key(env, &key, dump)
        }
        (Target::Value { key, name }, Saved::Value(v)) => {
            let key = env.create(key)?;
            if key.get_raw_value(name).is_ok() {
                return if e.state == State::Started { Ok(()) } else { Err(taken()) };
            }
            key.set_raw_value(name, &load_value(v)?)
        }
        (Target::PathEntry { hive, entry }, _) => edit_path(env, *hive, |entries| {
            if !entries.contains(entry) {
                // Before a trailing `;`, which many installers leave.
                let at = entries.len() - usize::from(entries.last().is_some_and(String::is_empty));
                entries.insert(at, entry.clone());
            }
        }),
        (Target::Task(name), Saved::File(xml)) => {
            let file = env.dirs.tasks.join(name.trim_start_matches('\\'));
            if file.exists() {
                return if e.state == State::Started { Ok(()) } else { Err(taken()) };
            }
            if env.is_sandbox() {
                return std::fs::copy(xml, file).map(drop);
            }
            let args =
                [OsStr::new("/Create"), OsStr::new("/TN"), OsStr::new(name), OsStr::new("/XML"), xml.as_os_str()];
            sys::run_tool(&env.dirs.windows.join(r"System32\schtasks.exe"), &args)
        }
        _ => Err(io::Error::other("the backup record is damaged")),
    }
}

/// Is Windows still going to delete this, or something in it, at restart?
fn deletion_pending(p: &Path) -> bool {
    let list: Vec<String> = winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SYSTEM\CurrentControlSet\Control\Session Manager")
        .and_then(|k| k.get_value("PendingFileRenameOperations"))
        .unwrap_or_default();
    let p = norm_path(p);
    list.iter().any(|e| within_str(e.to_lowercase().trim_start_matches(r"\??\"), &p))
}

// ---- registry copies ------------------------------------------------------

fn read_key(env: &Env, k: &RegPath) -> io::Result<KeyDump> {
    fn read(key: &winreg::RegKey) -> io::Result<KeyDump> {
        let mut dump = KeyDump::default();
        for value in key.enum_values() {
            let (name, value) = value?;
            dump.values.push(dump_value(name, &value));
        }
        for name in key.enum_keys() {
            let name = name?;
            let child = read(&key.open_subkey_with_flags(&name, KEY_READ)?)?;
            dump.keys.push((name, child));
        }
        Ok(dump)
    }
    read(&env.open(k)?)
}

/// Fills in whatever is missing; leaves existing values alone.
fn write_key(env: &Env, k: &RegPath, dump: &KeyDump) -> io::Result<()> {
    fn write(key: &winreg::RegKey, dump: &KeyDump) -> io::Result<()> {
        for v in &dump.values {
            if key.get_raw_value(&v.name).is_err() {
                key.set_raw_value(&v.name, &load_value(v)?)?;
            }
        }
        for (name, child) in &dump.keys {
            write(&key.create_subkey(name)?.0, child)?;
        }
        Ok(())
    }
    write(&env.create(k)?, dump)
}

fn dump_value(name: String, v: &RegValue) -> Value {
    use std::fmt::Write;
    let mut data = String::with_capacity(v.bytes.len() * 2);
    for b in v.bytes.iter() {
        let _ = write!(data, "{b:02x}");
    }
    Value { name, kind: v.vtype.clone() as u32, data }
}

fn load_value(v: &Value) -> io::Result<RegValue<'static>> {
    const KINDS: [RegType; 12] = [
        REG_NONE,
        REG_SZ,
        REG_EXPAND_SZ,
        REG_BINARY,
        REG_DWORD,
        REG_DWORD_BIG_ENDIAN,
        REG_LINK,
        REG_MULTI_SZ,
        REG_RESOURCE_LIST,
        REG_FULL_RESOURCE_DESCRIPTOR,
        REG_RESOURCE_REQUIREMENTS_LIST,
        REG_QWORD,
    ];
    let damaged = || io::Error::other("the backup record is damaged");
    let vtype = KINDS.get(v.kind as usize).cloned().ok_or_else(damaged)?;
    let bytes: Option<Vec<u8>> = (0..v.data.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(v.data.get(i..i + 2)?, 16).ok())
        .collect();
    Ok(RegValue { bytes: bytes.ok_or_else(damaged)?.into(), vtype })
}
