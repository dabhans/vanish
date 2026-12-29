//! Reads the list of installed software and works out where each app lives.

use crate::env::Env;
use crate::model::*;
use crate::safety::is_guid;
use crate::sys;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const UNINSTALL_KEYS: &[(Hive, &str)] = &[
    (Hive::Machine, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    (Hive::Machine, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    (Hive::User, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
];

/// Every registered app, including the ones Windows hides. Callers show only
/// those with `hidden == false`; the rest matter for deciding what is shared.
pub fn list(env: &Env) -> Vec<App> {
    let mut apps = Vec::new();
    for (hive, path) in UNINSTALL_KEYS {
        let root = RegPath::new(*hive, *path);
        for name in env.subkeys(&root) {
            apps.extend(read_app(env, root.join(&name)));
        }
    }
    let mut seen = std::collections::HashSet::new();
    apps.retain(|a| {
        a.hidden || seen.insert((a.name.to_lowercase(), a.version.clone(), a.uninstall.to_lowercase()))
    });

    infer_dirs(env, &mut apps);
    apps.sort_by_cached_key(|a| a.name.to_lowercase());
    apps
}

fn read_app(env: &Env, path: RegPath) -> Option<App> {
    let key = env.open(&path).ok()?;
    let text = |name: &str| {
        key.get_value::<String, _>(name).unwrap_or_default().replace('\0', "").trim().to_string()
    };
    let number = |name: &str| key.get_value::<u32, _>(name).unwrap_or(0);

    let name = text("DisplayName");
    if name.is_empty() {
        return None;
    }
    let is_msi = number("WindowsInstaller") == 1;
    let msi_code = (is_msi && is_guid(path.leaf())).then(|| path.leaf().to_string());
    let release = text("ReleaseType");
    let patch = !text("ParentKeyName").is_empty()
        || ["Update", "Hotfix", "Security Update"].contains(&release.as_str());

    let declared = text("InstallLocation");
    let declared = sys::expand(declared.trim_matches('"').trim());
    let install_dir = Some(PathBuf::from(declared.replace('/', "\\").trim_end_matches('\\')))
        .filter(|p| p.is_absolute() && p.components().count() > 2);

    Some(App {
        name,
        version: text("DisplayVersion"),
        publisher: text("Publisher"),
        dir_declared: install_dir.is_some(),
        install_dir,
        icon: text("DisplayIcon"),
        uninstall: text("UninstallString"),
        size_kb: number("EstimatedSize").into(),
        installed_on: text("InstallDate"),
        hidden: number("SystemComponent") == 1 || patch,
        msi_code,
        key: path,
    })
}

/// Fills in missing install folders from Windows Installer records, the app's
/// icon or its uninstaller. A guess that overlaps another app is dropped.
fn infer_dirs(env: &Env, apps: &mut [App]) {
    let msi = msi_folders(env);
    let mut guesses: Vec<Option<PathBuf>> = apps
        .iter()
        .map(|a| {
            if a.install_dir.is_some() {
                return None;
            }
            if let Some(code) = &a.msi_code {
                return msi.get(&pack_guid(code)?).cloned();
            }
            let icon = a.icon.rsplit_once(',').map_or(a.icon.as_str(), |(p, _)| p);
            [exe_in(&a.uninstall), exe_in(icon)]
                .into_iter()
                .flatten()
                .find_map(|exe| own_folder(env, &exe))
        })
        .collect();

    let known: Vec<(usize, String)> = apps
        .iter()
        .enumerate()
        .filter_map(|(i, a)| {
            let d = a.install_dir.as_deref().or(guesses[i].as_deref())?;
            Some((i, norm_path(d)))
        })
        .collect();
    for (i, guess) in guesses.iter_mut().enumerate() {
        let Some(dir) = guess.as_deref().map(norm_path) else { continue };
        // Steam games name steam.exe as their uninstaller, for example.
        let shared = known.iter().any(|(j, other)| {
            *j != i
                && (within_str(&dir, other) || within_str(other, &dir))
                && !same_product(&apps[i], &apps[*j])
        });
        let owner = shared && {
            // Whoever is named after the folder keeps it.
            let leaf = dir.rsplit('\\').next().unwrap_or_default();
            apps[i].name.to_lowercase().starts_with(leaf)
        };
        if !shared || owner {
            apps[i].install_dir = guess.take();
        }
    }
}

/// Installers often register a visible entry plus hidden parts of the same app.
pub fn same_product(a: &App, b: &App) -> bool {
    a.name.eq_ignore_ascii_case(&b.name)
}

/// The folder of an executable, when that folder plausibly belongs to one app.
fn own_folder(env: &Env, exe: &Path) -> Option<PathBuf> {
    let name = exe.file_name()?.to_string_lossy().to_lowercase();
    if ["msiexec.exe", "rundll32.exe", "steam.exe", "cmd.exe"].contains(&name.as_str()) {
        return None;
    }
    let mut dir = exe.parent()?;
    // `App\bin\app.exe`, `App\uninstall\uninst.exe`
    if let Some(leaf) = dir.file_name().map(|n| n.to_string_lossy().to_lowercase())
        && ["bin", "uninstall", "uninst", "uninstaller", "installer", "setup"].contains(&leaf.as_str())
    {
        dir = dir.parent()?;
    }
    let shared = [
        env.dirs.program_data.join("Package Cache"),
        env.dirs.windows.clone(),
        env.dirs.local.join("Temp"),
    ];
    let hidden_setup = norm_path(dir).contains("installshield installation information");
    if shared.iter().any(|s| within(dir, s)) || hidden_setup {
        return None;
    }
    crate::safety::check_path(env, dir).ok()?;
    Some(dir.to_path_buf())
}

/// The leading executable of a command line, if it names a full path.
pub fn exe_in(command: &str) -> Option<PathBuf> {
    let command = sys::expand(command.trim());
    let path = match command.strip_prefix('"') {
        Some(rest) => rest.split('"').next()?.to_string(),
        None => {
            let end = command.to_ascii_lowercase().find(".exe")? + 4;
            command.get(..end)?.to_string()
        }
    };
    let path = PathBuf::from(path.replace('/', "\\"));
    let is_exe = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    (path.is_absolute() && is_exe).then_some(path)
}

// ---- Windows Installer ----------------------------------------------------

/// Windows Installer stores product codes with their digits shuffled.
pub(crate) fn pack_guid(guid: &str) -> Option<String> {
    if !is_guid(guid) {
        return None;
    }
    let hex: Vec<char> = guid.chars().filter(char::is_ascii_hexdigit).collect();
    let mut out = String::new();
    for (start, len) in [(0, 8), (8, 4), (12, 4)] {
        out.extend(hex[start..start + len].iter().rev());
    }
    for pair in hex[16..].chunks(2) {
        out.extend([pair[1], pair[0]]);
    }
    Some(out.to_uppercase())
}

/// Maps packed product codes to the folder holding most of their files.
fn msi_folders(env: &Env) -> HashMap<String, PathBuf> {
    // product -> top folder -> (common folder, number of files)
    let mut found: HashMap<String, HashMap<String, (PathBuf, usize)>> = HashMap::new();
    let mut roots = env.dirs.program_files.clone();
    roots.push(env.dirs.local.join("Programs"));
    let roots: Vec<String> = roots.iter().map(|r| norm_path(r)).collect();

    let users = RegPath::new(
        Hive::Machine,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData",
    );
    for sid in env.subkeys(&users) {
        let components = users.join(&sid).join("Components");
        let Ok(parent) = env.open(&components) else { continue };
        for component in parent.enum_keys().flatten() {
            let Ok(key) = parent.open_subkey(&component) else { continue };
            for (product, _) in key.enum_values().flatten() {
                let Ok(file) = key.get_value::<String, _>(&product) else { continue };
                let file = PathBuf::from(file);
                let Some(dir) = file.parent() else { continue };
                let norm = norm_path(dir);
                let Some(root) = roots.iter().find(|r| within_str(&norm, r)) else { continue };
                let Some(top) = norm[root.len()..].split('\\').nth(1) else { continue };
                if top == "common files" {
                    continue;
                }
                found
                    .entry(product.to_uppercase())
                    .or_default()
                    .entry(format!("{root}\\{top}"))
                    .and_modify(|(common, n)| {
                        while !within(dir, common) {
                            common.pop();
                        }
                        *n += 1;
                    })
                    .or_insert((dir.to_path_buf(), 1));
            }
        }
    }
    found
        .into_iter()
        .filter_map(|(product, tops)| {
            let (dir, _) = tops.into_values().max_by_key(|(_, n)| *n)?;
            Some((product, dir))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_product_codes_the_way_windows_does() {
        assert_eq!(
            pack_guid("{12345678-9ABC-DEF0-1234-56789ABCDEF0}").as_deref(),
            Some("87654321CBA90FED21436587A9CBED0F")
        );
    }

    #[test]
    fn finds_the_program_in_a_command_line() {
        let exe = |s| exe_in(s).map(|p| p.display().to_string());
        assert_eq!(exe(r#""C:\A b\un.exe" /x"#).as_deref(), Some(r"C:\A b\un.exe"));
        assert_eq!(exe(r"C:\A b\un.exe /x").as_deref(), Some(r"C:\A b\un.exe"));
        assert_eq!(exe("MsiExec.exe /X{0}"), None);
    }
}
