//! The last word on what may be removed. The scanner proposes; nothing is
//! deleted unless these rules agree, however the target was found.
//!
//! Files: anything outside a list of forbidden places. Registry: only
//! locations on an allow-list, because there is no harmless "somewhere else".

use crate::env::Env;
use crate::model::*;
use std::path::{Path, PathBuf};

pub fn check(env: &Env, target: &Target) -> Result<(), String> {
    match target {
        Target::Path(p) => check_path(env, p),
        Target::Key(k) => check_key(k),
        Target::Value { key, .. } => check_value_key(key),
        Target::PathEntry { entry, .. } => {
            let windows = norm_path(&env.dirs.windows);
            let entry = crate::sys::expand(entry);
            if entry.trim().is_empty() || within_str(&norm_path(Path::new(&entry)), &windows) {
                return Err("Windows needs this PATH entry".into());
            }
            Ok(())
        }
        Target::Service(name) => check_service(env, name),
        Target::Task(name) => {
            let n = name.to_lowercase();
            if !n.starts_with('\\') || n.starts_with(r"\microsoft\") || n.contains("..") {
                return Err("belongs to Windows".into());
            }
            Ok(())
        }
    }
}

/// Folders that must survive, and so must everything above them.
fn keep_folders(env: &Env) -> Vec<PathBuf> {
    let d = &env.dirs;
    let mut v = vec![
        d.windows.clone(),
        d.program_data.clone(),
        d.users.clone(),
        d.users.join("Public"),
        d.users.join("Default"),
        d.profile.clone(),
        d.local.clone(),
        d.local.join("Programs"),
        d.local.join("Temp"),
        d.local.join("VirtualStore"),
        d.local_low.clone(),
        d.roaming.clone(),
        d.vault.clone(),
    ];
    for pf in &d.program_files {
        v.extend([pf.clone(), pf.join("Common Files")]);
        if let Some(name) = pf.file_name() {
            v.push(d.local.join("VirtualStore").join(name));
        }
    }
    for menu in &d.start_menus {
        v.push(menu.clone());
        v.extend(
            [
                "Startup",
                "Accessories",
                "Accessibility",
                "Administrative Tools",
                "Maintenance",
                "System Tools",
                "Windows PowerShell",
            ]
            .map(|n| menu.join(n)),
        );
    }
    v.extend(d.desktops.iter().cloned());
    v.extend(d.personal.iter().cloned());
    // Vanish itself.
    v.extend(std::env::current_exe().ok());
    v
}

/// Folders in which nothing may be removed.
fn closed_folders(env: &Env) -> Vec<PathBuf> {
    let d = &env.dirs;
    let mut v = vec![
        d.windows.clone(),
        d.program_data.join("Microsoft"),
        d.program_data.join("Package Cache"),
        d.program_data.join("Vanish"),
        d.local.join("Microsoft"),
        d.local.join("Packages"),
        d.local_low.join("Microsoft"),
        d.roaming.join("Microsoft"),
    ];
    for pf in &d.program_files {
        v.extend(
            [
                "WindowsApps",
                "ModifiableWindowsApps",
                "Windows Defender",
                "Windows Defender Advanced Threat Protection",
                "Windows NT",
                "Windows Mail",
                "Windows Media Player",
                "Windows Photo Viewer",
                "Windows Security",
                "WindowsPowerShell",
                "Internet Explorer",
                r"Common Files\Microsoft Shared",
                r"Common Files\System",
                r"Common Files\Services",
            ]
            .map(|n| pf.join(n)),
        );
    }
    v.extend(d.desktops.iter().cloned());
    v.extend(d.personal.iter().cloned());
    v
}

pub fn check_path(env: &Env, path: &Path) -> Result<(), String> {
    check_spelling(path)?;
    check_location(env, &norm_path(path))?;
    // The same place can also be reached through a junction or a short 8.3
    // name. Judge the real location. A junction itself is judged by where it
    // sits, since removing it leaves its destination alone.
    let is_link = std::fs::symlink_metadata(path).is_ok_and(|m| crate::sys::is_reparse_point(&m));
    let real = if is_link {
        path.parent().zip(path.file_name()).and_then(|(dir, name)| {
            std::fs::canonicalize(dir).ok().map(|dir| dir.join(name))
        })
    } else {
        std::fs::canonicalize(path).ok()
    };
    if let Some(real) = real {
        check_location(env, &norm_path(&real))?;
    }
    Ok(())
}

fn check_spelling(path: &Path) -> Result<(), String> {
    let s = path.to_string_lossy();
    let b = s.as_bytes();
    let drive = b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    if !drive {
        return Err("not a folder or file on a local drive".into());
    }
    // Windows quietly drops trailing dots and spaces, so `C:\Windows.` is `C:\Windows`.
    let odd = |part: &str| part.is_empty() || part.ends_with('.') || part.ends_with(' ');
    if s[2..].contains([':', '*', '?', '"', '<', '>', '|', '/'])
        || s[3..].trim_end_matches('\\').split('\\').any(odd)
    {
        return Err("the path is not written in a plain, complete form".into());
    }
    Ok(())
}

fn check_location(env: &Env, p: &str) -> Result<(), String> {
    for keep in keep_folders(env) {
        if within_str(&norm_path(&keep), p) {
            return Err(format!("it holds {}", keep.display()));
        }
    }

    let is_link = p.ends_with(".lnk") || p.ends_with(".url");
    let in_start_menu = env.dirs.start_menus.iter().any(|m| within_str(p, &norm_path(m)));
    let on_desktop = env.dirs.desktops.iter().any(|d| {
        p.rsplit_once('\\').is_some_and(|(parent, _)| parent == norm_path(d))
    });
    let pinned = within_str(p, &norm_path(&quick_launch(env)));
    if in_start_menu || (is_link && (on_desktop || pinned)) {
        return Ok(());
    }

    for closed in closed_folders(env) {
        if within_str(p, &norm_path(&closed)) {
            return Err(format!("{} is off limits", closed.display()));
        }
    }

    // Other people's profiles.
    let users = norm_path(&env.dirs.users);
    let ours = [&env.dirs.profile, &env.dirs.users.join("Public")];
    if within_str(p, &users) && !ours.iter().any(|d| within_str(p, &norm_path(d))) {
        return Err("it belongs to another Windows account".into());
    }

    let top = p.get(3..).and_then(|r| r.split('\\').next()).unwrap_or_default();
    let system = [
        "system volume information",
        "$recycle.bin",
        "recovery",
        "boot",
        "efi",
        "$winreagent",
        "windows",
        "vanish backups",
    ];
    if system.contains(&top) {
        return Err("Windows needs this folder".into());
    }
    Ok(())
}

/// Places Windows manages itself. Something missing there can be an optional
/// feature or a store app, so its registry entries are not leftovers.
pub fn windows_place(env: &Env, p: &str) -> bool {
    let d = &env.dirs;
    closed_folders(env)
        .iter()
        .filter(|c| !d.desktops.contains(c) && !d.personal.contains(c))
        .any(|c| within_str(p, &norm_path(c)))
}

pub fn quick_launch(env: &Env) -> PathBuf {
    env.dirs.roaming.join(r"Microsoft\Internet Explorer\Quick Launch")
}

// ---- registry -------------------------------------------------------------

/// Direct children of `Software` that are not an app's own key.
const SOFTWARE_CLOSED: &[&str] = &[
    "microsoft",
    "classes",
    "policies",
    "wow6432node",
    "registeredapplications",
    "clients",
    "odbc",
    "windows",
    "defaultuserenvironment",
    "openssh",
    "partner",
    "setup",
    "khronos",
    "vanishsandbox",
    "appdatalow",
    "im providers",
];

/// Hardware vendors: single products may go, the vendor key may not.
const SOFTWARE_VENDOR_KEEP: &[&str] =
    &["intel", "amd", "ati", "ati technologies", "nvidia corporation", "realtek", "dolby", "synaptics"];

/// File types, protocols and containers that Windows itself relies on.
const CLASSES_CLOSED: &[&str] = &[
    "*",
    "activatableclasses",
    "allfilesystemobjects",
    "appid",
    "applications",
    "appx",
    "batfile",
    "clsid",
    "cmdfile",
    "comfile",
    "component categories",
    "cplfile",
    "directory",
    "dllfile",
    "drive",
    "exefile",
    "extensions",
    "file",
    "folder",
    "ftp",
    "htafile",
    "htmlfile",
    "http",
    "https",
    "inffile",
    "inifile",
    "installer",
    "interface",
    "jpegfile",
    "jsfile",
    "lnkfile",
    "local settings",
    "mailto",
    "media type",
    "mime",
    "msi.package",
    "mscfile",
    "ms-settings",
    "network",
    "packagedcom",
    "piffile",
    "pngfile",
    "protocols",
    "record",
    "regfile",
    "scrfile",
    "search",
    "shell",
    "sysfile",
    "systemfileassociations",
    "txtfile",
    "typelib",
    "unknown",
    "vbsfile",
    "wow6432node",
    "xmlfile",
];

/// Class roots whose right-click entries apps add to.
pub const SHELL_HOSTS: &[&str] =
    &["*", "AllFilesystemObjects", "Directory", r"Directory\Background", "Drive", "Folder"];

/// A direct child of `Software` that is no single app's.
pub fn is_closed_software(name: &str) -> bool {
    let n = name.to_lowercase();
    SOFTWARE_CLOSED.contains(&n.as_str()) || SOFTWARE_VENDOR_KEEP.contains(&n.as_str())
}

fn parts(k: &RegPath) -> Option<Vec<String>> {
    let v: Vec<String> = k.path.to_lowercase().split('\\').map(str::to_string).collect();
    v.iter().all(|p| !p.trim().is_empty()).then_some(v)
}

pub fn check_key(k: &RegPath) -> Result<(), String> {
    let refuse = || Err(format!("{k} is not a place apps own"));
    let Some(parts) = parts(k) else { return refuse() };
    let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
    let rest = match parts.as_slice() {
        ["software", "wow6432node", rest @ ..] | ["software", rest @ ..] => rest,
        _ => return refuse(),
    };
    let ok = match rest {
        [] => false,
        ["microsoft", "windows", "currentversion", "uninstall" | "app paths", _] => true,
        ["clients", _, _] => true,
        ["classes", "wow6432node", class @ ..] | ["classes", class @ ..] => class_ok(class),
        [top] => !SOFTWARE_CLOSED.contains(top) && !SOFTWARE_VENDOR_KEEP.contains(top),
        [top, _] => !SOFTWARE_CLOSED.contains(top),
        _ => false,
    };
    if ok { Ok(()) } else { refuse() }
}

fn class_ok(class: &[&str]) -> bool {
    let hosts: Vec<String> = SHELL_HOSTS.iter().map(|h| h.to_lowercase()).collect();
    match class {
        ["clsid", guid] => is_guid(guid),
        ["applications", _] => true,
        [host @ .., "shell", _] | [host @ .., "shellex", "contextmenuhandlers", _] => {
            hosts.contains(&host.join("\\"))
        }
        [progid] => !progid.starts_with('.') && !CLASSES_CLOSED.contains(progid),
        _ => false,
    }
}

pub fn check_value_key(k: &RegPath) -> Result<(), String> {
    let p = k.path.to_lowercase();
    let p = p.replacen(r"software\wow6432node\", r"software\", 1);
    let cv = r"software\microsoft\windows\currentversion\";
    let ok = match p.strip_prefix(cv) {
        Some("run" | "runonce") => true,
        Some(rest) => matches!(
            rest,
            r"explorer\startupapproved\run"
                | r"explorer\startupapproved\run32"
                | r"explorer\startupapproved\startupfolder"
        ),
        None => {
            p == r"software\registeredapplications"
                || p == r"software\microsoft\windows nt\currentversion\appcompatflags\layers"
                || p == r"software\microsoft\windows nt\currentversion\appcompatflags\compatibility assistant\store"
                || p == MUI_CACHE.to_lowercase()
                || p == FIREWALL_RULES.to_lowercase()
                || matches!(
                    p.split('\\').collect::<Vec<_>>().as_slice(),
                    ["software", "classes", ext, "openwithprogids"] if ext.starts_with('.')
                )
        }
    };
    if ok { Ok(()) } else { Err(format!("values in {k} are off limits")) }
}

pub const MUI_CACHE: &str =
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
pub const FIREWALL_RULES: &str =
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
pub const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

/// Ordinary services only. Removing a driver can leave Windows unable to start.
fn check_service(env: &Env, name: &str) -> Result<(), String> {
    if name.is_empty() || name.contains(['\\', '/']) {
        return Err("not a service name".into());
    }
    let key = RegPath::new(Hive::Machine, format!("{SERVICES}\\{name}"));
    let kind: u32 = env
        .open(&key)
        .and_then(|k| k.get_value("Type"))
        .map_err(|_| "the service is already gone".to_string())?;
    if kind & 0x30 == 0 {
        return Err("it is a driver".into());
    }
    let image = env.read_string(&key, "ImagePath").unwrap_or_default().to_lowercase();
    let image = image.trim_start_matches(['"', ' ']);
    let windows = norm_path(&env.dirs.windows);
    if [r"\systemroot", "%systemroot%", "%windir%", "system32", &windows]
        .iter()
        .any(|w| image.starts_with(w))
    {
        return Err("it runs a Windows program".into());
    }
    Ok(())
}

pub fn is_guid(s: &str) -> bool {
    s.len() == 38
        && s.starts_with('{')
        && s.ends_with('}')
        && s[1..37].bytes().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A made-up machine. Nothing here exists or gets created.
    fn env() -> Env {
        Env::sandbox(Path::new(r"C:\vanish-imaginary"), "unused")
    }

    #[test]
    fn protected_paths_are_refused() {
        let env = env();
        let d = &env.dirs;
        let pf = &d.program_files[0];
        for p in [
            d.windows.clone(),
            d.windows.join("System32"),
            PathBuf::from(format!("{}.", d.windows.display())),
            pf.clone(),
            pf.join("Common Files"),
            pf.join(r"..\Windows"),
            pf.join("WindowsApps").join("X"),
            d.program_data.clone(),
            d.program_data.join("Microsoft"),
            d.users.clone(),
            d.users.join(r"SomeoneElse\AppData\Roaming\App"),
            d.profile.clone(),
            d.roaming.clone(),
            d.local.clone(),
            d.personal[0].join("thesis.docx"),
            d.desktops[0].join("notes.txt"),
            d.start_menus[0].join("Startup"),
            PathBuf::from(r"C:\"),
            PathBuf::from(r"C:\Windows\System32"),
            PathBuf::from(r"\\server\share\x"),
            PathBuf::from(r"relative\path"),
        ] {
            assert!(check_path(&env, &p).is_err(), "{} allowed", p.display());
        }
        for p in [
            pf.join("App"),
            d.roaming.join(r"Vendor\App"),
            d.desktops[0].join("App.lnk"),
            d.start_menus[0].join("App"),
        ] {
            assert_eq!(check_path(&env, &p), Ok(()), "{}", p.display());
        }
    }

    #[test]
    fn protected_keys_are_refused() {
        let key = |k: &str| check_key(&RegPath::new(Hive::Machine, k));
        for k in [
            "",
            "SOFTWARE",
            r"SOFTWARE\Microsoft",
            r"SOFTWARE\Microsoft\Windows",
            r"SOFTWARE\Classes",
            r"SOFTWARE\Classes\CLSID",
            r"SOFTWARE\Classes\exefile",
            r"SOFTWARE\Classes\.exe",
            r"SOFTWARE\WOW6432Node",
            r"SOFTWARE\WOW6432Node\Microsoft",
            r"SOFTWARE\Policies\X",
            r"SOFTWARE\Intel",
            r"SOFTWARE\\X",
            r"SYSTEM\CurrentControlSet\Services\Tcpip",
        ] {
            assert!(key(k).is_err(), "{k} allowed");
        }
        for k in [
            r"SOFTWARE\Contoso",
            r"SOFTWARE\WOW6432Node\Contoso\App",
            r"SOFTWARE\Classes\Contoso.Doc",
            r"SOFTWARE\Classes\Directory\Background\shell\Contoso",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Contoso",
        ] {
            assert_eq!(key(k), Ok(()), "{k}");
        }
        let values = |k: &str| check_value_key(&RegPath::new(Hive::User, k));
        assert!(values(r"Software\Microsoft\Windows\CurrentVersion\Run").is_ok());
        assert!(values(r"Software\Microsoft\Windows\CurrentVersion\Policies").is_err());
        assert!(values(r"Software\Classes\exefile").is_err());
    }
}
