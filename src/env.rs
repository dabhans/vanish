//! Where things live on this machine. Tests swap in a sandbox so that real
//! removals can run without touching the real system.

use crate::model::{Hive, RegPath};
use crate::sys;
use std::io;
use std::path::{Path, PathBuf};
use winreg::RegKey;
use winreg::enums::*;

#[derive(Clone, Debug)]
pub struct Dirs {
    pub windows: PathBuf,
    /// 64-bit first, then 32-bit.
    pub program_files: Vec<PathBuf>,
    pub program_data: PathBuf,
    pub users: PathBuf,
    pub profile: PathBuf,
    pub local: PathBuf,
    pub local_low: PathBuf,
    pub roaming: PathBuf,
    /// The "Programs" folders of the Start menu, per user and shared.
    pub start_menus: Vec<PathBuf>,
    pub desktops: Vec<PathBuf>,
    /// Documents, Downloads, Pictures and so on. Never touched.
    pub personal: Vec<PathBuf>,
    pub tasks: PathBuf,
    pub vault: PathBuf,
}

#[derive(Clone, Debug)]
enum Registry {
    Live,
    /// Vanish was elevated with another account; use the desktop user's hive.
    OtherUser(String),
    /// Both hives redirected below a key in HKCU.
    Sandbox(String),
}

#[derive(Clone, Debug)]
pub struct Env {
    pub dirs: Dirs,
    registry: Registry,
}

impl Env {
    /// The real machine, seen as the person sitting at the desktop.
    pub fn live() -> io::Result<Self> {
        use windows::Win32::UI::Shell::*;
        let desktop_user = sys::ShellUser::get();
        let token = desktop_user.as_ref().map(|u| u.token());
        let need = |id: &windows::core::GUID| {
            sys::known_folder(id, token)
                .ok_or_else(|| io::Error::other("Windows did not report a required system folder"))
        };
        let want = |ids: &[&windows::core::GUID]| -> Vec<PathBuf> {
            ids.iter().filter_map(|id| sys::known_folder(id, token)).collect()
        };

        let profile = need(&FOLDERID_Profile)?;
        let windows = need(&FOLDERID_Windows)?;
        let program_data = need(&FOLDERID_ProgramData)?;
        let mut personal = want(&[
            &FOLDERID_Documents,
            &FOLDERID_Downloads,
            &FOLDERID_Pictures,
            &FOLDERID_Music,
            &FOLDERID_Videos,
            &FOLDERID_SavedGames,
            &FOLDERID_Favorites,
            &FOLDERID_Contacts,
            &FOLDERID_PublicDocuments,
            &FOLDERID_PublicDownloads,
            &FOLDERID_PublicPictures,
            &FOLDERID_PublicMusic,
            &FOLDERID_PublicVideos,
            &FOLDERID_SkyDrive,
        ]);
        personal.extend(["Documents", "Downloads", ".ssh", ".gnupg"].map(|n| profile.join(n)));

        let registry = match &desktop_user {
            Some(u) if Some(&u.sid) != sys::own_sid().as_ref() => Registry::OtherUser(u.sid.clone()),
            _ => Registry::Live,
        };
        Ok(Self {
            dirs: Dirs {
                tasks: windows.join(r"System32\Tasks"),
                program_files: want(&[&FOLDERID_ProgramFilesX64, &FOLDERID_ProgramFilesX86]),
                users: need(&FOLDERID_UserProfiles)?,
                local: need(&FOLDERID_LocalAppData)?,
                local_low: need(&FOLDERID_LocalAppDataLow)?,
                roaming: need(&FOLDERID_RoamingAppData)?,
                start_menus: want(&[&FOLDERID_Programs, &FOLDERID_CommonPrograms]),
                desktops: want(&[&FOLDERID_Desktop, &FOLDERID_PublicDesktop]),
                vault: program_data.join(r"Vanish\Backups"),
                personal,
                windows,
                program_data,
                profile,
            },
            registry,
        })
    }

    /// A stand-in machine rooted at `root`, with its registry below
    /// `HKCU\Software\VanishSandbox\<name>`.
    pub fn sandbox(root: &Path, name: &str) -> Self {
        let profile = root.join(r"Users\Tester");
        let program_data = root.join("ProgramData");
        let roaming = profile.join(r"AppData\Roaming");
        let start = r"Microsoft\Windows\Start Menu\Programs";
        let dirs = Dirs {
            windows: root.join("Windows"),
            tasks: root.join(r"Windows\System32\Tasks"),
            program_files: vec![root.join("Program Files"), root.join("Program Files (x86)")],
            users: root.join("Users"),
            local: profile.join(r"AppData\Local"),
            local_low: profile.join(r"AppData\LocalLow"),
            start_menus: vec![roaming.join(start), program_data.join(start)],
            desktops: vec![profile.join("Desktop"), root.join(r"Users\Public\Desktop")],
            personal: vec![profile.join("Documents"), profile.join("Downloads")],
            vault: program_data.join(r"Vanish\Backups"),
            roaming,
            program_data,
            profile,
        };
        Self { dirs, registry: Registry::Sandbox(format!(r"Software\VanishSandbox\{name}")) }
    }

    pub fn is_sandbox(&self) -> bool {
        matches!(self.registry, Registry::Sandbox(_))
    }

    /// Vanish runs as someone other than the desktop user, so variables like
    /// `%APPDATA%` would expand to the wrong person's folders.
    pub fn is_other_user(&self) -> bool {
        matches!(self.registry, Registry::OtherUser(_))
    }

    fn locate(&self, p: &RegPath) -> (RegKey, String) {
        match (&self.registry, p.hive) {
            (Registry::Sandbox(base), Hive::Machine) => {
                (RegKey::predef(HKEY_CURRENT_USER), format!("{base}\\HKLM\\{}", p.path))
            }
            (Registry::Sandbox(base), Hive::User) => {
                (RegKey::predef(HKEY_CURRENT_USER), format!("{base}\\HKCU\\{}", p.path))
            }
            (Registry::OtherUser(sid), Hive::User) => {
                (RegKey::predef(HKEY_USERS), format!("{sid}\\{}", p.path))
            }
            (_, Hive::Machine) => (RegKey::predef(HKEY_LOCAL_MACHINE), p.path.clone()),
            (_, Hive::User) => (RegKey::predef(HKEY_CURRENT_USER), p.path.clone()),
        }
    }

    pub fn open(&self, p: &RegPath) -> io::Result<RegKey> {
        let (root, path) = self.locate(p);
        root.open_subkey_with_flags(path, KEY_READ)
    }

    pub fn open_write(&self, p: &RegPath) -> io::Result<RegKey> {
        let (root, path) = self.locate(p);
        root.open_subkey_with_flags(path, KEY_READ | KEY_WRITE)
    }

    pub fn create(&self, p: &RegPath) -> io::Result<RegKey> {
        let (root, path) = self.locate(p);
        root.create_subkey(path).map(|(key, _)| key)
    }

    /// Deletes a key and everything below it.
    pub fn delete_tree(&self, p: &RegPath) -> io::Result<()> {
        let (root, path) = self.locate(p);
        root.delete_subkey_all(path)
    }

    /// Deletes a key only if it has no subkeys.
    pub fn delete_leaf(&self, p: &RegPath) -> io::Result<()> {
        let (root, path) = self.locate(p);
        root.delete_subkey(path)
    }

    pub fn exists(&self, p: &RegPath) -> bool {
        self.open(p).is_ok()
    }

    pub fn subkeys(&self, p: &RegPath) -> Vec<String> {
        self.open(p).map(|k| k.enum_keys().flatten().collect()).unwrap_or_default()
    }

    pub fn read_string(&self, p: &RegPath, name: &str) -> Option<String> {
        self.open(p).ok()?.get_value::<String, _>(name).ok()
    }

    /// Every value of a key that can be read as text.
    pub fn string_values(&self, p: &RegPath) -> Vec<(String, String)> {
        let Ok(key) = self.open(p) else { return Vec::new() };
        key.enum_values()
            .flatten()
            .map(|(name, _)| {
                let text = key.get_value::<String, _>(&name).unwrap_or_default();
                (name, text)
            })
            .collect()
    }

    pub fn path_variable_key(hive: Hive) -> RegPath {
        match hive {
            Hive::User => RegPath::new(hive, "Environment"),
            Hive::Machine => {
                RegPath::new(hive, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")
            }
        }
    }
}
