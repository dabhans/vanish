use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Hive {
    Machine,
    User,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RegPath {
    pub hive: Hive,
    /// Path below the hive, e.g. `SOFTWARE\Contoso`.
    pub path: String,
}

impl RegPath {
    pub fn new(hive: Hive, path: impl Into<String>) -> Self {
        Self { hive, path: path.into() }
    }

    pub fn join(&self, child: &str) -> Self {
        Self::new(self.hive, format!("{}\\{child}", self.path))
    }

    pub fn parent(&self) -> Option<Self> {
        let (parent, _) = self.path.rsplit_once('\\')?;
        Some(Self::new(self.hive, parent))
    }

    pub fn leaf(&self) -> &str {
        self.path.rsplit('\\').next().unwrap_or(&self.path)
    }
}

impl std::fmt::Display for RegPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hive = match self.hive {
            Hive::Machine => "HKLM",
            Hive::User => "HKCU",
        };
        write!(f, "{hive}\\{}", self.path)
    }
}

/// One entry from the Windows "installed apps" registry lists.
#[derive(Clone, Debug)]
pub struct App {
    pub key: RegPath,
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub install_dir: Option<PathBuf>,
    /// The app stated its folder itself, as opposed to Vanish inferring it.
    pub dir_declared: bool,
    pub icon: String,
    pub uninstall: String,
    pub size_kb: u64,
    /// `YYYYMMDD` as Windows stores it, or empty.
    pub installed_on: String,
    /// Not shown by Windows either: components, patches, drivers' helpers.
    pub hidden: bool,
    pub msi_code: Option<String>,
}

/// Something Vanish can remove.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Target {
    Path(PathBuf),
    Key(RegPath),
    Value { key: RegPath, name: String },
    /// One folder inside the PATH environment variable.
    PathEntry { hive: Hive, entry: String },
    Service(String),
    Task(String),
}

impl Target {
    pub fn label(&self) -> String {
        match self {
            Target::Path(p) => p.display().to_string(),
            Target::Key(k) => k.to_string(),
            Target::Value { key, name } => format!("{key} → {name}"),
            Target::PathEntry { hive: Hive::Machine, entry } => format!("System PATH → {entry}"),
            Target::PathEntry { hive: Hive::User, entry } => format!("User PATH → {entry}"),
            Target::Service(name) => format!("Service {name}"),
            Target::Task(name) => format!("Scheduled task {name}"),
        }
    }

    /// True when removing `self` also removes `other`.
    pub fn contains(&self, other: &Target) -> bool {
        match (self, other) {
            (Target::Path(a), Target::Path(b)) => within(b, a),
            (Target::Key(a), Target::Key(b)) | (Target::Key(a), Target::Value { key: b, .. }) => {
                a.hive == b.hive && within_str(&b.path.to_lowercase(), &a.path.to_lowercase())
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Group {
    Files,
    Shortcuts,
    Background,
    Registry,
    System,
    // The Registry section sorts its findings more finely.
    Listed,
    Types,
    Menus,
    Firewall,
    Settings,
    History,
}

impl Group {
    pub const ALL: [Group; 11] = [
        Group::Files,
        Group::Shortcuts,
        Group::Background,
        Group::Registry,
        Group::System,
        Group::Listed,
        Group::Types,
        Group::Menus,
        Group::Firewall,
        Group::Settings,
        Group::History,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Group::Files => "Files and folders",
            Group::Shortcuts => "Shortcuts",
            Group::Background => "Startup, services and tasks",
            Group::Registry => "Registry",
            Group::System => "PATH and firewall",
            Group::Listed => "List of installed apps",
            Group::Types => "File types and components",
            Group::Menus => "Right-click menus",
            Group::Firewall => "Firewall rules",
            Group::Settings => "App settings",
            Group::History => "Records of programs once opened",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Leftover {
    pub target: Target,
    pub group: Group,
    pub reason: String,
    /// Tied to the app by location or full name. Everything else needs a human look.
    pub sure: bool,
    pub size: u64,
}

/// Lowercase, backslashes only, no trailing separator or `\\?\` prefix.
pub fn norm_path(p: &Path) -> String {
    let s = p.to_string_lossy().replace('/', "\\").to_lowercase();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    s.trim_end_matches('\\').to_string()
}

/// `child` equals `parent` or lies below it. Both must already be normalised.
pub fn within_str(child: &str, parent: &str) -> bool {
    !parent.is_empty()
        && child.strip_prefix(parent).is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}

pub fn within(child: &Path, parent: &Path) -> bool {
    within_str(&norm_path(child), &norm_path(parent))
}
