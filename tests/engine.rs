//! Runs real scans, removals and restores against a sandboxed machine: a temp
//! folder for the drives and a scratch key in HKCU for both registry hives.
//! Only things created here are ever removed.

use std::fs;
use std::path::{Path, PathBuf};
use vanish::env::Env;
use vanish::inventory;
use vanish::model::*;
use vanish::remove::{self, State};
use vanish::safety;
use vanish::scan::{self, Identity, ScanResult};
use winreg::RegKey;
use winreg::enums::*;

const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

struct Machine {
    env: Env,
    root: PathBuf,
    name: String,
}

impl Machine {
    fn new(name: &str) -> Self {
        let name = format!("{name}-{}", std::process::id());
        let root = std::env::temp_dir().join(format!("vanish-test-{name}"));
        let env = Env::sandbox(&root, &name);
        assert!(env.is_sandbox());
        let d = &env.dirs;
        for dir in d.program_files.iter().chain(&d.start_menus).chain(&d.desktops).chain(&d.personal) {
            fs::create_dir_all(dir).unwrap();
        }
        for dir in [&d.windows, &d.tasks, &d.local, &d.local_low, &d.roaming, &d.program_data] {
            fs::create_dir_all(dir).unwrap();
        }
        Self { env, root, name }
    }

    fn file(&self, p: impl AsRef<Path>, text: &str) -> PathBuf {
        let p = p.as_ref().to_path_buf();
        assert!(p.starts_with(&self.root));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, text).unwrap();
        p
    }

    fn set(&self, hive: Hive, key: &str, name: &str, value: &str) {
        self.env.create(&RegPath::new(hive, key)).unwrap().set_value(name, &value).unwrap();
    }

    fn app(&self, key: &str, name: &str, publisher: &str, dir: &Path) {
        let k = format!("{UNINSTALL}\\{key}");
        self.set(Hive::Machine, &k, "DisplayName", name);
        self.set(Hive::Machine, &k, "Publisher", publisher);
        self.set(Hive::Machine, &k, "InstallLocation", &dir.display().to_string());
        self.set(Hive::Machine, &k, "UninstallString", r"C:\none\uninstall.exe");
    }

    fn scan(&self, name: &str) -> ScanResult {
        let apps = inventory::list(&self.env);
        let app = apps.iter().find(|a| a.name == name).expect("app is listed");
        let id = Identity::new(&self.env, app);
        scan::scan(&self.env, &id, &apps, &|_| {})
    }

    fn pf(&self) -> PathBuf {
        self.env.dirs.program_files[0].clone()
    }

    /// Every file with its content and every registry value.
    fn snapshot(&self) -> Vec<String> {
        fn files(p: &Path, out: &mut Vec<String>) {
            for e in fs::read_dir(p).unwrap().flatten() {
                if e.path().is_dir() {
                    out.push(format!("{}\\", e.path().display()));
                    files(&e.path(), out);
                } else {
                    out.push(format!("{} = {:?}", e.path().display(), fs::read(e.path()).unwrap()));
                }
            }
        }
        fn keys(k: &RegKey, at: &str, out: &mut Vec<String>) {
            for (n, v) in k.enum_values().flatten() {
                out.push(format!("{at} [{n}] {:?} {:?}", v.vtype, v.bytes));
            }
            for n in k.enum_keys().flatten() {
                out.push(format!("{at}\\{n}"));
                keys(&k.open_subkey(&n).unwrap(), &format!("{at}\\{n}"), out);
            }
        }
        let mut out = Vec::new();
        files(&self.root, &mut out);
        let hive = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(format!(r"Software\VanishSandbox\{}", self.name));
        if let Ok(k) = hive {
            keys(&k, "", &mut out);
        }
        out.sort();
        out
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let _ = hkcu.delete_subkey_all(format!(r"Software\VanishSandbox\{}", self.name));
        let _ = hkcu.delete_subkey(r"Software\VanishSandbox");
    }
}

fn find<'a>(r: &'a ScanResult, text: &str) -> Option<&'a Leftover> {
    r.items.iter().find(|i| i.target.label().to_lowercase().ends_with(&text.to_lowercase()))
}

fn labels(r: &ScanResult) -> Vec<String> {
    r.items.iter().map(|i| format!("{} {}", i.sure, i.target.label())).collect()
}

#[track_caller]
fn sure(r: &ScanResult, text: &str) {
    match find(r, text) {
        Some(i) => assert!(i.sure, "{text} was found but is not marked sure"),
        None => panic!("{text} was not found in {:#?}", labels(r)),
    }
}

/// An app that left something in every place Vanish looks.
fn messy(m: &Machine) {
    use Hive::*;
    let cv = r"Software\Microsoft\Windows\CurrentVersion";
    let dir = m.pf().join(r"Contoso\PhotoBox");
    let exe = m.file(dir.join("photobox.exe"), "exe").display().to_string();
    let dll = m.file(dir.join(r"plugins\a.dll"), "dll").display().to_string();
    let open = format!("\"{exe}\" \"%1\"");
    m.app("PhotoBox_is1", "Contoso PhotoBox 4.2", "Contoso Ltd.", &dir);
    m.file(m.env.dirs.roaming.join(r"Contoso\PhotoBox\settings.ini"), "x=1");
    m.file(m.env.dirs.local.join(r"Contoso PhotoBox\cache.bin"), "cache");
    m.set(User, r"Software\Contoso\PhotoBox", "Theme", "dark");
    m.set(Machine, &format!(r"{cv}\App Paths\photobox.exe"), "", &exe);
    m.set(User, &format!(r"{cv}\Run"), "PhotoBox", &format!("\"{exe}\" --tray"));
    m.set(User, &format!(r"{cv}\Run"), "Unrelated", r"C:\Other\o.exe");
    m.set(User, &format!(r"{cv}\Explorer\StartupApproved\Run"), "PhotoBox", "on");
    m.set(Machine, r"SOFTWARE\Classes\PhotoBox.Image\shell\open\command", "", &open);
    m.set(Machine, r"SOFTWARE\Classes\.png\OpenWithProgids", "PhotoBox.Image", "");
    m.set(Machine, r"SOFTWARE\Classes\.png\OpenWithProgids", "Other.Image", "");
    let guid = "{11111111-2222-3333-4444-555555555555}";
    m.set(Machine, &format!(r"SOFTWARE\Classes\CLSID\{guid}\InprocServer32"), "", &dll);
    m.set(Machine, r"SOFTWARE\Classes\*\shellex\ContextMenuHandlers\PhotoBox", "", guid);
    m.set(Machine, r"SOFTWARE\Classes\Directory\shell\PhotoBox\command", "", &open);
    let rule = format!("v2.30|Action=Allow|App={exe}|Name=PhotoBox|");
    m.set(Machine, safety::FIREWALL_RULES, "{rule}", &rule);
    let service = format!("{}\\PhotoBoxSync", safety::SERVICES);
    m.set(Machine, &service, "ImagePath", &format!("\"{exe}\" --service"));
    m.env.create(&RegPath::new(Machine, service)).unwrap().set_value("Type", &0x10u32).unwrap();
    m.set(User, "Environment", "Path", &format!(r"C:\Keep;{};C:\AlsoKeep", dir.display()));
    let task = format!("<Task><Command>{exe}</Command></Task>");
    m.file(m.env.dirs.tasks.join("PhotoBox Update"), &task);
}

#[test]
fn finds_leftovers_everywhere_and_restores_them_exactly() {
    let m = Machine::new("roundtrip");
    messy(&m);
    let before = m.snapshot();
    let r = m.scan("Contoso PhotoBox 4.2");
    for expected in [
        r"Program Files\Contoso\PhotoBox",
        r"Roaming\Contoso\PhotoBox",
        r"Local\Contoso PhotoBox",
        r"HKCU\Software\Contoso\PhotoBox",
        r"Uninstall\PhotoBox_is1",
        r"App Paths\photobox.exe",
        r"CurrentVersion\Run → PhotoBox",
        r"StartupApproved\Run → PhotoBox",
        r"Classes\PhotoBox.Image",
        r"OpenWithProgids → PhotoBox.Image",
        r"CLSID\{11111111-2222-3333-4444-555555555555}",
        r"ContextMenuHandlers\PhotoBox",
        r"Directory\shell\PhotoBox",
        r"FirewallRules → {rule}",
        "Service PhotoBoxSync",
        r"Scheduled task \PhotoBox Update",
    ] {
        sure(&r, expected);
    }
    assert!(r.items.iter().any(|i| matches!(&i.target, Target::PathEntry { .. }) && i.sure));
    assert!(find(&r, "Unrelated").is_none());
    assert!(find(&r, "Other.Image").is_none());

    let all: Vec<Leftover> = r.items.iter().filter(|i| i.sure).cloned().collect();
    let mut backup = remove::remove(&m.env, "PhotoBox", &all, true, &|_, _| {}).unwrap();
    assert_eq!(backup.failures().collect::<Vec<_>>(), []);
    let traces: Vec<String> = m
        .snapshot()
        .into_iter()
        .filter(|l| !l.contains(r"Vanish\Backups") && l.to_lowercase().contains("photobox"))
        // The test's own folder and key names do not contain the app's name.
        .collect();
    assert!(traces.is_empty(), "still there: {traces:#?}");
    // Emptied publisher folders go too; unrelated entries stay.
    assert!(!m.pf().join("Contoso").exists());
    assert!(!m.env.exists(&RegPath::new(Hive::User, r"Software\Contoso")));
    let path = || m.env.read_string(&Env::path_variable_key(Hive::User), "Path").unwrap();
    assert_eq!(path(), r"C:\Keep;C:\AlsoKeep");
    assert_eq!(remove::backups(&m.env).len(), 1);

    assert_eq!(remove::restore(&m.env, &mut backup).unwrap(), []);
    // A restored PATH entry goes to the end; its old position is not kept.
    let normal = |v: Vec<String>| -> Vec<String> {
        v.into_iter().filter(|l| !l.contains("[Path]")).collect()
    };
    assert_eq!(normal(m.snapshot()), normal(before));
    assert!(path().contains(r"Contoso\PhotoBox"));
}

#[test]
fn keeps_what_other_apps_use() {
    let m = Machine::new("shared");
    let suite = m.pf().join("Fabrikam");
    m.file(suite.join(r"Editor\editor.exe"), "e");
    m.file(suite.join(r"Viewer\viewer.exe"), "v");
    m.app("Editor", "Fabrikam Editor", "Fabrikam Inc.", &suite.join("Editor"));
    m.app("Viewer", "Fabrikam Viewer", "Fabrikam Inc.", &suite.join("Viewer"));
    m.set(Hive::User, r"Software\Fabrikam\Viewer", "a", "1");
    m.set(Hive::User, r"Software\Fabrikam\Editor", "a", "1");
    let r = m.scan("Fabrikam Editor");
    sure(&r, r"Program Files\Fabrikam\Editor");
    assert!(!r.items.iter().any(|i| i.target.label().contains("Viewer")), "{:#?}", labels(&r));
    assert!(find(&r, r"Program Files\Fabrikam").is_none());
    assert!(find(&r, r"Software\Fabrikam").is_none());

    // A launcher whose folder holds another installed app.
    let hub = m.pf().join("GameHub");
    m.file(hub.join("hub.exe"), "h");
    let racer = m.file(hub.join(r"library\Racer\racer.exe"), "r");
    m.app("GameHub", "GameHub", "Hub Co", &hub);
    m.app("Racer", "Racer", "Speedy", &hub.join(r"library\Racer"));
    let run = r"Software\Microsoft\Windows\CurrentVersion\Run";
    m.set(Hive::User, run, "Racer", &racer.display().to_string());
    let r = m.scan("GameHub");
    assert!(find(&r, r"Program Files\GameHub").is_none());
    assert!(r.kept.iter().any(|(p, why)| p.ends_with("GameHub") && why.contains("Racer")));
    assert!(find(&r, r"Run → Racer").is_none());
    // The game itself can still be removed from inside the launcher.
    sure(&m.scan("Racer"), r"library\Racer");
}

#[test]
fn similar_names_and_weak_matches_are_not_ticked() {
    let m = Machine::new("names");
    m.file(m.pf().join(r"Git\git.exe"), "g");
    m.app("Git_is1", "Git", "The Git Development Community", &m.pf().join("Git"));
    m.file(m.env.dirs.local.join(r"GitHub Desktop\x"), "x");
    m.file(m.env.dirs.roaming.join(r"GitKraken\x"), "x");
    let r = m.scan("Git");
    assert!(find(&r, "GitHub Desktop").is_none() && find(&r, "GitKraken").is_none());

    // `Code` is only the program's name, not the product's.
    m.file(m.pf().join(r"Wonder Editor\code.exe"), "c");
    m.app("Wonder", "Wonder Editor", "Acme", &m.pf().join("Wonder Editor"));
    m.file(m.env.dirs.roaming.join(r"Code\settings.json"), "{}");
    assert!(!find(&m.scan("Wonder Editor"), r"Roaming\Code").expect("offered").sure);

    // Two versions side by side.
    m.file(m.pf().join(r"Paint 1\p.exe"), "1");
    m.file(m.pf().join(r"Paint 2\p.exe"), "2");
    m.app("P1", "PaintPro 1.0", "Z", &m.pf().join("Paint 1"));
    m.app("P2", "PaintPro 2.0", "Z", &m.pf().join("Paint 2"));
    m.file(m.env.dirs.roaming.join(r"PaintPro\brushes"), "b");
    assert!(!find(&m.scan("PaintPro 1.0"), r"Roaming\PaintPro").expect("offered").sure);
}

#[test]
fn a_hostile_install_location_never_becomes_a_candidate() {
    let m = Machine::new("hostile");
    let d = &m.env.dirs;
    m.file(d.personal[0].join("thesis.docx"), "years of work");
    let places = [
        d.windows.clone(),
        d.program_files[0].clone(),
        d.program_data.clone(),
        d.profile.clone(),
        d.roaming.clone(),
        d.personal[0].clone(),
        d.desktops[0].clone(),
        m.root.clone(),
    ];
    for (i, dir) in places.iter().enumerate() {
        assert!(safety::check(&m.env, &Target::Path(dir.clone())).is_err(), "{}", dir.display());
        let name = format!("Hostile{i} App");
        m.app(&format!("H{i}"), &name, "Evil", dir);
        let r = m.scan(&name);
        assert!(!r.items.iter().any(|i| i.target == Target::Path(dir.clone())), "{}", dir.display());
    }
}

#[test]
fn junctions_are_removed_without_touching_their_destination() {
    let m = Machine::new("junction");
    let precious = m.file(m.env.dirs.personal[0].join("photo.jpg"), "memories");
    let dir = m.pf().join("Linker");
    m.file(dir.join("linker.exe"), "l");
    let link = dir.join("docs");
    let made = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(&m.env.dirs.personal[0])
        .output()
        .unwrap();
    assert!(made.status.success());
    // Reaching documents through the junction is refused.
    assert!(safety::check(&m.env, &Target::Path(link.join("photo.jpg"))).is_err());

    // The same without a backup, where deleting is final.
    let other = m.pf().join("Other");
    let made = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(m.file(other.join("o.exe"), "o").with_file_name("docs"))
        .arg(&m.env.dirs.personal[0])
        .output()
        .unwrap();
    assert!(made.status.success());
    m.app("Other", "Other", "O", &other);
    let r = m.scan("Other");
    remove::remove(&m.env, "Other", &r.items, false, &|_, _| {}).unwrap();
    assert!(!other.exists() && precious.exists(), "deleting followed the junction");

    m.app("Linker", "Linker", "L", &dir);
    let r = m.scan("Linker");
    let backup = remove::remove(&m.env, "Linker", &r.items, true, &|_, _| {}).unwrap();
    assert!(!dir.exists() && precious.exists());
    remove::delete_backup(&m.env, &backup).unwrap();
    assert!(precious.exists(), "deleting the backup followed the junction");
    assert!(!m.env.dirs.vault.exists());
}

#[test]
fn a_locked_file_never_costs_data() {
    use std::os::windows::fs::OpenOptionsExt;
    let m = Machine::new("locked");
    let dir = m.pf().join("Locky");
    m.file(dir.join("a.txt"), "a");
    let held = m.file(dir.join("held.txt"), "held");
    m.file(dir.join(r"z\z.txt"), "z");
    m.app("Locky", "Locky", "L", &dir);
    let r = m.scan("Locky");
    let item: Vec<Leftover> =
        r.items.iter().filter(|i| i.target == Target::Path(dir.clone())).cloned().collect();
    assert_eq!(item.len(), 1);
    let contents = || ["a.txt", "held.txt", r"z\z.txt"].map(|f| fs::read_to_string(dir.join(f)).ok());
    let intact = ["a", "held", "z"].map(|s| Some(s.to_string()));

    // Nobody may read it: no backup possible, so nothing may be deleted.
    let lock = fs::OpenOptions::new().read(true).share_mode(0).open(&held).unwrap();
    let b = remove::remove(&m.env, "Locky", &item, true, &|_, _| {}).unwrap();
    assert_eq!((b.removed(), b.failures().count()), (0, 1));
    drop(lock);
    assert_eq!(contents(), intact);

    // Readable but not deletable. Scheduling for restart needs admin rights:
    // with them it is pending, without them everything is put back.
    let lock = fs::OpenOptions::new().read(true).share_mode(1).open(&held).unwrap();
    let mut b = remove::remove(&m.env, "Locky", &item, true, &|_, _| {}).unwrap();
    drop(lock);
    if b.entries[0].state == State::AtRestart {
        assert!(remove::restore(&m.env, &mut b).unwrap()[0].1.contains("Restart"));
    } else {
        assert!(matches!(b.entries[0].state, State::Failed(_)), "{:?}", b.entries[0].state);
        assert_eq!(contents(), intact);
    }

    // Without a backup the rest goes, and what stayed is reported.
    let lock = fs::OpenOptions::new().read(true).share_mode(1).open(&held).unwrap();
    let b = remove::remove(&m.env, "Locky", &item, false, &|_, _| {}).unwrap();
    drop(lock);
    assert!(held.exists() && !dir.join("a.txt").exists());
    assert!(!matches!(b.entries[0].state, State::Removed), "{:?}", b.entries[0].state);
}

#[test]
fn restoring_never_overwrites_and_survives_interruption() {
    let m = Machine::new("restore");
    let dir = m.pf().join("Again");
    m.file(dir.join("f.txt"), "old");
    m.app("Again", "Again", "A", &dir);
    let r = m.scan("Again");
    let mut b = remove::remove(&m.env, "Again", &r.items, true, &|_, _| {}).unwrap();
    m.file(dir.join("f.txt"), "new");
    assert_eq!(remove::restore(&m.env, &mut b).unwrap().len(), 1);
    assert_eq!(fs::read_to_string(dir.join("f.txt")).unwrap(), "new");

    // The refused item stays in the backup and works once the way is clear,
    // even if Vanish was killed between moving the folder and noting it.
    fs::remove_dir_all(&dir).unwrap();
    let mut b = remove::backups(&m.env).remove(0);
    for e in &mut b.entries {
        if matches!(e.target, Target::Path(_)) {
            e.state = State::Started;
        }
    }
    assert_eq!(remove::restore(&m.env, &mut b).unwrap(), []);
    assert_eq!(fs::read_to_string(dir.join("f.txt")).unwrap(), "old");
    assert!(remove::backups(&m.env).is_empty());
}

/// Many uninstallers start a copy of themselves and exit at once.
#[test]
fn waits_for_what_the_uninstaller_starts() {
    use std::time::{Duration, Instant};
    let m = Machine::new("wait");
    m.app("Slow", "Slow App", "S", &m.pf().join("Slow"));
    let cmd = std::env::var("SystemRoot").unwrap() + r"\System32\cmd.exe";
    let line = format!("\"{cmd}\" /c start /b ping -n 3 127.0.0.1 >nul");
    m.set(Hive::Machine, &format!(r"{UNINSTALL}\Slow"), "UninstallString", &line);
    let app = inventory::list(&m.env).into_iter().find(|a| a.name == "Slow App").unwrap();

    let start = Instant::now();
    let running = vanish::uninstall::start(&m.env, &app).unwrap();
    while running.is_active() && start.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let took = start.elapsed();
    assert!(took > Duration::from_millis(1500), "did not wait for the child: {took:?}");
    assert!(took < Duration::from_secs(20), "never noticed the end");
    assert!(vanish::uninstall::still_registered(&m.env, &app));
}

#[test]
fn deleting_without_a_backup_keeps_nothing() {
    let m = Machine::new("final");
    messy(&m);
    let r = m.scan("Contoso PhotoBox 4.2");
    let sure: Vec<Leftover> = r.items.into_iter().filter(|i| i.sure).collect();
    let b = remove::remove(&m.env, "PhotoBox", &sure, false, &|_, _| {}).unwrap();
    assert_eq!(b.failures().collect::<Vec<_>>(), []);
    assert_eq!(b.removed(), sure.len());
    assert!(!m.env.dirs.vault.exists() && remove::backups(&m.env).is_empty());
    let left: Vec<_> =
        m.snapshot().into_iter().filter(|l| l.to_lowercase().contains("photobox")).collect();
    assert!(left.is_empty(), "{left:#?}");
}

#[test]
fn finds_registry_entries_of_vanished_programs_only() {
    use Hive::*;
    let m = self::Machine::new("orphans");
    let cv = r"Software\Microsoft\Windows\CurrentVersion";
    let here = m.file(m.pf().join(r"Here\here.exe"), "h").display().to_string();
    let gone = m.pf().join(r"Gone\gone.exe").display().to_string();
    m.app("Here", "Here App", "Here Inc", &m.pf().join("Here"));
    for (name, exe) in [("Here", &here), ("Gone", &gone)] {
        m.set(User, &format!(r"{cv}\Run"), name, &format!("\"{exe}\" -x"));
        m.set(Machine, &format!(r"{cv}\App Paths\{name}.exe"), "", exe);
        m.set(Machine, &format!(r"SOFTWARE\Classes\{name}.Doc\shell\open\command"), "", &format!("\"{exe}\" \"%1\""));
        m.set(Machine, safety::FIREWALL_RULES, name, &format!("v2|App={exe}|"));
        m.set(User, safety::MUI_CACHE, &format!("{exe}.FriendlyAppName"), name);
        m.set(User, &format!(r"Software\{name} Inc"), "a", "1");
    }
    // Cannot be judged, so must not be listed.
    m.set(User, &format!(r"{cv}\Run"), "Network", r"\\server\share\x.exe");
    m.set(User, &format!(r"{cv}\Run"), "NoDrive", r"Q:\stick\x.exe");
    m.set(User, &format!(r"{cv}\Run"), "Bare", "rundll32.exe x");
    let windows = m.env.dirs.windows.join(r"System32\optional.exe").display().to_string();
    m.set(User, &format!(r"{cv}\Run"), "Windows", &windows);
    m.set(Machine, r"SOFTWARE\RegisteredApplications", "AppXabc", r"Software\Nowhere");

    let r = vanish::orphans::scan(&m.env, &|_| {});
    for expected in [r"Run → Gone", r"App Paths\Gone.exe", "Gone.Doc", "FirewallRules → Gone", "gone.exe.FriendlyAppName"] {
        sure(&r, expected);
    }
    assert!(!find(&r, r"Software\Gone Inc").expect("offered").sure);
    assert_eq!(r.items.len(), 6, "{:#?}", labels(&r));
}

#[test]
fn appdata_folders_are_offered_but_never_ticked() {
    use std::time::{Duration, SystemTime};
    let m = Machine::new("appdata");
    let old = SystemTime::now() - Duration::from_secs(400 * 86_400);
    let aged = |p: PathBuf| {
        fs::OpenOptions::new().write(true).open(p).unwrap().set_modified(old).unwrap()
    };
    let d = &m.env.dirs;
    m.file(m.pf().join(r"Wonder Editor\code.exe"), "c");
    m.app("Wonder", "Wonder Editor", "Acme", &m.pf().join("Wonder Editor"));
    aged(m.file(d.roaming.join(r"OldGame\save.dat"), "save"));
    aged(m.file(d.roaming.join(r"Code\settings.json"), "{}"));
    aged(m.file(d.local.join(r"Microsoft\x"), "x"));
    m.file(d.local.join(r"FreshTool\log.txt"), "now");
    aged(m.file(d.local.join(r"PathTool\tool.exe"), "t"));
    m.set(Hive::User, "Environment", "Path", &d.local.join("PathTool").display().to_string());

    let r = vanish::orphans::scan_appdata(&m.env, &|_| {});
    assert_eq!(labels(&r), [format!("false {}", d.roaming.join("OldGame").display())]);
    let kept: Vec<_> = r.kept.iter().map(|(k, _)| k.rsplit('\\').next().unwrap()).collect();
    assert_eq!(kept, ["FreshTool", "PathTool"]);
}
