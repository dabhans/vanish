//! Read-only look at this machine: `cargo run --example scan -- "App name"`.
//! Without a name, lists the installed apps.

use vanish::{env::Env, inventory, scan, uninstall};

fn main() {
    let env = Env::live().expect("read system folders");
    let start = std::time::Instant::now();
    let apps = inventory::list(&env);
    let listed = start.elapsed();
    let Some(name) = std::env::args().nth(1) else {
        for a in apps.iter().filter(|a| !a.hidden) {
            let dir = a.install_dir.as_ref().map(|d| d.display().to_string()).unwrap_or_default();
            let how = if a.dir_declared { " " } else { "~" };
            let cmd = uninstall::command(&env, a).unwrap_or_else(|e| format!("!! {e}"));
            println!("{}\n   {how}{dir}\n    {cmd}", a.name);
        }
        println!("\n{} entries in {listed:?}", apps.len());
        return;
    };
    let app = apps
        .iter()
        .find(|a| !a.hidden && a.name.to_lowercase().contains(&name.to_lowercase()))
        .expect("no app by that name");
    let start = std::time::Instant::now();
    let id = scan::Identity::new(&env, app);
    let r = scan::scan(&env, &id, &apps, &|_| {});
    println!("## {} ({:?})", app.name, start.elapsed());
    for i in &r.items {
        println!("[{}] {}  -- {}", if i.sure { "x" } else { " " }, i.target.label(), i.reason);
    }
    for (what, why) in &r.kept {
        println!(" kept {what}  -- {why}");
    }
}
