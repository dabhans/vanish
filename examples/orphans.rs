//! Read-only: lists what earlier apps left behind.
//! `cargo run --example orphans -- registry` or `-- appdata`.

use vanish::{env::Env, orphans};

fn main() {
    let env = Env::live().expect("read system folders");
    let start = std::time::Instant::now();
    let r = match std::env::args().nth(1).as_deref() {
        Some("appdata") => orphans::scan_appdata(&env, &|_| {}),
        _ => orphans::scan(&env, &|_| {}),
    };
    for i in &r.items {
        let tick = if i.sure { "x" } else { " " };
        println!("[{tick}] {:?} | {} | {} | {} KB", i.group, i.target.label(), i.reason, i.size / 1024);
    }
    for (what, why) in &r.kept {
        println!("kept {what} | {why}");
    }
    println!("{} entries in {:?}", r.items.len(), start.elapsed());
}
