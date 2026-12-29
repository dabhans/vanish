fn main() {
    // Only the app itself: tests and examples must run without an admin prompt.
    // The version comes from Cargo.toml alone, which is also what updates compare.
    let version = std::env::var("CARGO_PKG_VERSION").expect("set by cargo");
    let numbers = format!("VERSION_NUMBERS={},0", version.replace('.', ","));
    let text = format!("VERSION_TEXT=\"{version}\"");
    embed_resource::compile_for("assets/vanish.rc", ["Vanish"], [numbers, text])
        .manifest_required()
        .expect("compile the icon, version and manifest");
    println!("cargo:rerun-if-changed=assets");
}
