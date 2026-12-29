# Vanish

Uninstalls Windows software and removes what it leaves behind: files, folders, registry entries, shortcuts, services, scheduled tasks, startup entries, firewall rules and PATH entries.

One exe, about 6 MB, nothing to install. Windows 10 or 11, 64-bit. It asks for administrator rights, because Program Files and the machine-wide registry cannot be cleaned without them.

**[Download Vanish.exe](https://github.com/dabhans/vanish/releases/latest/download/Vanish.exe)**

The exe is not signed, so Windows may warn about an unknown publisher the first time.

## How it works

1. **Uninstall.** Vanish notes what the app consists of, then runs the app's own uninstaller.
2. **Scan.** It looks for anything pointing into the app's folder or carrying its full name. Those are ticked. Weaker matches are listed separately and left unticked.
3. **Remove.** Everything ticked is moved into a backup first. Undo it from the result screen or later from *Backups*. Deleting the backup is what frees the space. Untick *Make a backup first* to delete for good instead.

Two more sections clean up after apps that are already gone:

- **Registry** lists entries whose program no longer exists. Settings of apps that are not installed are listed too, unticked.
- **AppData** lists folders no installed app seems to own, with their size and last change. Nothing is ticked, because portable apps and games keep settings and saves there.

**Settings** checks for updates, only when asked.

Backups are in `C:\ProgramData\Vanish`, or in `Vanish Backups` on the drive the files came from.

## What it will not touch

Windows' own folders and registry keys, drivers, your documents, other people's profiles, and anything another installed app still uses. The rules are in `src/safety.rs` and are checked again right before every removal.

Microsoft Store apps are not listed.

## Build

    powershell -ExecutionPolicy Bypass -File release.ps1    # target\release\Vanish.exe
    cargo test                                  # removals run in a sandbox, not on your system
    cargo run --example scan -- "App name"      # read-only
    cargo run --example orphans -- registry     # read-only, or: appdata

`cargo build --release` works too, but leaves your Windows user name in the exe. `release.ps1` keeps it out.

## Publish an update

1. Raise `version` in `Cargo.toml` and run `release.ps1`.
2. Create a release on `github.com/dabhans/vanish` with the tag `v` plus that version, such as `v0.2.0`.
3. Attach the exe under the name `Vanish.exe`.

Vanish compares the tag with its own version, downloads the exe over HTTPS and checks it against the SHA-256 that GitHub lists. The repository has to be public. Its address is `REPO` in `src/update.rs`.

| File | Job |
| --- | --- |
| `src/inventory.rs` | Lists installed apps and works out where they live |
| `src/scan.rs` | Finds leftovers |
| `src/orphans.rs` | Finds what earlier apps left in the registry and AppData |
| `src/safety.rs` | Decides what may be removed |
| `src/remove.rs` | Backs up, removes, restores |
| `src/uninstall.rs` | Runs an app's uninstaller and waits for it |
| `src/update.rs` | Updates from GitHub releases |
| `src/ui.rs`, `src/theme.rs`, `src/chrome.rs` | The window, its look and its title bar |

Made by dabhans.
