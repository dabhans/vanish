//! Updates Vanish from its GitHub releases.
//!
//! Only on request, only over HTTPS and only from this one repository. The
//! download must match the SHA-256 that GitHub lists for it.

use serde::Deserialize;
use std::ffi::c_void;
use std::io;
use std::path::{Path, PathBuf};
use windows::Win32::Networking::WinHttp::*;
use windows::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};
use windows::core::{HSTRING, PCWSTR, w};

pub const REPO: &str = "dabhans/vanish";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The file each release has to contain.
const ASSET: &str = "Vanish.exe";
const LIMIT: usize = 100 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize)]
pub struct Asset {
    pub name: String,
    pub browser_download_url: String,
    #[serde(default)]
    pub size: u64,
    /// `sha256:<hex>`
    pub digest: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Release {
    pub tag_name: String,
    #[serde(default)]
    pub assets: Vec<Asset>,
}

impl Release {
    pub fn version(&self) -> &str {
        self.tag_name.trim_start_matches(['v', 'V'])
    }
}

/// The newest release, if it is newer than this one.
pub fn check() -> Result<Option<Release>, String> {
    let release = latest(REPO)?;
    Ok(is_newer(release.version(), VERSION).then_some(release))
}

pub fn latest(repo: &str) -> Result<Release, String> {
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    match get(&url, &|_| {})? {
        (200, body) => serde_json::from_slice(&body)
            .map_err(|_| "GitHub sent an answer Vanish does not understand.".into()),
        (404, _) => Err("No release has been published yet.".into()),
        (403 | 429, _) => Err("GitHub is limiting requests right now. Try again in an hour.".into()),
        (status, _) => Err(format!("GitHub answered with error {status}.")),
    }
}

/// Compares `1.10.0` with `1.9.2` number by number. Anything that is not a
/// plain version, such as a pre-release, does not count as newer.
fn is_newer(candidate: &str, current: &str) -> bool {
    let parse = |v: &str| v.split('.').map(|n| n.parse::<u64>().ok()).collect::<Option<Vec<_>>>();
    match (parse(candidate), parse(current)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

/// Downloads the release and puts it in place of the running exe. Returns the
/// exe to start. `step` gets the share done so far.
pub fn install(release: &Release, step: &dyn Fn(f32)) -> Result<PathBuf, String> {
    let asset = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(ASSET))
        .ok_or(format!("Release {} does not contain {ASSET}.", release.tag_name))?;
    let bytes = download(REPO, asset, step)?;
    if !bytes.starts_with(b"MZ") {
        return Err("The downloaded file is not a Windows program.".into());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    swap(&exe, &bytes).map_err(|e| format!("The update could not be put in place: {e}"))?;
    Ok(exe)
}

fn download(repo: &str, asset: &Asset, step: &dyn Fn(f32)) -> Result<Vec<u8>, String> {
    let home = format!("https://github.com/{repo}/releases/download/");
    if !asset.browser_download_url.to_lowercase().starts_with(&home.to_lowercase()) {
        return Err("The release points to a download outside its own repository.".into());
    }
    let digest = asset.digest.as_deref().and_then(|d| d.strip_prefix("sha256:"));
    let digest = digest.ok_or("GitHub lists no checksum for this file, so it was not downloaded.")?;
    let total = asset.size.max(1) as f32;
    let (status, bytes) =
        get(&asset.browser_download_url, &|n| step((n as f32 / total).min(1.0)))?;
    if status != 200 {
        return Err(format!("The download failed with error {status}."));
    }
    if !sha256(&bytes)?.eq_ignore_ascii_case(digest) {
        return Err("The download does not match its checksum, so it was thrown away.".into());
    }
    Ok(bytes)
}

fn beside(exe: &Path, extension: &str) -> PathBuf {
    exe.with_extension(extension)
}

/// Windows allows renaming a running exe, but not overwriting it.
fn swap(exe: &Path, bytes: &[u8]) -> io::Result<()> {
    let (new, old) = (beside(exe, "new.exe"), beside(exe, "old.exe"));
    std::fs::write(&new, bytes)?;
    std::fs::rename(exe, &old)?;
    std::fs::rename(&new, exe).inspect_err(|_| {
        // Never leave the user without a working copy.
        let _ = std::fs::rename(&old, exe);
    })
}

/// Removes the previous version after an update, once it has closed.
pub fn clean_up() {
    let Ok(old) = std::env::current_exe().map(|exe| beside(&exe, "old.exe")) else { return };
    if old.exists() {
        std::thread::spawn(move || {
            for _ in 0..20 {
                if std::fs::remove_file(&old).is_ok() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        });
    }
}

fn sha256(bytes: &[u8]) -> Result<String, String> {
    let mut hash = [0u8; 32];
    let status = unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, bytes, &mut hash) };
    if status.is_err() {
        return Err("Windows could not compute a checksum.".into());
    }
    Ok(hash.iter().map(|b| format!("{b:02x}")).collect())
}

// ---- WinHTTP --------------------------------------------------------------

struct Net(*mut c_void);
impl Drop for Net {
    fn drop(&mut self) {
        unsafe {
            let _ = WinHttpCloseHandle(self.0);
        }
    }
}

fn get(url: &str, step: &dyn Fn(usize)) -> Result<(u32, Vec<u8>), String> {
    let offline = |_| "GitHub could not be reached. Check your internet connection.".to_string();
    let (host, path) = url
        .strip_prefix("https://")
        .and_then(|r| r.split_once('/'))
        .ok_or("That is not a secure web address.")?;
    let open = |h: *mut c_void| {
        if h.is_null() { Err(offline(())) } else { Ok(Net(h)) }
    };
    unsafe {
        let session = open(WinHttpOpen(
            &HSTRING::from("Vanish-Updater"),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        ))?;
        let _ = WinHttpSetTimeouts(session.0, 10_000, 10_000, 15_000, 30_000);
        let connection = open(WinHttpConnect(session.0, &HSTRING::from(host), 443, 0))?;
        // Redirects from HTTPS to HTTP are refused by default.
        let request = open(WinHttpOpenRequest(
            connection.0,
            w!("GET"),
            &HSTRING::from(format!("/{path}")),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        ))?;
        WinHttpSendRequest(request.0, None, None, 0, 0, 0).map_err(|_| offline(()))?;
        WinHttpReceiveResponse(request.0, std::ptr::null_mut()).map_err(|_| offline(()))?;

        let mut status = 0u32;
        let mut len = 4u32;
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some((&raw mut status).cast()),
            &mut len,
            std::ptr::null_mut(),
        )
        .map_err(|_| offline(()))?;

        let mut body = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let mut read = 0;
            WinHttpReadData(request.0, chunk.as_mut_ptr().cast(), chunk.len() as u32, &mut read)
                .map_err(|_| "The connection was lost.".to_string())?;
            if read == 0 {
                return Ok((status, body));
            }
            body.extend_from_slice(&chunk[..read as usize]);
            if body.len() > LIMIT {
                return Err("The answer was far larger than expected.".into());
            }
            step(body.len());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions_by_number() {
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("1.0.0", "0.1.0"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.0.9", "0.1.0"));
        assert!(!is_newer("1.0.0-beta", "0.1.0"));
        assert!(!is_newer("", "0.1.0"));
    }

    #[test]
    fn hashes_like_everyone_else() {
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(sha256(b"abc").unwrap(), abc);
    }

    #[test]
    fn refuses_foreign_and_unverifiable_downloads() {
        let asset = |url: &str, digest: Option<&str>| Asset {
            name: ASSET.into(),
            browser_download_url: url.into(),
            size: 1,
            digest: digest.map(str::to_string),
        };
        let elsewhere = asset("https://example.com/Vanish.exe", Some("sha256:00"));
        assert!(download(REPO, &elsewhere, &|_| {}).unwrap_err().contains("outside"));
        let own = format!("https://github.com/{REPO}/releases/download/v9/Vanish.exe");
        assert!(download(REPO, &asset(&own, None), &|_| {}).unwrap_err().contains("checksum"));
    }

    #[test]
    fn swaps_the_exe_and_keeps_the_old_one_until_restart() {
        let dir = std::env::temp_dir().join(format!("vanish-swap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("Vanish.exe");
        std::fs::write(&exe, "one").unwrap();
        swap(&exe, b"two").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"two");
        assert_eq!(std::fs::read(dir.join("Vanish.old.exe")).unwrap(), b"one");
        assert!(!dir.join("Vanish.new.exe").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Needs the internet: `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn downloads_and_verifies_a_real_release() {
        let repo = "BurntSushi/ripgrep";
        let release = latest(repo).unwrap();
        let mut asset =
            release.assets.iter().filter(|a| a.digest.is_some()).min_by_key(|a| a.size).unwrap().clone();
        assert_eq!(download(repo, &asset, &|_| {}).unwrap().len() as u64, asset.size);
        asset.digest = Some(format!("sha256:{}", "0".repeat(64)));
        assert!(download(repo, &asset, &|_| {}).unwrap_err().contains("does not match"));
    }
}
