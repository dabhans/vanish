//! Thin wrappers over the Win32 calls Vanish needs.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::Com::*;
use windows::Win32::System::Diagnostics::ToolHelp::*;
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::Services::*;
use windows::Win32::System::SystemInformation::GetLocalTime;
use windows::Win32::System::Threading::*;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{GUID, HSTRING, Interface, PCWSTR, PWSTR, w};

pub fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub fn to_io(e: windows::core::Error) -> io::Error {
    // Unwrap HRESULT_FROM_WIN32 so io::Error can print the usual message.
    let code = e.code().0 as u32;
    if code & 0xFFFF_0000 == 0x8007_0000 {
        io::Error::from_raw_os_error((code & 0xFFFF) as i32)
    } else {
        io::Error::other(e.message())
    }
}

/// Closes a kernel handle when dropped.
pub struct Owned(pub HANDLE);
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}
unsafe impl Send for Owned {}

// ---- identity -------------------------------------------------------------

/// The account that owns the desktop. Differs from ours when a standard user
/// typed an administrator's password into the elevation prompt.
pub struct ShellUser {
    token: Owned,
    pub sid: String,
}

impl ShellUser {
    pub fn get() -> Option<Self> {
        unsafe {
            let mut pid = 0;
            GetWindowThreadProcessId(GetShellWindow(), Some(&mut pid));
            if pid == 0 {
                return None;
            }
            let process = Owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?);
            let mut token = HANDLE::default();
            OpenProcessToken(process.0, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE, &mut token)
                .ok()?;
            let token = Owned(token);
            let sid = token_sid(token.0)?;
            Some(Self { token, sid })
        }
    }

    pub fn token(&self) -> HANDLE {
        self.token.0
    }
}

pub fn own_sid() -> Option<String> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
        token_sid(Owned(token).0)
    }
}

unsafe fn token_sid(token: HANDLE) -> Option<String> {
    unsafe {
        let mut len = 0;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        // u64 storage keeps the struct inside aligned.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr().cast()), len, &mut len).ok()?;
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        sid_string(user.User.Sid)
    }
}

unsafe fn sid_string(sid: PSID) -> Option<String> {
    unsafe {
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(sid, &mut text).ok()?;
        let s = text.to_string().ok();
        let _ = LocalFree(Some(HLOCAL(text.0.cast())));
        s
    }
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let token = Owned(token);
        let mut info = TOKEN_ELEVATION::default();
        let mut len = 0;
        GetTokenInformation(
            token.0,
            TokenElevation,
            Some((&raw mut info).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
        .is_ok()
            && info.TokenIsElevated != 0
    }
}

// ---- paths ----------------------------------------------------------------

pub fn known_folder(id: &GUID, token: Option<HANDLE>) -> Option<PathBuf> {
    unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, token).ok()?;
        let s = p.to_string().ok();
        CoTaskMemFree(Some(p.0.cast()));
        s.map(PathBuf::from)
    }
}

/// Replaces `%NAME%` references.
pub fn expand(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    unsafe {
        let src = HSTRING::from(s);
        let len = ExpandEnvironmentStringsW(&src, None);
        let mut buf = vec![0u16; len as usize];
        if len == 0 || ExpandEnvironmentStringsW(&src, Some(&mut buf)) == 0 {
            return s.to_string();
        }
        from_wide(&buf)
    }
}

/// The 8.3 spelling (`C:\PROGRA~1\...`), which some installers write.
pub fn short_path(p: &Path) -> Option<String> {
    unsafe {
        let src = HSTRING::from(p.as_os_str());
        let len = GetShortPathNameW(&src, None);
        let mut buf = vec![0u16; len as usize];
        if len == 0 || GetShortPathNameW(&src, Some(&mut buf)) == 0 {
            return None;
        }
        Some(from_wide(&buf))
    }
}

/// Is this path on a built-in drive that is there right now? A file missing
/// from an unplugged or network drive is not gone.
pub fn on_fixed_drive(p: &Path) -> bool {
    let root: String = p.to_string_lossy().chars().take(2).chain(['\\']).collect();
    // 3 is DRIVE_FIXED.
    unsafe { GetDriveTypeW(&HSTRING::from(root)) == 3 }
}

pub fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

/// Creates a folder only administrators can write to, or checks that an
/// existing one is ours. Backups get restored with admin rights, so nobody
/// else may be able to plant files there.
pub fn create_admin_dir(p: &Path) -> io::Result<()> {
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            1,
            &mut sd,
            None,
        )
        .map_err(to_io)?;
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        let made = CreateDirectoryW(&HSTRING::from(p.as_os_str()), Some(&attrs));
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        match made.map_err(to_io) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let meta = std::fs::symlink_metadata(p)?;
        let trusted = ["S-1-5-32-544", "S-1-5-18"];
        if is_reparse_point(&meta) || !owner(p).is_some_and(|o| trusted.contains(&o.as_str())) {
            return Err(io::Error::other(format!(
                "{} already exists but was not created by Vanish as administrator. Delete that folder and try again.",
                p.display()
            )));
        }
        Ok(())
    }
}

unsafe fn owner(p: &Path) -> Option<String> {
    unsafe {
        let mut sid = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let err = GetNamedSecurityInfoW(
            &HSTRING::from(p.as_os_str()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut sid),
            None,
            None,
            None,
            &mut sd,
        );
        if err != ERROR_SUCCESS {
            return None;
        }
        let s = sid_string(sid);
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        s
    }
}

pub fn delete_at_restart(p: &Path) -> io::Result<()> {
    unsafe {
        MoveFileExW(&HSTRING::from(p.as_os_str()), PCWSTR::null(), MOVEFILE_DELAY_UNTIL_REBOOT)
            .map_err(to_io)
    }
}

// ---- shortcuts ------------------------------------------------------------

/// Reads `.lnk` files. COM is initialised for the thread that owns this.
pub struct LinkReader(IShellLinkW);

impl LinkReader {
    pub fn new() -> Option<Self> {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok().map(Self)
        }
    }

    /// Target and arguments, unresolved, so nothing gets searched for on disk.
    pub fn read(&self, p: &Path) -> Option<String> {
        unsafe {
            let file: IPersistFile = self.0.cast().ok()?;
            file.Load(&HSTRING::from(p.as_os_str()), STGM_READ).ok()?;
            let mut target = [0u16; 1024];
            let _ = self.0.GetPath(&mut target, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32);
            let mut args = [0u16; 1024];
            let _ = self.0.GetArguments(&mut args);
            Some(format!("{} {}", from_wide(&target), from_wide(&args)))
        }
    }
}

// ---- processes ------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Process {
    pub pid: u32,
    pub path: PathBuf,
}

pub fn processes() -> Vec<Process> {
    let mut out = Vec::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return out };
        let snap = Owned(snap);
        let mut entry =
            PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut more = Process32FirstW(snap.0, &mut entry).is_ok();
        while more {
            let pid = entry.th32ProcessID;
            if let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                let h = Owned(h);
                if let Some(path) = image_path(h.0) {
                    out.push(Process { pid, path });
                }
            }
            more = Process32NextW(snap.0, &mut entry).is_ok();
        }
    }
    out
}

unsafe fn image_path(h: HANDLE) -> Option<PathBuf> {
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).ok()? };
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
}

/// Ends a process and waits briefly for it to release its files. The path is
/// checked again because process ids get reused.
pub fn end_process(p: &Process) -> io::Result<()> {
    unsafe {
        let access = PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
        let h = Owned(OpenProcess(access, false, p.pid).map_err(to_io)?);
        if image_path(h.0).as_ref() != Some(&p.path) {
            return Ok(());
        }
        TerminateProcess(h.0, 1).map_err(to_io)?;
        WaitForSingleObject(h.0, 5000);
        Ok(())
    }
}

// ---- services and tasks ---------------------------------------------------

struct Sc(SC_HANDLE);
impl Drop for Sc {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

pub fn delete_service(name: &str) -> io::Result<()> {
    unsafe {
        let scm = Sc(OpenSCManagerW(None, None, SC_MANAGER_CONNECT).map_err(to_io)?);
        // 0x10000 is DELETE.
        let access = SERVICE_STOP | SERVICE_QUERY_STATUS | 0x10000;
        let svc = Sc(OpenServiceW(scm.0, &HSTRING::from(name), access).map_err(to_io)?);
        let mut status = SERVICE_STATUS::default();
        if ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status).is_ok() {
            for _ in 0..50 {
                if QueryServiceStatus(svc.0, &mut status).is_err()
                    || status.dwCurrentState == SERVICE_STOPPED
                {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
        DeleteService(svc.0).map_err(to_io)
    }
}

/// Runs a Windows tool by full path, without a console window.
pub fn run_tool(exe: &Path, args: &[&std::ffi::OsStr]) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new(exe).args(args).creation_flags(CREATE_NO_WINDOW.0).output()?;
    if out.status.success() {
        return Ok(());
    }
    let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(io::Error::other(if msg.is_empty() { format!("{} failed", exe.display()) } else { msg }))
}

// ---- misc -----------------------------------------------------------------

/// Tells running programs that PATH changed.
pub fn broadcast_environment_change() {
    unsafe {
        let name = w!("Environment");
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            WPARAM(0),
            LPARAM(name.as_ptr() as isize),
            SMTO_ABORTIFHUNG,
            2000,
            None,
        );
    }
}

/// Local time as `2026-01-31 14:05`.
pub fn now() -> String {
    let t = unsafe { GetLocalTime() };
    format!("{:04}-{:02}-{:02} {:02}:{:02}", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute)
}

/// A point in time as `2026-01-31` (UTC, which is close enough for a date).
pub fn date(t: std::time::SystemTime) -> String {
    let secs = t.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    // Days since 0000-03-01, so that leap days fall at the end of a year.
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Loads an icon as RGBA pixels. `source` is a DisplayIcon string: `path[,index]`.
pub fn load_icon(source: &str, size: u32) -> Option<(usize, usize, Vec<u8>)> {
    let source = expand(source.trim());
    let (path, index) = match source.rsplit_once(',') {
        Some((p, i)) if i.trim().parse::<i32>().is_ok() => (p, i.trim().parse().unwrap_or(0)),
        _ => (source.as_str(), 0),
    };
    let path = path.trim().trim_matches('"');
    // Local files only: a UNC path here would make Windows log in to that server.
    if path.as_bytes().get(1) != Some(&b':') || !Path::new(path).is_file() {
        return None;
    }
    unsafe {
        let mut icon = HICON::default();
        SHDefExtractIconW(&HSTRING::from(path), index, 0, Some(&mut icon), None, size).ok().ok()?;
        if icon.is_invalid() {
            return None;
        }
        let pixels = icon_pixels(icon);
        let _ = DestroyIcon(icon);
        pixels
    }
}

unsafe fn icon_pixels(icon: HICON) -> Option<(usize, usize, Vec<u8>)> {
    unsafe {
        let mut info = ICONINFO::default();
        GetIconInfo(icon, &mut info).ok()?;
        let mut bm = BITMAP::default();
        let got = GetObjectW(
            info.hbmColor.into(),
            size_of::<BITMAP>() as i32,
            Some((&raw mut bm).cast::<c_void>()),
        );
        let (w, h) = (bm.bmWidth, bm.bmHeight);
        let mut result = None;
        if got != 0 && w > 0 && h > 0 && w <= 256 && h <= 256 {
            let read = |bitmap: HBITMAP| {
                let mut bi = BITMAPINFO::default();
                bi.bmiHeader = BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w,
                    biHeight: -h, // top-down
                    biPlanes: 1,
                    biBitCount: 32,
                    ..Default::default()
                };
                let mut px = vec![0u8; (w * h * 4) as usize];
                let dc = GetDC(None);
                let n = GetDIBits(
                    dc,
                    bitmap,
                    0,
                    h as u32,
                    Some(px.as_mut_ptr().cast()),
                    &mut bi,
                    DIB_RGB_COLORS,
                );
                ReleaseDC(None, dc);
                (n != 0).then_some(px)
            };
            if let Some(mut px) = read(info.hbmColor) {
                // Old icons have no alpha channel; their mask says what is transparent.
                if px.chunks_exact(4).all(|p| p[3] == 0) {
                    let mask = read(info.hbmMask);
                    for (i, p) in px.chunks_exact_mut(4).enumerate() {
                        let hidden = mask.as_ref().is_some_and(|m| m[i * 4] != 0);
                        p[3] = if hidden { 0 } else { 255 };
                    }
                }
                px.chunks_exact_mut(4).for_each(|p| p.swap(0, 2));
                result = Some((w as usize, h as usize, px));
            }
        }
        let _ = DeleteObject(info.hbmColor.into());
        let _ = DeleteObject(info.hbmMask.into());
        result
    }
}
