//! Runs an app's own uninstaller and tracks it, including the copies of
//! themselves that many uninstallers start from the temp folder.

use crate::env::Env;
use crate::model::*;
use crate::sys::{self, Owned, to_io};
use std::io;
use std::path::PathBuf;
use windows::Win32::Foundation::*;
use windows::Win32::Security::*;
use windows::Win32::System::JobObjects::*;
use windows::Win32::System::Threading::*;
use windows::core::{HSTRING, PCWSTR, PWSTR};

/// A running uninstaller and everything it started.
pub struct Running {
    job: Owned,
    _process: Owned,
}

impl Running {
    pub fn is_active(&self) -> bool {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        let ok = unsafe {
            QueryInformationJobObject(
                Some(self.job.0),
                JobObjectBasicAccountingInformation,
                (&raw mut info).cast(),
                size_of_val(&info) as u32,
                None,
            )
        };
        ok.is_ok() && info.ActiveProcesses > 0
    }
}

/// The exact command that removes this app, or why there is none.
pub fn command(env: &Env, app: &App) -> Result<String, String> {
    let system32 = env.dirs.windows.join("System32");
    if let Some(code) = &app.msi_code {
        // The registered command is often /I, which opens "repair or change".
        return Ok(format!("\"{}\" /X{code}", system32.join("msiexec.exe").display()));
    }
    let raw = sys::expand(app.uninstall.trim());
    if raw.is_empty() {
        return Err("This app did not register an uninstaller.".into());
    }
    let (exe, args) = split(&raw);
    let mut path = PathBuf::from(&exe);
    if !path.is_absolute() {
        // Bare names like `rundll32.exe`: Windows' own copy, nothing from elsewhere.
        if path.components().count() != 1 {
            return Err(format!("The uninstaller has an incomplete path: {exe}"));
        }
        path = system32.join(path);
        if path.extension().is_none() {
            path.set_extension("exe");
        }
    }
    if !path.is_file() {
        return Err(format!("The uninstaller is missing: {}", path.display()));
    }
    Ok(format!("\"{}\" {}", path.display(), args.trim()).trim_end().to_string())
}

/// Splits a command line whose program path may contain unquoted spaces.
fn split(raw: &str) -> (String, String) {
    if let Some(rest) = raw.strip_prefix('"') {
        let (exe, args) = rest.split_once('"').unwrap_or((rest, ""));
        return (exe.to_string(), args.to_string());
    }
    // Prefer the longest reading that exists. Taking the shortest would run
    // `C:\Program.exe` for `C:\Program Files\...`.
    let cuts: Vec<usize> =
        raw.match_indices(' ').map(|(i, _)| i).chain([raw.len()]).collect();
    for &cut in cuts.iter().rev() {
        if std::path::Path::new(&raw[..cut]).is_file() {
            return (raw[..cut].to_string(), raw[cut..].to_string());
        }
    }
    let lower = raw.to_ascii_lowercase();
    let cut = lower.find(".exe").map(|i| i + 4).or_else(|| raw.find(' ')).unwrap_or(raw.len());
    (raw[..cut].to_string(), raw[cut..].to_string())
}

pub fn start(env: &Env, app: &App) -> Result<Running, String> {
    let command = command(env, app)?;
    let per_user = app.key.hive == Hive::User && sys::is_elevated();
    let result = if per_user {
        // Apps installed for one user expect to be removed by that user, not
        // by an administrator. If the uninstaller itself insists, oblige.
        match launch(env, &command, true) {
            Err(e) if e.raw_os_error() == Some(ERROR_ELEVATION_REQUIRED.0 as i32) => {
                launch(env, &command, false)
            }
            other => other,
        }
    } else {
        launch(env, &command, false)
    };
    result.map_err(|e| {
        if e.raw_os_error() == Some(ERROR_ELEVATION_REQUIRED.0 as i32) {
            "The uninstaller needs administrator rights. Start Vanish as administrator.".into()
        } else {
            format!("The uninstaller could not be started: {e}")
        }
    })
}

fn launch(env: &Env, command: &str, as_desktop_user: bool) -> io::Result<Running> {
    unsafe {
        let job = Owned(CreateJobObjectW(None, None).map_err(to_io)?);
        let startup =
            STARTUPINFOW { cb: size_of::<STARTUPINFOW>() as u32, ..Default::default() };
        let mut info = PROCESS_INFORMATION::default();
        let mut line = sys::wide(command);
        let line = Some(PWSTR(line.as_mut_ptr()));
        // Not the app's folder: a process sitting there would block its removal.
        let cwd = HSTRING::from(env.dirs.windows.as_os_str());

        if as_desktop_user {
            let user = sys::ShellUser::get()
                .ok_or_else(|| io::Error::other("the desktop is not running"))?;
            let mut token = HANDLE::default();
            DuplicateTokenEx(
                user.token(),
                TOKEN_QUERY
                    | TOKEN_DUPLICATE
                    | TOKEN_ASSIGN_PRIMARY
                    | TOKEN_ADJUST_DEFAULT
                    | TOKEN_ADJUST_SESSIONID,
                None,
                SecurityImpersonation,
                TokenPrimary,
                &mut token,
            )
            .map_err(to_io)?;
            let token = Owned(token);
            CreateProcessWithTokenW(
                token.0,
                CREATE_PROCESS_LOGON_FLAGS(0),
                PCWSTR::null(),
                line,
                CREATE_SUSPENDED,
                None,
                &cwd,
                &startup,
                &mut info,
            )
            .map_err(to_io)?;
        } else {
            CreateProcessW(
                PCWSTR::null(),
                line,
                None,
                None,
                false,
                CREATE_SUSPENDED,
                None,
                &cwd,
                &startup,
                &mut info,
            )
            .map_err(to_io)?;
        }

        let process = Owned(info.hProcess);
        let thread = Owned(info.hThread);
        // Joining the job before the first instruction runs catches every child.
        let joined = AssignProcessToJobObject(job.0, process.0);
        ResumeThread(thread.0);
        joined.map_err(to_io)?;
        Ok(Running { job, _process: process })
    }
}

pub fn still_registered(env: &Env, app: &App) -> bool {
    env.read_string(&app.key, "DisplayName").is_some_and(|n| !n.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_quoted_and_unquoted_commands() {
        assert_eq!(split(r#""C:\A b\u.exe" /S"#), (r"C:\A b\u.exe".into(), " /S".into()));
        assert_eq!(split(r"C:\No such\u.exe /S"), (r"C:\No such\u.exe".into(), " /S".into()));
    }
}
