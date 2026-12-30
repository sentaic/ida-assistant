//! Native Win32 primitives: byte-range file locking, Job Objects, CSPRNG, process queries.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileAttributesW, LockFileEx, MoveFileExW, UnlockFileEx, FILE_ATTRIBUTE_REPARSE_POINT,
    LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH,
};
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, OpenJobObjectW,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
    JobObjectExtendedLimitInformation, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
};
const JOB_OBJECT_TERMINATE: u32 = 0x0008;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, GetCurrentProcess, OpenProcess, WaitForSingleObject,
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW,
    PROCESS_INFORMATION, PROCESS_SYNCHRONIZE, STARTUPINFOW,
};

pub const NO_WINDOW_FLAGS: u32 = CREATE_NO_WINDOW;

#[link(name = "advapi32")]
extern "system" {
    #[link_name = "SystemFunction036"]
    fn rtl_gen_random(buf: *mut u8, len: u32) -> u8;
}

pub fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    let ok = unsafe { rtl_gen_random(buf.as_mut_ptr(), buf.len() as u32) };
    if ok == 0 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id() as u128;
        let mut x = nanos ^ (pid.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        for b in &mut buf {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x & 0xFF) as u8;
        }
    }
    let mut out = String::with_capacity(num_bytes * 2);
    for b in buf {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub fn is_reparse_point(path: &Path) -> bool {
    let w = wide_null(path.as_os_str());
    let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
    attrs != u32::MAX && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

pub fn atomic_replace(src: &Path, dst: &Path) -> io::Result<()> {
    let wsrc = wide_null(src.as_os_str());
    let wdst = wide_null(dst.as_os_str());
    let ok = unsafe {
        MoveFileExW(
            wsrc.as_ptr(),
            wdst.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn atomic_write_bytes(target: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state");
    let tmp = target.with_file_name(format!(".{fname}.{}.{}.tmp", std::process::id(), random_hex(4)));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match atomic_replace(&tmp, target) {
            Ok(()) => return Ok(()),
            Err(_) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        }
    }
}

pub fn atomic_write_json<T: serde::Serialize>(target: &Path, value: &T) -> io::Result<()> {
    let data = serde_json::to_vec_pretty(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    atomic_write_bytes(target, &data)
}

fn owner_path(lock_path: &Path) -> PathBuf {
    let fname = lock_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("lock");
    lock_path.with_file_name(format!("{fname}.owner.json"))
}

fn read_owner_detail(lock_path: &Path, file: &mut File) -> String {
    if let Ok(s) = fs::read_to_string(owner_path(lock_path)) {
        let t = s.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    if file.seek(SeekFrom::Start(1)).is_ok() {
        let mut buf = Vec::new();
        if file.read_to_end(&mut buf).is_ok() {
            let s = String::from_utf8_lossy(&buf);
            return s.trim().to_string();
        }
    }
    String::new()
}

fn lock_byte0(handle: HANDLE) -> io::Result<()> {
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut ov,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn unlock_byte0(handle: HANDLE) {
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    unsafe {
        UnlockFileEx(handle, 0, 1, 0, &mut ov);
    }
}

/// Cross-process byte-0 exclusive lock compatible with Python `asset_lock.py`.
pub struct AssetLock {
    file: Option<File>,
}

#[derive(Debug, Clone)]
pub struct LockInspection {
    pub locked: bool,
    pub owner: Option<Value>,
}

#[derive(Debug)]
pub enum LockError {
    Busy(String),
    Io(io::Error),
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LockError::Busy(m) => write!(f, "{m}"),
            LockError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl AssetLock {
    pub fn acquire(
        asset_dir: &Path,
        owner: Value,
        filename: &str,
        purpose: &str,
    ) -> Result<Self, LockError> {
        fs::create_dir_all(asset_dir).map_err(LockError::Io)?;
        let path = asset_dir.join(filename);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&path)
            .map_err(LockError::Io)?;
        if file.metadata().map_err(LockError::Io)?.len() == 0 {
            file.seek(SeekFrom::Start(0)).map_err(LockError::Io)?;
            file.write_all(&[0u8]).map_err(LockError::Io)?;
        }
        let handle = file.as_raw_handle() as HANDLE;
        if let Err(_) = lock_byte0(handle) {
            let detail = read_owner_detail(&path, &mut file);
            return Err(LockError::Busy(format!(
                "{purpose} is active in another process: {}",
                if detail.is_empty() {
                    asset_dir.display().to_string()
                } else {
                    detail
                }
            )));
        }

        let mut merged = match owner {
            Value::Object(m) => m,
            other => {
                let mut m = serde_json::Map::new();
                m.insert("detail".into(), other);
                m
            }
        };
        merged.insert("pid".into(), Value::from(std::process::id()));
        let payload = serde_json::to_string(&Value::Object(merged)).unwrap_or_default();
        let _ = file.seek(SeekFrom::Start(1));
        let _ = file.set_len(1);
        let _ = file.write_all(payload.as_bytes());
        let _ = atomic_write_bytes(&owner_path(&path), payload.as_bytes());

        Ok(Self { file: Some(file) })
    }

    pub fn inspect(asset_dir: &Path, filename: &str) -> LockInspection {
        let path = asset_dir.join(filename);
        if !path.is_file() {
            return LockInspection {
                locked: false,
                owner: None,
            };
        }
        let Ok(mut file) = OpenOptions::new().read(true).write(true).open(&path) else {
            return LockInspection {
                locked: true,
                owner: fs::read_to_string(owner_path(&path))
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok()),
            };
        };
        // Read owner detail BEFORE probing byte 0 (matches Windows lock semantics).
        let mut detail = read_owner_detail(&path, &mut file);
        let handle = file.as_raw_handle() as HANDLE;
        let locked = match lock_byte0(handle) {
            Ok(()) => {
                unlock_byte0(handle);
                false
            }
            Err(_) => true,
        };
        if locked && detail.is_empty() {
            if let Ok(s) = fs::read_to_string(owner_path(&path)) {
                detail = s.trim().to_string();
            }
        }
        let owner = if locked && !detail.is_empty() {
            Some(
                serde_json::from_str(&detail)
                    .unwrap_or_else(|_| serde_json::json!({ "detail": detail })),
            )
        } else {
            None
        };
        LockInspection { locked, owner }
    }

    pub fn release(&mut self) {
        if let Some(file) = self.file.take() {
            unlock_byte0(file.as_raw_handle() as HANDLE);
            drop(file);
        }
    }
}

impl Drop for AssetLock {
    fn drop(&mut self) {
        self.release();
    }
}

pub fn process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle == 0 || handle == INVALID_HANDLE_VALUE {
        return false;
    }
    let res = unsafe { WaitForSingleObject(handle, 0) };
    unsafe { CloseHandle(handle) };
    res == WAIT_TIMEOUT
}

pub fn persistent_creation_flags() -> Result<u32, String> {
    let mut flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP;
    let mut in_job: i32 = 0;
    let ok = unsafe { IsProcessInJob(GetCurrentProcess(), 0, &mut in_job) };
    if ok == 0 {
        return Err(format!("IsProcessInJob failed: {}", io::Error::last_os_error()));
    }
    if in_job == 0 {
        return Ok(flags);
    }
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        QueryInformationJobObject(
            0,
            JobObjectExtendedLimitInformation,
            &mut limits as *mut _ as *mut _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!(
            "QueryInformationJobObject failed: {}",
            io::Error::last_os_error()
        ));
    }
    let lf = limits.BasicLimitInformation.LimitFlags;
    let kill_on_close = (lf & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) != 0;
    let breakaway = (lf & JOB_OBJECT_LIMIT_BREAKAWAY_OK) != 0;
    let silent = (lf & JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK) != 0;
    if kill_on_close && !breakaway && !silent {
        return Err(
            "PERSISTENCE_UNAVAILABLE: parent Windows Job kills descendants on close and forbids breakaway"
                .into(),
        );
    }
    if breakaway && !silent {
        flags |= CREATE_BREAKAWAY_FROM_JOB;
    }
    Ok(flags)
}

pub struct NamedWindowsJob {
    handle: HANDLE,
}

impl NamedWindowsJob {
    pub fn create_and_assign(name: &str) -> Result<Self, String> {
        let wname = wide_null(OsStr::new(name));
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), wname.as_ptr()) };
        if handle == 0 || handle == INVALID_HANDLE_VALUE {
            return Err(format!("CreateJobObjectW failed: {}", io::Error::last_os_error()));
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe { CloseHandle(handle) };
            return Err(format!("analysis Job Object already exists: {name}"));
        }
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &limits as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            unsafe { CloseHandle(handle) };
            return Err(format!("SetInformationJobObject failed: {err}"));
        }
        let ok = unsafe { AssignProcessToJobObject(handle, GetCurrentProcess()) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            unsafe { CloseHandle(handle) };
            return Err(format!("AssignProcessToJobObject failed: {err}"));
        }
        Ok(Self { handle })
    }
}

impl Drop for NamedWindowsJob {
    fn drop(&mut self) {
        if self.handle != 0 && self.handle != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.handle) };
            self.handle = 0;
        }
    }
}

pub fn terminate_named_job(name: &str, exit_code: u32) -> bool {
    if name.is_empty() {
        return false;
    }
    let wname = wide_null(OsStr::new(name));
    let handle = unsafe { OpenJobObjectW(JOB_OBJECT_TERMINATE, 0, wname.as_ptr()) };
    if handle == 0 || handle == INVALID_HANDLE_VALUE {
        return false;
    }
    let ok = unsafe { TerminateJobObject(handle, exit_code) };
    unsafe { CloseHandle(handle) };
    ok != 0
}

pub fn kill_process_tree(pid: u32) {
    if pid == 0 {
        return;
    }
    let _ = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Spawn a fully detached Windows process with `bInheritHandles = FALSE` so it
/// NEVER inherits caller stdout/stderr pipes (preventing PowerShell/shell hangs).
pub fn spawn_detached_no_inherit(
    exe: &Path,
    args: &[&str],
    cwd: Option<&Path>,
    creation_flags: u32,
) -> Result<u32, String> {
    let app = wide_null(exe.as_os_str());
    let mut cmd_str = quote_win_arg(&exe.to_string_lossy());
    for a in args {
        cmd_str.push(' ');
        cmd_str.push_str(&quote_win_arg(a));
    }
    let mut cmd_wide = wide_null(OsStr::new(&cmd_str));
    let cwd_wide = cwd.map(|p| wide_null(p.as_os_str()));
    let cwd_ptr = cwd_wide
        .as_ref()
        .map(|w| w.as_ptr())
        .unwrap_or(std::ptr::null());

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmd_wide.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0, // bInheritHandles = FALSE
            creation_flags,
            std::ptr::null(),
            cwd_ptr,
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(format!(
            "CreateProcessW failed for {}: {}",
            exe.display(),
            io::Error::last_os_error()
        ));
    }
    let pid = pi.dwProcessId;
    unsafe {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    Ok(pid)
}
