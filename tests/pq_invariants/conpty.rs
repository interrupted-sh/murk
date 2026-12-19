// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The terminal runner on Windows: the command runs on a new pseudoconsole
//! (ConPTY), the Windows counterpart of the Unix pseudo-terminal that
//! [`super::terminal::run_on_pty`] opens. murk reads every review's answer
//! from the console (`CONIN$`) and writes its question to `CONOUT$`, never
//! through stdin (SPEC.md, Terminals); the runner types each answer into the
//! console and keeps what the console showed.
//!
//! A process joins a pseudoconsole only through the attribute list of
//! `CreateProcessW`, which `std::process::Command` cannot pass. So the
//! runner starts this test binary on the pseudoconsole as a shim
//! ([`console_shim`]), and the shim starts the command with
//! `std::process::Command`: its stdin and stderr are the console (stdin a
//! pipe instead when a test gives one), its stdout the console or a file.
//! The shim also turns the console's echo off, as the Unix runner does, so
//! what is typed stays out of the output.
//!
//! The pseudoconsole sends what it drew as VT text; [`plain`] turns that
//! back into lines. The screen is wide enough that murk's long lines are
//! not wrapped.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{
    GENERIC_ALL, GENERIC_READ, GENERIC_WRITE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    COORD, ClosePseudoConsole, CreatePseudoConsole, ENABLE_ECHO_INPUT, GetConsoleMode,
    GetConsoleWindow, HPCON, SetConsoleMode,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW,
    GetProcessWindowStation, HDESK, HWINSTA, SetProcessWindowStation,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_CONSOLE, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DETACHED_PROCESS, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION,
    STARTF_USESHOWWINDOW, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{IsWindowVisible, SW_HIDE};

use crate::driver::Ran;
use crate::terminal::{broken, std_command};

/// The shim's environment variable: the path of its [`Spec`].
const SHIM_VAR: &str = "MURK_TEST_CONSOLE_SHIM";
/// The shim's test name in this binary.
const SHIM_TEST: &str = "conpty::console_shim";
/// The console probe's environment variable: the file it writes to.
const PROBE_VAR: &str = "MURK_TEST_CONSOLE_PROBE";
/// The console probe's test name in this binary.
const PROBE_TEST: &str = "conpty::console_probe";
/// The pseudoconsole's size: wide enough for murk's longest lines.
const COLUMNS: i16 = 8192;
const ROWS: i16 = 64;

/// What the shim runs.
#[derive(Serialize, Deserialize)]
struct Spec {
    program: OsString,
    args: Vec<OsString>,
    dir: Option<PathBuf>,
    /// Variables set (`Some`) or removed (`None`).
    env: Vec<(OsString, Option<OsString>)>,
    /// Text on a pipe for stdin, instead of the console.
    stdin: Option<String>,
    /// A file for stdout, instead of the console.
    stdout: Option<PathBuf>,
}

/// A Windows error as text.
fn os_error(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

/// Open `name` (`CONIN$`, `CONOUT$`, `NUL`), inheritable when `inherit`.
fn open_device(name: &str, inherit: bool) -> Result<OwnedHandle, String> {
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: i32::from(inherit),
    };
    // SAFETY: a NUL-terminated name and live attributes; the handle
    // returned is owned by the caller.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &raw const attributes,
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(os_error(&format!("could not open {name}")));
    }
    // SAFETY: a valid handle just opened, owned only here.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// A new anonymous pipe: (read end, write end), neither inheritable.
fn pipe() -> Result<(OwnedHandle, OwnedHandle), String> {
    let (mut read, mut write) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: both out-pointers are live; no security attributes.
    if unsafe { CreatePipe(&raw mut read, &raw mut write, std::ptr::null(), 0) } == 0 {
        return Err(os_error("CreatePipe failed"));
    }
    // SAFETY: two valid handles just created, owned only here.
    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(read),
            OwnedHandle::from_raw_handle(write),
        )
    })
}

/// This process's environment with `changes` made (a variable set, or
/// removed when `None`), as a sorted Unicode environment block.
fn environment_block(changes: &[(OsString, Option<OsString>)]) -> Vec<u16> {
    let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(k, _)| !changes.iter().any(|(c, _)| k.eq_ignore_ascii_case(c)))
        .collect();
    vars.extend(
        changes
            .iter()
            .filter_map(|(k, v)| Some((k.clone(), v.clone()?))),
    );
    vars.sort_by_key(|(k, _)| k.to_ascii_uppercase());
    let mut block = Vec::new();
    for (key, value) in vars {
        block.extend(key.encode_wide());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}

/// A pseudoconsole with the shim running on it.
struct Session {
    console: HPCON,
    process: OwnedHandle,
    /// Where answers are typed; `None` once closed.
    input: Option<File>,
    /// What the console drew, as it arrives.
    output: mpsc::Receiver<Vec<u8>>,
}

impl Session {
    /// Open a pseudoconsole and start the shim on it with `spec`.
    fn start(spec: &Path) -> Result<Self, String> {
        let (input_read, input_write) = pipe()?;
        let (output_read, output_write) = pipe()?;
        let mut console: HPCON = 0;
        let size = COORD {
            X: COLUMNS,
            Y: ROWS,
        };
        // SAFETY: two live pipe ends and a live out-pointer.
        let made = unsafe {
            CreatePseudoConsole(
                size,
                input_read.as_raw_handle(),
                output_write.as_raw_handle(),
                0,
                &raw mut console,
            )
        };
        if made < 0 {
            return Err(format!("CreatePseudoConsole failed: {made:#x}"));
        }
        // The pseudoconsole holds its own copies of these ends.
        drop(input_read);
        drop(output_write);
        let started = Self::spawn_shim(console, spec);
        let process = match started {
            Ok(process) => process,
            Err(e) => {
                // SAFETY: the pseudoconsole was created above and is closed
                // once.
                unsafe { ClosePseudoConsole(console) };
                return Err(e);
            }
        };
        let (send, output) = mpsc::channel();
        let mut from_console = File::from(output_read);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = from_console.read(&mut buf) {
                if n == 0 || send.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            console,
            process,
            input: Some(File::from(input_write)),
            output,
        })
    }

    /// Start this test binary's [`console_shim`] on `console`. Its own
    /// stdin, stdout and stderr are `NUL`, so the test harness's lines never
    /// reach the console; the handle list keeps every other handle of this
    /// process out of it.
    fn spawn_shim(console: HPCON, spec: &Path) -> Result<OwnedHandle, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let nul = open_device("NUL", true)?;
        let mut size = 0usize;
        // SAFETY: a size query: a null list and a live out-pointer. It fails
        // with ERROR_INSUFFICIENT_BUFFER and sets `size`.
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 2, 0, &raw mut size) };
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list: LPPROC_THREAD_ATTRIBUTE_LIST = storage.as_mut_ptr().cast();
        // SAFETY: `list` points at `size` bytes, aligned for pointers.
        if unsafe { InitializeProcThreadAttributeList(list, 2, 0, &raw mut size) } == 0 {
            return Err(os_error("InitializeProcThreadAttributeList failed"));
        }
        let handles = [nul.as_raw_handle()];
        // SAFETY: the list was initialized for two attributes; the
        // pseudoconsole attribute takes the HPCON itself as its value, and
        // the handle list a live array that outlives CreateProcessW.
        let attributed = unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                console as *const core::ffi::c_void,
                size_of::<HPCON>(),
                std::ptr::null_mut(),
                std::ptr::null(),
            ) != 0
                && UpdateProcThreadAttribute(
                    list,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    handles.as_ptr().cast(),
                    size_of_val(&handles),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                ) != 0
        };
        if !attributed {
            let e = os_error("UpdateProcThreadAttribute failed");
            // SAFETY: the list was initialized above.
            unsafe { DeleteProcThreadAttributeList(list) };
            return Err(e);
        }
        let mut info = STARTUPINFOEXW::default();
        info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        info.StartupInfo.hStdInput = nul.as_raw_handle();
        info.StartupInfo.hStdOutput = nul.as_raw_handle();
        info.StartupInfo.hStdError = nul.as_raw_handle();
        info.lpAttributeList = list;
        let mut line: Vec<u16> = format!("\"{}\" {SHIM_TEST} --exact --quiet", exe.display())
            .encode_utf16()
            .chain([0])
            .collect();
        let env = environment_block(&[(SHIM_VAR.into(), Some(spec.as_os_str().to_owned()))]);
        let mut process = PROCESS_INFORMATION::default();
        // SAFETY: a mutable NUL-terminated command line, a Unicode
        // environment block, and a startup info whose attribute list and
        // handles are live for the call.
        let created = unsafe {
            CreateProcessW(
                std::ptr::null(),
                line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                env.as_ptr().cast(),
                std::ptr::null(),
                &raw const info.StartupInfo,
                &raw mut process,
            )
        };
        let e = os_error("CreateProcessW failed");
        // SAFETY: the list was initialized above and is no longer used.
        unsafe { DeleteProcThreadAttributeList(list) };
        if created == 0 {
            return Err(e);
        }
        // SAFETY: both handles are new and owned only here.
        unsafe {
            drop(OwnedHandle::from_raw_handle(process.hThread));
            Ok(OwnedHandle::from_raw_handle(process.hProcess))
        }
    }

    fn exited(&self) -> bool {
        // SAFETY: a live process handle; a zero timeout only polls.
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) == WAIT_OBJECT_0 }
    }
}

/// Run `cmd` on a new pseudoconsole, as [`super::terminal::run_on_pty`]
/// describes: stdin and stderr are the console (stdin is `stdin` on a pipe
/// instead when given), and so is stdout unless `stdout_to` names a file.
/// Each of `answers` is typed as a line once the console has stopped
/// changing.
pub fn run(
    cmd: &Command,
    stdin: Option<&str>,
    answers: &[String],
    stdout_to: Option<&Path>,
) -> Ran {
    run_with(cmd, stdin, answers, stdout_to, None)
}

/// [`run`], with the console's input closed once `close_when` holds for
/// what the screen shows: from then on no one can type into it.
fn run_with(
    cmd: &Command,
    stdin: Option<&str>,
    answers: &[String],
    stdout_to: Option<&Path>,
    close_when: Option<&dyn Fn(&str) -> bool>,
) -> Ran {
    let spec = Spec {
        program: cmd.get_program().to_owned(),
        args: cmd.get_args().map(ToOwned::to_owned).collect(),
        dir: cmd.get_current_dir().map(Path::to_path_buf),
        env: cmd
            .get_envs()
            .map(|(k, v)| (k.to_owned(), v.map(ToOwned::to_owned)))
            .collect(),
        stdin: stdin.map(ToString::to_string),
        stdout: stdout_to.map(Path::to_path_buf),
    };
    let dir = match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(e) => return broken(format!("could not make a directory for the shim: {e}")),
    };
    let spec_path = dir.path().join("spec.json");
    let written = serde_json::to_vec(&spec)
        .map_err(|e| e.to_string())
        .and_then(|bytes| fs::write(&spec_path, bytes).map_err(|e| e.to_string()));
    if let Err(e) = written {
        return broken(format!("could not write the shim's spec: {e}"));
    }
    let mut session = match Session::start(&spec_path) {
        Ok(session) => session,
        Err(e) => return broken(e),
    };

    let start = Instant::now();
    let mut last = start;
    let mut shown: Vec<u8> = Vec::new();
    let mut typed = 0;
    let mut closed: Option<Instant> = None;
    loop {
        match session.output.recv_timeout(Duration::from_millis(100)) {
            Ok(chunk) => {
                shown.extend_from_slice(&chunk);
                last = Instant::now();
            }
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if let Some(at) = closed {
            if at.elapsed() > Duration::from_secs(30) {
                break;
            }
            continue;
        }
        if session.input.is_some() && close_when.is_some_and(|holds| holds(&plain(&shown))) {
            session.input = None;
        }
        let quiet = last.elapsed() >= Duration::from_millis(250);
        let overdue = start.elapsed() > Duration::from_secs(180);
        if (session.exited() && quiet) || overdue {
            if overdue {
                // SAFETY: a live process handle.
                unsafe { TerminateProcess(session.process.as_raw_handle(), 1) };
            }
            // The console's last drawing arrives, then the pipe closes.
            // SAFETY: the pseudoconsole is live and closed once.
            unsafe { ClosePseudoConsole(session.console) };
            closed = Some(Instant::now());
        } else if typed < answers.len()
            && quiet
            && (!plain(&shown).trim().is_empty() || start.elapsed() > Duration::from_secs(5))
        {
            let line = format!("{}\r", answers[typed]);
            if let Some(input) = session.input.as_mut() {
                let _ = input.write_all(line.as_bytes());
            }
            typed += 1;
            last = Instant::now();
        }
    }
    // The console's output can end before the process is reported ended.
    // SAFETY: a live process handle.
    let ended =
        unsafe { WaitForSingleObject(session.process.as_raw_handle(), 30_000) } == WAIT_OBJECT_0;
    let mut code = 1u32;
    // SAFETY: a live process handle and a live out-pointer.
    let read = unsafe { GetExitCodeProcess(session.process.as_raw_handle(), &raw mut code) } != 0;
    let code = (ended && read).then_some(code as i32);
    let ok = code == Some(0);
    let screen = plain(&shown);
    match stdout_to {
        Some(file) => Ran {
            ok,
            code,
            stdout: fs::read_to_string(file).unwrap_or_default(),
            stderr: screen,
        },
        None => Ran {
            ok,
            code,
            stdout: screen,
            stderr: String::new(),
        },
    }
}

/// The lines a pseudoconsole drew, from the VT text it sent: escape
/// sequences dropped, cursor moves right and down turned into the spaces
/// and line ends they stand for, `\r` dropped, as the Unix runner
/// normalises line ends. Blank lines before the first text (the
/// pseudoconsole's first paint) are dropped.
pub fn plain(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    let (mut row, mut col) = (1u32, 1u32);
    let mut chars = text.chars();
    let pad = |out: &mut String, from: u32, to: u32| {
        for _ in from..to {
            out.push(' ');
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => match chars.next() {
                Some('[') => {
                    let mut params = String::new();
                    let mut last = None;
                    for p in chars.by_ref() {
                        if ('@'..='~').contains(&p) {
                            last = Some(p);
                            break;
                        }
                        params.push(p);
                    }
                    let nums: Vec<u32> = params
                        .trim_start_matches('?')
                        .split(';')
                        .map(|n| n.parse().unwrap_or(0))
                        .collect();
                    let n = |i: usize| nums.get(i).copied().filter(|&v| v > 0).unwrap_or(1);
                    match last {
                        Some('C') => {
                            pad(&mut out, col, col + n(0));
                            col += n(0);
                        }
                        Some('H' | 'f') => {
                            let (to_row, to_col) = (n(0), n(1));
                            if to_row > row {
                                for _ in row..to_row {
                                    out.push('\n');
                                }
                                row = to_row;
                                col = 1;
                            }
                            if to_row == row && to_col > col {
                                pad(&mut out, col, to_col);
                                col = to_col;
                            }
                        }
                        Some('G') if n(0) > col => {
                            pad(&mut out, col, n(0));
                            col = n(0);
                        }
                        _ => {}
                    }
                }
                Some(']') => {
                    let mut escaped = false;
                    for p in chars.by_ref() {
                        if p == '\x07' || (escaped && p == '\\') {
                            break;
                        }
                        escaped = p == '\x1b';
                    }
                }
                Some('(' | ')') => {
                    chars.next();
                }
                _ => {}
            },
            '\r' => col = 1,
            '\n' => {
                out.push('\n');
                row = (row + 1).min(ROWS as u32);
            }
            c if c.is_control() => {}
            c => {
                out.push(c);
                col += 1;
            }
        }
    }
    out.trim_start_matches('\n').to_string()
}

/// Not a check: the process [`run`] starts on the pseudoconsole. With
/// `MURK_TEST_CONSOLE_SHIM` naming a [`Spec`], it runs that command with
/// the console as its terminal and exits with its status; in a normal test
/// run the variable is unset and it does nothing.
#[test]
fn console_shim() {
    let Some(spec) = std::env::var_os(SHIM_VAR) else {
        return;
    };
    std::process::exit(shim(Path::new(&spec)));
}

fn shim(spec: &Path) -> i32 {
    let (Ok(conin), Ok(conout)) = (open_device("CONIN$", false), open_device("CONOUT$", false))
    else {
        return 125;
    };
    let mut screen = match conout.try_clone() {
        Ok(handle) => File::from(handle),
        Err(_) => return 125,
    };
    let spec: Spec = match fs::read(spec)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
    {
        Some(spec) => spec,
        None => {
            let _ = writeln!(
                screen,
                "console shim: no readable spec at {}",
                spec.display()
            );
            return 125;
        }
    };
    // No echo: what is typed stays out of the output.
    let mut mode = 0;
    // SAFETY: a live console input handle and a live out-pointer.
    unsafe {
        if GetConsoleMode(conin.as_raw_handle(), &raw mut mode) != 0 {
            SetConsoleMode(conin.as_raw_handle(), mode & !ENABLE_ECHO_INPUT);
        }
    }
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args).env_remove(SHIM_VAR);
    if let Some(dir) = &spec.dir {
        cmd.current_dir(dir);
    }
    for (key, value) in &spec.env {
        match value {
            Some(value) => cmd.env(key, value),
            None => cmd.env_remove(key),
        };
    }
    let handles = (|| -> std::io::Result<(Stdio, Stdio, Stdio)> {
        let stdin = match spec.stdin {
            Some(_) => Stdio::piped(),
            None => Stdio::from(conin.try_clone()?),
        };
        let stdout = match &spec.stdout {
            Some(path) => Stdio::from(File::create(path)?),
            None => Stdio::from(conout.try_clone()?),
        };
        Ok((stdin, stdout, Stdio::from(conout.try_clone()?)))
    })();
    let (stdin, stdout, stderr) = match handles {
        Ok(handles) => handles,
        Err(e) => {
            let _ = writeln!(screen, "console shim: {e}");
            return 125;
        }
    };
    let mut child = match cmd.stdin(stdin).stdout(stdout).stderr(stderr).spawn() {
        Ok(child) => child,
        Err(e) => {
            let _ = writeln!(screen, "console shim: could not start the command: {e}");
            return 127;
        }
    };
    if let (Some(text), Some(mut pipe)) = (&spec.stdin, child.stdin.take()) {
        let _ = pipe.write_all(text.as_bytes());
    }
    child.wait().ok().and_then(|s| s.code()).unwrap_or(1)
}

/// Not a check: a reader of the console through murk's own
/// [`murk_cli::console::Console`], started by [`run`]. It asks one question
/// at the console (`answer? `), writes `asked` to the file
/// `MURK_TEST_CONSOLE_PROBE` names just before it reads, and then how the
/// read ended: `got [<the line read>]`, `eof`, or `error: <why>`. Without a
/// console it writes `no console`. In a normal test run the variable is
/// unset and it does nothing.
#[test]
fn console_probe() {
    let Some(out) = std::env::var_os(PROBE_VAR) else {
        return;
    };
    let Some(mut console) = murk_cli::console::Console::open() else {
        let _ = fs::write(&out, "no console");
        std::process::exit(0);
    };
    let mut line = String::new();
    let asked = write!(console, "answer? ").and_then(|()| {
        fs::write(&out, "asked\n")?;
        BufReader::new(&console).read_line(&mut line)
    });
    let result = match asked {
        Ok(0) => "eof".to_string(),
        Ok(_) => format!("got [{}]", line.trim_end_matches(['\r', '\n'])),
        Err(e) => format!("error: {e}"),
    };
    let _ = fs::OpenOptions::new()
        .append(true)
        .open(&out)
        .and_then(|mut f| f.write_all(result.as_bytes()));
    std::process::exit(0);
}

/// [`console_probe`] run by [`run`]: what it read from the console.
fn probe(stdin: Option<&str>, answer: &str) -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let out = dir.path().join("probe.txt");
    let ran = run(&probe_command(&out)?, stdin, &[answer.to_string()], None);
    fs::read_to_string(&out).map_err(|e| format!("the probe wrote nothing ({e}): {ran:?}"))
}

/// The command that runs [`console_probe`], writing to `out`.
fn probe_command(out: &Path) -> Result<Command, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(exe);
    cmd.args([PROBE_TEST, "--exact", "--quiet"])
        .env(PROBE_VAR, out);
    Ok(cmd)
}

/// What Windows ends a process with when its console host goes away
/// (`STATUS_CONTROL_C_EXIT`).
const CONSOLE_CLOSED: i32 = 0xC000_013A_u32 as i32;

/// A question waiting at a console whose input then closes does not wait
/// on. The probe is asked and says it is about to read, and only then the
/// input closes: the console host
/// goes away and Windows ends the processes on it, so the probe ends at once
/// with no answer read. A probe that never asked, that read an answer, or
/// that ended any other way fails this.
#[test]
fn closed_console_input_ends_the_question() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("probe.txt");
    let start = Instant::now();
    // Close once the prompt is on the screen and the probe has said it is
    // about to read.
    let asked = |screen: &str| {
        screen.contains("answer?") && fs::read_to_string(&out).is_ok_and(|t| t == "asked\n")
    };
    let ran = run_with(&probe_command(&out).unwrap(), None, &[], None, Some(&asked));
    assert!(
        start.elapsed() < Duration::from_secs(60),
        "the question waited on a console with no input: {ran:?}"
    );
    let read = fs::read_to_string(&out).unwrap_or_default();
    assert_eq!(
        read, "asked\n",
        "the probe was asked and read no answer: {ran:?}"
    );
    assert_eq!(
        ran.code,
        Some(CONSOLE_CLOSED),
        "Windows ended the waiting probe with its console: {ran:?}"
    );
}

/// An answer typed at the console reads back as the text typed, non-ASCII
/// included (a name with accents, a path, CJK, and a character outside the
/// Basic Multilingual Plane, which UTF-16 splits in two), and with text on a
/// stdin pipe the answer still comes from the console.
#[test]
fn console_answers_round_trip() {
    let typed = r"Zoë Ünïcødé 日本語 🦀 C:\Users\Zoë\vault.murk";
    assert_eq!(probe(None, typed).unwrap(), format!("asked\ngot [{typed}]"));
    assert_eq!(
        probe(Some("from-stdin\n"), "from-console").unwrap(),
        "asked\ngot [from-console]",
        "stdin never answers a question asked at the console"
    );
}

/// The runner: answers are typed in order, stdin and stderr are the
/// console, and a redirected stdout stays apart from the screen.
#[test]
fn console_runner_types_answers_and_splits_stdout() {
    let mut cmd = Command::new("cmd");
    cmd.args([
        "/d",
        "/c",
        "set /p a=name? & set /p b=prefix? & call echo got %a% %b% & call echo to-stderr %a% 1>&2",
    ]);
    let ran = run(
        &cmd,
        None,
        &["first".to_string(), "second".to_string()],
        None,
    );
    assert!(ran.ok, "{ran:?}");
    assert!(ran.stdout.contains("got first second"), "{ran:?}");
    assert!(ran.stdout.contains("to-stderr first"), "{ran:?}");
    assert!(
        !ran.stdout.contains('\r'),
        "line ends are normalised: {ran:?}"
    );

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("out.json");
    let mut cmd = Command::new("cmd");
    cmd.args([
        "/d",
        "/c",
        "set /p a=& call echo out=%a%& call echo err=%a% 1>&2 & exit /b 3",
    ]);
    let ran = run(&cmd, None, &["typed".to_string()], Some(&file));
    assert_eq!(ran.code, Some(3), "{ran:?}");
    assert_eq!(ran.stdout.trim(), "out=typed", "{ran:?}");
    assert!(ran.stderr.contains("err=typed"), "{ran:?}");
    assert!(!ran.stderr.contains("out=typed"), "{ran:?}");
}

/// The pseudoconsole's VT text becomes plain lines.
#[test]
fn plain_reads_the_pseudoconsoles_drawing() {
    let drawn =
        b"\x1b[?9001h\x1b[?1004h\x1b[?25l\x1b[2J\x1b[m\x1b[H\x1b]0;C:\\murk.exe\x07\x1b[?25h\
        first line\r\n  indented\x1b[1Cgap\r\n\x1b[4;1Hlast \xe2\x9c\x93\x1b[K";
    assert_eq!(plain(drawn), "first line\n  indented gap\n\nlast \u{2713}");
}

/// Where [`run_in_new_console`] opens its console window.
enum NewWindow {
    /// Hidden (`SW_HIDE`), on this process's desktop.
    Hidden,
    /// Shown, on the desktop `station\desktop` named here.
    ShownOn(String),
}

/// `cmd` started in a new console window placed as `window` says, its stdin
/// `NUL` and its stdout and stderr the file `log`. Returns its exit status.
fn run_in_new_console(cmd: &Command, log: &Path, window: &NewWindow) -> Result<u32, String> {
    let file = File::create(log).map_err(|e| e.to_string())?;
    let out = OwnedHandle::from(file);
    // SAFETY: a live handle; only its inherit flag changes.
    if unsafe {
        SetHandleInformation(
            out.as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    } == 0
    {
        return Err(os_error("SetHandleInformation failed"));
    }
    let nul = open_device("NUL", true)?;
    let mut size = 0usize;
    // SAFETY: a size query, as in `spawn_shim`.
    unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &raw mut size) };
    let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
    let list: LPPROC_THREAD_ATTRIBUTE_LIST = storage.as_mut_ptr().cast();
    // SAFETY: `list` points at `size` bytes, aligned for pointers.
    if unsafe { InitializeProcThreadAttributeList(list, 1, 0, &raw mut size) } == 0 {
        return Err(os_error("InitializeProcThreadAttributeList failed"));
    }
    let handles = [nul.as_raw_handle(), out.as_raw_handle()];
    // SAFETY: the list holds one attribute; the array outlives the call
    // that uses it.
    let attributed = unsafe {
        UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            handles.as_ptr().cast(),
            size_of_val(&handles),
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    } != 0;
    let mut info = STARTUPINFOEXW::default();
    info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    let mut desktop: Vec<u16> = match window {
        NewWindow::Hidden => Vec::new(),
        NewWindow::ShownOn(name) => name.encode_utf16().chain([0]).collect(),
    };
    match window {
        NewWindow::Hidden => {
            info.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
            info.StartupInfo.wShowWindow = SW_HIDE as u16;
        }
        NewWindow::ShownOn(_) => {
            info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            info.StartupInfo.lpDesktop = desktop.as_mut_ptr();
        }
    }
    info.StartupInfo.hStdInput = nul.as_raw_handle();
    info.StartupInfo.hStdOutput = out.as_raw_handle();
    info.StartupInfo.hStdError = out.as_raw_handle();
    info.lpAttributeList = list;
    // Every argument quoted; none of the ones used here holds a quote.
    let mut line = format!("\"{}\"", cmd.get_program().to_string_lossy());
    for arg in cmd.get_args() {
        line.push_str(&format!(" \"{}\"", arg.to_string_lossy()));
    }
    let mut line: Vec<u16> = line.encode_utf16().chain([0]).collect();
    let changes: Vec<(OsString, Option<OsString>)> = cmd
        .get_envs()
        .map(|(k, v)| (k.to_owned(), v.map(ToOwned::to_owned)))
        .collect();
    let env = environment_block(&changes);
    let dir: Option<Vec<u16>> = cmd
        .get_current_dir()
        .map(|d| d.as_os_str().encode_wide().chain([0]).collect());
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: as in `spawn_shim`; the directory, when given, is
    // NUL-terminated.
    let created = attributed
        && unsafe {
            CreateProcessW(
                std::ptr::null(),
                line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_CONSOLE,
                env.as_ptr().cast(),
                dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr()),
                &raw const info.StartupInfo,
                &raw mut process,
            )
        } != 0;
    let e = os_error("CreateProcessW failed");
    // SAFETY: the list was initialized above and is no longer used.
    unsafe { DeleteProcThreadAttributeList(list) };
    if !created {
        return Err(e);
    }
    // SAFETY: both handles are new and owned only here.
    let (process_handle, _thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(process.hProcess),
            OwnedHandle::from_raw_handle(process.hThread),
        )
    };
    // SAFETY: a live process handle.
    if unsafe { WaitForSingleObject(process_handle.as_raw_handle(), 60_000) } != WAIT_OBJECT_0 {
        // SAFETY: a live process handle.
        unsafe { TerminateProcess(process_handle.as_raw_handle(), 1) };
        return Err("the command waited on a hidden console window for 60s".into());
    }
    let mut code = 1u32;
    // SAFETY: a live process handle and a live out-pointer.
    unsafe { GetExitCodeProcess(process_handle.as_raw_handle(), &raw mut code) };
    Ok(code)
}

/// Where Unix murk finds no terminal and refuses, Windows murk refuses too,
/// at once, instead of waiting for an answer no one can type: with no
/// console, with only a hidden console buffer (what a CI job's steps run
/// in), and in a console window started hidden. On the pseudoconsole the
/// same command gets past the question's gate.
#[test]
fn no_console_is_no_terminal() {
    let w = crate::world::World::team(&["alice"]).unwrap();
    let alice = w.m("alice");
    let fp = format!("SHA256:{}", "A".repeat(43));
    let refusal = "murk trust --unverify asks at a terminal";
    let unverify = || {
        let mut cmd = std_command(alice, &[]);
        cmd.args(["trust", "--unverify", &fp]);
        cmd
    };
    for (flags, what) in [
        (DETACHED_PROCESS, "no console"),
        (CREATE_NO_WINDOW, "a hidden console buffer"),
    ] {
        let mut cmd = unverify();
        cmd.creation_flags(flags).stdin(Stdio::null());
        let ran = Ran::of(&cmd.output().unwrap());
        assert_eq!(ran.code, Some(1), "{what}: {ran:?}");
        assert!(ran.stderr.contains(refusal), "{what}: {ran:?}");
    }
    let log = alice.home.join("hidden.log");
    let code = run_in_new_console(&unverify(), &log, &NewWindow::Hidden);
    let said = fs::read_to_string(&log).unwrap_or_default();
    assert_eq!(code, Ok(1), "a hidden console window: {said}");
    assert!(said.contains(refusal), "a hidden console window: {said}");

    let ran = run(&unverify(), None, &[], None);
    assert!(!ran.ok, "{ran:?}");
    assert!(
        !ran.stdout.contains(refusal) && ran.stdout.contains("records no pair"),
        "at the pseudoconsole the question can be asked: {ran:?}"
    );
}

/// A window station of this test's own with a desktop `Default`. No user
/// signs in to it, as none signs in to a service's window station or to the
/// one of a task that runs whether or not a user is signed in.
struct Station {
    station: HWINSTA,
    desktop: HDESK,
    name: String,
}

impl Station {
    fn create() -> Result<Self, String> {
        let name = format!("murk-test-{}", std::process::id());
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: a NUL-terminated name and no security attributes; the
        // handle is closed on drop.
        let station =
            unsafe { CreateWindowStationW(wide.as_ptr(), 0, GENERIC_ALL, std::ptr::null()) };
        if station.is_null() {
            return Err(os_error("CreateWindowStationW failed"));
        }
        // A desktop is made in the process's window station, so this process
        // moves to the new one for that call and back.
        // SAFETY: no arguments; the handle returned is not to be closed.
        let own = unsafe { GetProcessWindowStation() };
        let default: Vec<u16> = "Default".encode_utf16().chain([0]).collect();
        // SAFETY: live window station handles, a NUL-terminated name, and no
        // device, mode or security attributes.
        let desktop = unsafe {
            if SetProcessWindowStation(station) == 0 {
                std::ptr::null_mut()
            } else {
                let desktop = CreateDesktopW(
                    default.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    GENERIC_ALL,
                    std::ptr::null(),
                );
                SetProcessWindowStation(own);
                desktop
            }
        };
        if desktop.is_null() {
            let e = os_error("could not make a desktop in the new window station");
            // SAFETY: the window station was made above and is closed once.
            unsafe { CloseWindowStation(station) };
            return Err(e);
        }
        Ok(Self {
            station,
            desktop,
            name,
        })
    }

    /// The `station\desktop` name a process is started on.
    fn desktop_name(&self) -> String {
        format!("{}\\Default", self.name)
    }
}

impl Drop for Station {
    fn drop(&mut self) {
        // SAFETY: both were made in `create` and are closed once.
        unsafe {
            CloseDesktop(self.desktop);
            CloseWindowStation(self.station);
        }
    }
}

/// The console window probe's environment variable: the file it writes to.
const WINDOW_PROBE_VAR: &str = "MURK_TEST_CONSOLE_WINDOW_PROBE";
/// The console window probe's test name in this binary.
const WINDOW_PROBE_TEST: &str = "conpty::console_window_probe";

/// Not a check: started by [`a_window_on_a_desktop_no_one_uses_is_no_terminal`]
/// in a console window of its own. It writes to the file
/// `MURK_TEST_CONSOLE_WINDOW_PROBE` names whether its console has a window,
/// whether that window is shown, and whether murk counts the console as a
/// terminal: `window=<yes|no> shown=<yes|no> terminal=<yes|no>`. In a normal
/// test run the variable is unset and it does nothing.
#[test]
fn console_window_probe() {
    let Some(out) = std::env::var_os(WINDOW_PROBE_VAR) else {
        return;
    };
    let yes = |b: bool| if b { "yes" } else { "no" };
    // SAFETY: no arguments; returns this process's console window or null.
    let window = unsafe { GetConsoleWindow() };
    // SAFETY: a window handle or null; null is not shown.
    let shown = !window.is_null() && unsafe { IsWindowVisible(window) } != 0;
    let terminal = murk_cli::console::Console::open().is_some();
    let _ = fs::write(
        &out,
        format!(
            "window={} shown={} terminal={}",
            yes(!window.is_null()),
            yes(shown),
            yes(terminal)
        ),
    );
    std::process::exit(0);
}

/// A console window on a desktop no signed-in user has (a window station
/// other than the visible `WinSta0`, where a service or a task that runs
/// whether or not a user is signed in gets its windows) is no terminal: murk
/// refuses at once where it would otherwise wait until killed. A probe in
/// the same place shows that its console has a window, so the refusal is not
/// for want of one. (Windows reports such a window as not shown, so the
/// visibility check alone already refuses here.)
#[test]
fn a_window_on_a_desktop_no_one_uses_is_no_terminal() {
    let station = Station::create().unwrap();
    let place = NewWindow::ShownOn(station.desktop_name());

    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("window.txt");
    let exe = std::env::current_exe().unwrap();
    let mut probe = Command::new(exe);
    probe
        .args([WINDOW_PROBE_TEST, "--exact", "--quiet"])
        .env(WINDOW_PROBE_VAR, &out);
    let code = run_in_new_console(&probe, &dir.path().join("probe.log"), &place);
    let seen = fs::read_to_string(&out).unwrap_or_default();
    assert!(
        seen.starts_with("window=yes ") && seen.ends_with(" terminal=no"),
        "a console window on the test's own window station: {seen:?} (probe exit {code:?})"
    );

    let w = crate::world::World::team(&["alice"]).unwrap();
    let alice = w.m("alice");
    let fp = format!("SHA256:{}", "A".repeat(43));
    let mut cmd = std_command(alice, &[]);
    cmd.args(["trust", "--unverify", &fp]);
    let log = alice.home.join("station.log");
    let code = run_in_new_console(&cmd, &log, &place);
    let said = fs::read_to_string(&log).unwrap_or_default();
    assert_eq!(code, Ok(1), "murk on a desktop no one uses: {said}");
    assert!(
        said.contains("murk trust --unverify asks at a terminal"),
        "murk on a desktop no one uses: {said}"
    );
}
