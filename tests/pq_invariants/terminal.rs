// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! murk on a terminal and in a shell. Every verification question and
//! salvage's commit-prefix question read their answer from the terminal
//! (`/dev/tty`, or the Windows console), never from stdin (SPEC.md,
//! Salvaging a revision from before a revoke, Terminals), so a command that
//! must be answered runs here on a new terminal: on Unix as the session
//! leader of a new pseudo-terminal, on Windows on a new pseudoconsole
//! ([`super::conpty`]).

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use crate::common::machines::Machine;
use crate::driver::{Evidence, Ran};

/// `text` in POSIX single quotes (`'` as `'\''`): how salvage quotes every
/// argument of the command it prints (SPEC.md line 1413).
pub fn sh_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// A command that never ran.
pub fn broken(why: impl Into<String>) -> Ran {
    Ran {
        ok: false,
        code: None,
        stdout: String::new(),
        stderr: why.into(),
    }
}

/// `base`'s working directory and environment (including the variables
/// removed) carried onto `cmd`.
pub fn carry_env(base: &assert_cmd::Command, cmd: &mut Command) {
    if let Some(dir) = base.get_current_dir() {
        cmd.current_dir(dir);
    }
    for (key, value) in base.get_envs() {
        match value {
            Some(value) => cmd.env(key, value),
            None => cmd.env_remove(key),
        };
    }
}

/// The murk of `m`, as a standard command with `env` set on top.
pub fn std_command(m: &Machine, env: &[(&str, &str)]) -> Command {
    let base = m.murk();
    let mut cmd = Command::new(base.get_program());
    carry_env(&base, &mut cmd);
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd
}

/// `murk args` on `m` with `env` and `stdin`: no terminal anywhere.
pub fn run_plain(m: &Machine, args: &[String], env: &[(&str, &str)], stdin: &str) -> Ran {
    let mut cmd = m.murk();
    cmd.args(args);
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd.write_stdin(stdin.to_string());
    match cmd.output() {
        Ok(out) => Ran::of(&out),
        Err(e) => broken(format!("could not run murk: {e}")),
    }
}

/// `args` with `--vault vault` on `m`, `stdin` piped.
pub fn at_vault(m: &Machine, vault: &str, args: &[&str], stdin: &str) -> Ran {
    let mut all: Vec<String> = args.iter().map(ToString::to_string).collect();
    all.extend(["--vault".to_string(), vault.to_string()]);
    run_plain(m, &all, &[], stdin)
}

/// `script` in `sh` on `m` (its directory and environment), with a shell
/// function `murk` that runs the murk under test: how a user pastes the
/// command salvage prints.
pub fn run_sh(m: &Machine, script: &str, stdin: &str) -> Ran {
    let base = m.murk();
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(format!("murk() {{ \"$MURK_BIN\" \"$@\"; }}\n{script}"));
    carry_env(&base, &mut cmd);
    cmd.env("MURK_BIN", base.get_program());
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => return broken(format!("could not run sh: {e}")),
    };
    if let Some(mut pipe) = child.stdin.take() {
        let _ = pipe.write_all(stdin.as_bytes());
    }
    match child.wait_with_output() {
        Ok(out) => Ran::of(&out),
        Err(e) => broken(format!("could not wait for sh: {e}")),
    }
}

/// Run `cmd` as the session leader of a new pseudo-terminal that is its
/// stdin and stderr (and its stdout, unless `stdout_to` names a file), type
/// each of `answers` as a line once the command has stopped printing, and
/// return what it did. Everything the terminal showed is `stdout` (or
/// `stderr`, when stdout went to the file), line ends normalised.
#[cfg(unix)]
pub fn run_on_pty(mut cmd: Command, answers: &[String], stdout_to: Option<&Path>) -> Ran {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::{Duration, Instant};

    let (mut master_fd, mut slave_fd): (libc::c_int, libc::c_int) = (-1, -1);
    // SAFETY: openpty fills in both descriptors on success; the name,
    // termios and window size arguments may be null.
    let opened = unsafe {
        libc::openpty(
            &raw mut master_fd,
            &raw mut slave_fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if opened != 0 {
        return broken("openpty failed");
    }
    // SAFETY: both descriptors are new and owned only here.
    let (master, slave) = unsafe {
        (
            OwnedFd::from_raw_fd(master_fd),
            OwnedFd::from_raw_fd(slave_fd),
        )
    };
    // No echo: what is typed stays out of the output.
    // SAFETY: plain termios calls on a live descriptor and a live struct.
    unsafe {
        let mut term: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(slave.as_raw_fd(), &raw mut term) == 0 {
            term.c_lflag &= !(libc::ECHO | libc::ECHOCTL);
            libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &raw const term);
        }
    }
    let spawned = spawn_on_pty(&mut cmd, &slave, stdout_to);
    // The parent's copies of the slave must go, or the master never sees
    // the hang-up when the command exits.
    drop(cmd);
    drop(slave);
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => return broken(format!("could not start the command: {e}")),
    };

    let fd = master.as_raw_fd();
    let start = Instant::now();
    let mut last = start;
    let mut shown: Vec<u8> = Vec::new();
    let mut typed = 0;
    loop {
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll and read on a live descriptor into a live buffer.
        let ready = unsafe { libc::poll(&raw mut poll, 1, 100) };
        if ready > 0 {
            let mut buf = [0u8; 4096];
            // SAFETY: a read into a live buffer of the length given.
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            shown.extend_from_slice(&buf[..n as usize]);
            last = Instant::now();
        } else if typed < answers.len()
            && (!shown.is_empty() || start.elapsed() > Duration::from_secs(5))
            && last.elapsed() >= Duration::from_millis(250)
        {
            let line = format!("{}\n", answers[typed]);
            // SAFETY: write from a live buffer to the live master.
            unsafe { libc::write(fd, line.as_ptr().cast(), line.len()) };
            typed += 1;
            last = Instant::now();
        }
        if start.elapsed() > Duration::from_secs(180) {
            let _ = child.kill();
            break;
        }
    }
    drop(master);
    let status = match child.wait() {
        Ok(status) => status,
        Err(e) => return broken(format!("could not wait for the command: {e}")),
    };
    let screen = String::from_utf8_lossy(&shown)
        .replace("\r\n", "\n")
        .replace('\r', "");
    match stdout_to {
        Some(file) => Ran {
            ok: status.success(),
            code: status.code(),
            stdout: fs::read_to_string(file).unwrap_or_default(),
            stderr: screen,
        },
        None => Ran {
            ok: status.success(),
            code: status.code(),
            stdout: screen,
            stderr: String::new(),
        },
    }
}

#[cfg(unix)]
pub fn spawn_on_pty(
    cmd: &mut Command,
    slave: &std::os::fd::OwnedFd,
    stdout_to: Option<&Path>,
) -> std::io::Result<Child> {
    use std::os::unix::process::CommandExt;

    cmd.stdin(Stdio::from(slave.try_clone()?));
    cmd.stderr(Stdio::from(slave.try_clone()?));
    match stdout_to {
        Some(path) => cmd.stdout(Stdio::from(fs::File::create(path)?)),
        None => cmd.stdout(Stdio::from(slave.try_clone()?)),
    };
    // SAFETY: only async-signal-safe calls run between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.spawn()
}

/// Run `cmd` on a new pseudoconsole that is its stdin and stderr (and its
/// stdout, unless `stdout_to` names a file), as the Unix [`run_on_pty`]
/// does on a pseudo-terminal.
#[cfg(windows)]
pub fn run_on_pty(cmd: Command, answers: &[String], stdout_to: Option<&Path>) -> Ran {
    super::conpty::run(&cmd, None, answers, stdout_to)
}

/// [`run_on_pty`] with `stdin` on a pipe instead of the terminal: what the
/// command reads from stdin is `stdin`, and what it reads from the terminal
/// is what the terminal types.
#[cfg(unix)]
pub fn run_on_pty_with_stdin(
    cmd: Command,
    stdin: &str,
    answers: &[String],
    stdout_to: Option<&Path>,
) -> Ran {
    run_on_pty(piped_into(&cmd, stdin), answers, stdout_to)
}

/// [`run_on_pty`] with `stdin` on a pipe instead of the console: what the
/// command reads from stdin is `stdin`, and what it reads from the console
/// is what the console types.
#[cfg(windows)]
pub fn run_on_pty_with_stdin(
    cmd: Command,
    stdin: &str,
    answers: &[String],
    stdout_to: Option<&Path>,
) -> Ran {
    super::conpty::run(&cmd, Some(stdin), answers, stdout_to)
}

/// `cmd` run through a new `sh` that pipes `stdin` into it, with `cmd`'s
/// directory and environment (the variables it removes included): `cmd` reads
/// `stdin` from the pipe, and the pseudo-terminal that [`run_on_pty`] gives the
/// `sh` stays its controlling terminal, the one `/dev/tty` opens (SPEC.md
/// line 1378).
#[cfg(unix)]
pub fn piped_into(cmd: &Command, stdin: &str) -> Command {
    let mut sh = Command::new("sh");
    sh.arg("-c")
        .arg(r#"printf '%s' "$MURK_TEST_PIPED" | "$@""#)
        .arg("sh")
        .arg(cmd.get_program())
        .args(cmd.get_args());
    if let Some(dir) = cmd.get_current_dir() {
        sh.current_dir(dir);
    }
    for (key, value) in cmd.get_envs() {
        match value {
            Some(value) => sh.env(key, value),
            None => sh.env_remove(key),
        };
    }
    sh.env("MURK_TEST_PIPED", stdin);
    sh
}

/// murk with `args` and `env` on `m` on a terminal, typing `answers`.
pub fn on_terminal(
    m: &Machine,
    args: &[String],
    env: &[(&str, &str)],
    answers: &[String],
    json: bool,
) -> Ran {
    let mut cmd = std_command(m, env);
    cmd.args(args).env("NO_COLOR", "1").env("TERM", "dumb");
    let file = m.home.join("terminal-stdout.json");
    run_on_pty(cmd, answers, json.then_some(file.as_path()))
}

/// The flags of `ev` on a salvage or `murk add --salvaged-from` command
/// (the bundle is written to a file in `m`'s home).
pub fn evidence_flags(m: &Machine, ev: &Evidence) -> Result<Vec<String>, String> {
    Ok(match ev {
        Evidence::Verified => Vec::new(),
        Evidence::Pair(r, s) => vec!["--pair".into(), r.to_string(), s.to_string()],
        Evidence::Bundle(text, _) => {
            let file = m.home.join("salvage-bundle.txt");
            fs::write(&file, text).map_err(|e| e.to_string())?;
            vec!["--bundle".into(), file.display().to_string()]
        }
        Evidence::Unattributed => vec!["--unattributed".into()],
    })
}

/// `murk salvage REV` on a terminal: `ev`, then `prefix` typed at the review
/// question (after the answer to the bundle comparison when there is one).
/// `env` is extra environment; `vault` and `json` as in [`driver::salvage`].
pub fn salvage_tty(
    m: &Machine,
    rev: &str,
    ev: &Evidence,
    prefix: &str,
    json: bool,
    vault: Option<&str>,
    env: &[(&str, &str)],
) -> Ran {
    let mut args: Vec<String> = vec!["salvage".into(), rev.into()];
    if let Some(v) = vault {
        args.extend(["--vault".into(), v.into()]);
    }
    if json {
        args.push("--json".into());
    }
    match evidence_flags(m, ev) {
        Ok(flags) => args.extend(flags),
        Err(e) => return broken(e),
    }
    let mut answers = Vec::new();
    if let Evidence::Bundle(_, yes) = ev {
        answers.push(if *yes { "y" } else { "n" }.to_string());
    }
    answers.push(prefix.to_string());
    on_terminal(m, &args, env, &answers, json)
}

/// `murk trust --unverify <recipient fp>` on a terminal, answering the
/// shown pair `yes` or not.
pub fn trust_unverify_tty(m: &Machine, recipient: &str, yes: bool) -> Ran {
    let args: Vec<String> = ["trust", "--unverify", recipient]
        .iter()
        .map(ToString::to_string)
        .collect();
    on_terminal(
        m,
        &args,
        &[],
        &[if yes { "y" } else { "n" }.to_string()],
        false,
    )
}

/// `murk group confirm|add G [--member WHO] --bundle FILE --yes`: the bundle
/// with `--yes`, which leaves the pair unverified (SPEC.md line 1472).
pub fn group_bundle_yes(
    m: &Machine,
    verb: &str,
    group: &str,
    member: Option<&str>,
    bundle: &str,
) -> Ran {
    let file = m.home.join("group-bundle.txt");
    if let Err(e) = fs::write(&file, bundle) {
        return broken(format!("could not write the bundle file: {e}"));
    }
    let mut args: Vec<String> = vec!["group".into(), verb.into(), group.into()];
    if let Some(who) = member {
        args.extend(["--member".into(), who.into()]);
    }
    args.extend([
        "--bundle".into(),
        file.display().to_string(),
        "--yes".into(),
    ]);
    run_plain(m, &args, &[], "")
}
