// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A pseudo-terminal for tests that need murk to see a real terminal.

// Each integration binary compiles this module; most use only part of it.
#![allow(dead_code)]

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

/// The master side of a pseudo-terminal. A thread reads and discards what
/// the processes on it write, so a writer never blocks on a full buffer
/// and, on macOS, a session leader's exit never waits for its output to
/// drain. Dropping it hangs the terminal up.
pub struct Pty {
    pub master: OwnedFd,
    stop: Arc<AtomicBool>,
    drain: Option<JoinHandle<()>>,
}

impl Drop for Pty {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(drain) = self.drain.take() {
            drain.join().unwrap();
        }
    }
}

/// A new pseudo-terminal: (master, slave).
pub fn open_pty() -> (Pty, OwnedFd) {
    // ptsname returns a shared buffer, and tests run on several threads.
    static PTSNAME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    // SAFETY: plain libc calls; each returned fd is checked and owned once.
    let (master, slave) = unsafe {
        let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(master >= 0, "posix_openpt failed");
        let master = OwnedFd::from_raw_fd(master);
        assert_ne!(
            libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC),
            -1
        );
        assert_eq!(libc::grantpt(master.as_raw_fd()), 0);
        assert_eq!(libc::unlockpt(master.as_raw_fd()), 0);
        let guard = PTSNAME.lock().unwrap();
        let name = libc::ptsname(master.as_raw_fd());
        assert!(!name.is_null(), "ptsname failed");
        let slave = libc::open(name, libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        drop(guard);
        assert!(slave >= 0, "opening the pty slave failed");
        // No echo: keys typed for a reader stay out of the output.
        let mut termios: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(slave, &raw mut termios), 0);
        termios.c_lflag &= !(libc::ECHO | libc::ECHOCTL);
        assert_eq!(libc::tcsetattr(slave, libc::TCSANOW, &raw const termios), 0);
        (master, OwnedFd::from_raw_fd(slave))
    };
    let stop = Arc::new(AtomicBool::new(false));
    let fd = master.as_raw_fd();
    let drain = {
        let stop = Arc::clone(&stop);
        // The fd stays open until `Pty::drop` has joined this thread.
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::SeqCst) {
                let mut poll = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: poll and read on a live fd into live buffers.
                unsafe {
                    if libc::poll(&raw mut poll, 1, 50) > 0
                        && libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) <= 0
                    {
                        // Every slave fd is closed (EIO on Linux, EOF on
                        // macOS): nothing is left to drain.
                        break;
                    }
                }
            }
        })
    };
    let pty = Pty {
        master,
        stop,
        drain: Some(drain),
    };
    (pty, slave)
}

/// Type `keys` at the terminal, one at a time.
pub fn type_keys(pty: &Pty, keys: &[u8]) {
    for key in keys {
        // SAFETY: writes one byte from a live buffer to the pty master.
        let written =
            unsafe { libc::write(pty.master.as_raw_fd(), std::ptr::from_ref(key).cast(), 1) };
        assert_eq!(written, 1);
        std::thread::sleep(Duration::from_millis(200));
    }
}
