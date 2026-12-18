// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The Windows console as murk's terminal: what `/dev/tty` is on Unix
//! (SPEC.md, Terminals). The console's input and screen buffers are opened
//! by name (`CONIN$`, `CONOUT$`), so they reach the console this process is
//! attached to even when stdin and stdout are pipes or files: stdin never
//! answers a question asked here.
//!
//! A question asked where no one can answer it would wait until the process
//! is killed, where on Unix the same command finds no terminal and refuses.
//! So a console counts as a terminal only when someone can type into it:
//!
//! - one hosted by a terminal program through a pseudoconsole (Windows
//!   Terminal, an IDE's terminal, an SSH server), whose window is the
//!   pseudoconsole's stand-in: the host relays what its user types;
//! - a classic console window that is shown, on the desktop of a signed-in
//!   user: the process is in a user's session (not session 0), in the window
//!   station `WinSta0`, and that window station is visible.
//!
//! These have none, and a question refuses at once:
//!
//! - a process with no console (`DETACHED_PROCESS`, a service);
//! - a console that is a hidden buffer with no window (`CREATE_NO_WINDOW`),
//!   as a CI job's steps run in;
//! - a classic console window started hidden (`SW_HIDE`);
//! - a classic console window on a desktop no one uses: a service's, or one
//!   in a window station other than the visible `WinSta0`, as a task
//!   scheduled to run whether or not a user is signed in.
//!
//! When a pseudoconsole's input closes while murk waits on it, the console
//! host goes away and Windows ends the processes on it: the question ends
//! with murk, unanswered, before anything is written.
//!
//! Text goes through the wide-character calls (`ReadConsoleW`,
//! `WriteConsoleW`), so an answer reads back as the UTF-8 that was typed and
//! a prompt shows as written, whatever the console's code page. The byte
//! calls convert through that code page, which is rarely UTF-8, and with
//! code page 65001 conhost returns nothing for a non-ASCII character typed;
//! changing the code page would also change it for every other process on
//! the console.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{GetConsoleWindow, ReadConsoleW, WriteConsoleW};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::StationsAndDesktops::{
    GetProcessWindowStation, GetUserObjectInformationW, UOI_FLAGS, UOI_NAME, USEROBJECTFLAGS,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetClassNameW, IsWindowVisible, WSF_VISIBLE};

/// UTF-16 units read per call: a typed line longer than this is read over
/// several calls.
const READ_UNITS: usize = 4096;

/// The class of the window a pseudoconsole gives its clients in place of a
/// console window. It is never shown; the terminal program hosting the
/// pseudoconsole is what the person sees.
const PSEUDOCONSOLE_WINDOW: &str = "PseudoConsoleWindow";

/// Whether someone can type into this process's console: it is hosted
/// through a pseudoconsole, or its window is shown on a signed-in user's
/// desktop.
fn can_type() -> bool {
    // SAFETY: no arguments; returns this process's console window or null.
    let window = unsafe { GetConsoleWindow() };
    if window.is_null() {
        return false;
    }
    let mut class = [0u16; 64];
    // SAFETY: a window handle (a stale one fails) and a buffer of the
    // length given.
    let n = unsafe {
        GetClassNameW(
            window,
            class.as_mut_ptr(),
            class.len().try_into().unwrap_or(0),
        )
    };
    let class = String::from_utf16_lossy(&class[..usize::try_from(n).unwrap_or(0)]);
    if class == PSEUDOCONSOLE_WINDOW {
        return true;
    }
    // SAFETY: as above.
    (unsafe { IsWindowVisible(window) } != 0) && on_a_users_desktop()
}

/// Whether this process runs where a signed-in user sees its windows: in a
/// session other than session 0 (services), in the window station
/// `WinSta0`, which is visible.
fn on_a_users_desktop() -> bool {
    let mut session = 0u32;
    // SAFETY: this process's id and a live out-pointer.
    if unsafe { ProcessIdToSessionId(std::process::id(), &raw mut session) } == 0 || session == 0 {
        return false;
    }
    // SAFETY: no arguments; the handle returned is not to be closed.
    let station = unsafe { GetProcessWindowStation() };
    if station.is_null() {
        return false;
    }
    let mut name = [0u16; 64];
    let mut needed = 0u32;
    // SAFETY: a live window station handle and a buffer of the byte length
    // given.
    let named = unsafe {
        GetUserObjectInformationW(
            station,
            UOI_NAME,
            name.as_mut_ptr().cast(),
            u32::try_from(size_of_val(&name)).unwrap_or(0),
            &raw mut needed,
        )
    } != 0;
    let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    if !named || !String::from_utf16_lossy(&name[..len]).eq_ignore_ascii_case("WinSta0") {
        return false;
    }
    let mut flags = USEROBJECTFLAGS::default();
    // SAFETY: as above, with a live flags struct of the size given.
    let read = unsafe {
        GetUserObjectInformationW(
            station,
            UOI_FLAGS,
            (&raw mut flags).cast(),
            u32::try_from(size_of::<USEROBJECTFLAGS>()).unwrap_or(0),
            &raw mut needed,
        )
    } != 0;
    read && flags.dwFlags & u32::try_from(WSF_VISIBLE).unwrap_or(0) != 0
}

/// The console this process is attached to, opened for one question.
pub struct Console {
    input: OwnedHandle,
    output: OwnedHandle,
    /// Bytes of a line already read from the console and not yet returned.
    pending: RefCell<VecDeque<u8>>,
    /// A high surrogate that ended the last read, joined to the next unit.
    carry: Cell<Option<u16>>,
}

/// Open `name` (`CONIN$` or `CONOUT$`) for reading and writing, as the
/// console calls need.
fn open(name: &str) -> Option<OwnedHandle> {
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: a NUL-terminated name, no security attributes and no template;
    // the handle returned is owned by the caller.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return None;
    }
    // SAFETY: a valid handle just opened, owned only here.
    Some(unsafe { OwnedHandle::from_raw_handle(handle) })
}

impl Console {
    /// The console of this process; `None` when it has none, or none that
    /// someone can type into.
    pub fn open() -> Option<Self> {
        if !can_type() {
            return None;
        }
        Some(Self {
            input: open("CONIN$")?,
            output: open("CONOUT$")?,
            pending: RefCell::new(VecDeque::new()),
            carry: Cell::new(None),
        })
    }

    /// Read what the console gives in one call (in line input mode, at most
    /// one typed line) into `pending`. Returns false at the end of input.
    fn fill(&self) -> io::Result<bool> {
        let mut units = [0u16; READ_UNITS];
        let start = usize::from(self.carry.get().is_some());
        if let Some(high) = self.carry.take() {
            units[0] = high;
        }
        let mut read = 0u32;
        // SAFETY: the buffer holds READ_UNITS units and the call writes at
        // most the count given, from `start` on.
        let ok = unsafe {
            ReadConsoleW(
                self.input.as_raw_handle(),
                units[start..].as_mut_ptr().cast(),
                u32::try_from(READ_UNITS - start).unwrap_or(0),
                &raw mut read,
                std::ptr::null(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if read == 0 {
            return Ok(false);
        }
        let mut end = start + read as usize;
        if (0xD800..0xDC00).contains(&units[end - 1]) {
            end -= 1;
            self.carry.set(Some(units[end]));
        }
        self.pending
            .borrow_mut()
            .extend(String::from_utf16_lossy(&units[..end]).bytes());
        Ok(true)
    }
}

impl Read for &Console {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.pending.borrow().is_empty() {
            if !self.fill()? {
                return Ok(0);
            }
        }
        let mut pending = self.pending.borrow_mut();
        let n = buf.len().min(pending.len());
        for (slot, byte) in buf.iter_mut().zip(pending.drain(..n)) {
            *slot = byte;
        }
        Ok(n)
    }
}

impl Write for Console {
    /// Writes the longest whole-character prefix of `buf`. murk writes only
    /// formatted text, so a character is never split across calls.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let text = buf.utf8_chunks().next().map_or("", |c| c.valid());
        if text.is_empty() && !buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the console is written UTF-8 text only",
            ));
        }
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut done = 0;
        while done < units.len() {
            let mut wrote = 0u32;
            // SAFETY: the pointer and count stay within `units`.
            let ok = unsafe {
                WriteConsoleW(
                    self.output.as_raw_handle(),
                    units[done..].as_ptr(),
                    u32::try_from(units.len() - done).unwrap_or(u32::MAX),
                    &raw mut wrote,
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if wrote == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "the console took none of the text",
                ));
            }
            done += wrote as usize;
        }
        Ok(text.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
