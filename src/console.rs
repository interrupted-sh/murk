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
//! So murk counts a console as a terminal only in these cases:
//!
//! - its window has the class of a pseudoconsole's stand-in window: the
//!   console is hosted by a program through a pseudoconsole (Windows
//!   Terminal, an IDE's terminal, an SSH server), which relays what is typed
//!   into it;
//! - it is a classic console window that `IsWindowVisible` reports shown,
//!   and the process is in a session other than session 0 and in the window
//!   station `WinSta0` with `WSF_VISIBLE` set ([`on_a_users_desktop`]).
//!
//! In every other case the question refuses at once: no console
//! (`DETACHED_PROCESS`, a service); a hidden console buffer with no window
//! (`CREATE_NO_WINDOW`, as a CI job's steps run in); a classic window that
//! is not shown (`SW_HIDE`); a window whose class cannot be read; and a
//! classic window in session 0 or in another window station. murk does not
//! check the input desktop: a shown window on a signed-in user's desktop
//! counts even when the workstation is locked or no one is at it, and there
//! a question waits, as on Unix at a terminal no one watches.
//!
//! When a pseudoconsole's input closes while murk waits on a question, the
//! console host goes away and Windows ends the processes on it. The
//! unanswered question never authorizes or verifies a pair and never
//! publishes a vault. What the same command legitimately wrote before it
//! asked, such as a newly accepted revision recorded when it opened the vault
//! or an earlier place answer, stays written. The locks it held are released
//! when Windows ends the process.
//!
//! Text goes through the wide-character calls (`ReadConsoleW`,
//! `WriteConsoleW`), so an answer reads back as the UTF-8 that was typed and
//! a prompt shows as written, whatever the console's code page. The byte
//! calls convert through that code page, which is rarely UTF-8, and with
//! code page 65001 conhost returns nothing for a non-ASCII character typed;
//! changing the code page would also change it for every other process on
//! the console.

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::Console;

/// `WSF_VISIBLE` (WinUser.h): the window station has visible display
/// surfaces. Only the interactive `WinSta0` of a signed-in session has it.
const WSF_VISIBLE: u32 = 1;

/// Whether a process in `session`, in the window station named `station`
/// whose `UOI_FLAGS` are `station_flags`, is on a signed-in user's desktop:
/// not session 0 (services), the window station `WinSta0`, and that window
/// station visible.
#[cfg_attr(not(windows), allow(dead_code))]
fn on_a_users_desktop(session: u32, station: &str, station_flags: u32) -> bool {
    session != 0 && station.eq_ignore_ascii_case("WinSta0") && station_flags & WSF_VISIBLE != 0
}

#[cfg(test)]
mod tests {
    use super::on_a_users_desktop;

    #[test]
    fn only_a_visible_winsta0_outside_session_0_is_a_users_desktop() {
        assert!(on_a_users_desktop(1, "WinSta0", 1));
        assert!(on_a_users_desktop(2, "winsta0", 1 | 2));
        assert!(
            !on_a_users_desktop(0, "WinSta0", 1),
            "session 0 is services'"
        );
        assert!(
            !on_a_users_desktop(1, "Service-0x0-3e7$", 1),
            "another window station is no user's desktop"
        );
        assert!(
            !on_a_users_desktop(1, "WinSta0", 0),
            "a window station without visible display surfaces"
        );
        assert!(!on_a_users_desktop(1, "", 1));
    }
}
