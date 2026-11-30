//! RAII local TTY raw-mode guard (`RawTermGuard`), `TIOCGWINSZ` window-size probing, and
//! non-blocking `poll(2)` stdin reader thread for `stratabox ssh`.

use nix::libc;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use stratabox_proto::models::{DEFAULT_PTY_COLS, DEFAULT_PTY_ROWS};
use tokio::sync::mpsc;

const STDIN_CHUNK_BYTES: usize = 4096;

/// RAII terminal raw-mode guard that saves the original `libc::termios` of `fd`, switches `fd`
/// into raw mode (`cfmakeraw` + `TCSADRAIN`), and unconditionally restores the saved `termios`
/// on drop (including early `?` error returns and panic unwinding).
pub struct RawTermGuard {
    fd: i32,
    orig: libc::termios,
}

impl RawTermGuard {
    /// Put `fd` into raw terminal mode unconditionally, returning an error if `fd` is not a TTY.
    pub fn enter_on_fd(fd: i32) -> io::Result<Self> {
        // SAFETY: `orig` is zero-initialized POD before `tcgetattr` populates it.
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut orig as *mut libc::termios) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut raw = orig;
        // SAFETY: `cfmakeraw` mutates termios flags in-place.
        unsafe {
            libc::cfmakeraw(&mut raw as *mut libc::termios);
        }
        if unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, &raw as *const libc::termios) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, orig })
    }

    /// Enter raw terminal mode iff `libc::isatty(fd) == 1`; returns `Ok(None)` for pipes/files.
    pub fn enter_if_tty(fd: i32) -> io::Result<Option<Self>> {
        // SAFETY: `isatty` safely inspects descriptor type.
        if unsafe { libc::isatty(fd) } == 1 {
            Self::enter_on_fd(fd).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Original saved `libc::termios` snapshot captured before entering raw mode.
    pub fn original_termios(&self) -> &libc::termios {
        &self.orig
    }
}

impl Drop for RawTermGuard {
    fn drop(&mut self) {
        // SAFETY: restores original `termios` attributes captured from `self.fd`.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSADRAIN, &self.orig as *const libc::termios);
        }
    }
}

/// Query `(cols, rows)` terminal dimensions from `fd` via `TIOCGWINSZ`.
pub fn query_winsize_fd(fd: i32) -> Option<(u16, u16)> {
    // SAFETY: `winsize` is plain-old-data initialized to zero before `ioctl(TIOCGWINSZ)`.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ as _, &mut ws as *mut libc::winsize) };
    if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        Some((ws.ws_col, ws.ws_row))
    } else {
        None
    }
}

pub(super) fn detect_local_terminal_size(
    cols_arg: Option<u16>,
    rows_arg: Option<u16>,
) -> (u16, u16) {
    let detected = query_winsize_fd(libc::STDIN_FILENO)
        .or_else(|| query_winsize_fd(libc::STDOUT_FILENO))
        .unwrap_or((DEFAULT_PTY_COLS, DEFAULT_PTY_ROWS));
    (
        cols_arg.unwrap_or(detected.0).max(1),
        rows_arg.unwrap_or(detected.1).max(1),
    )
}

#[derive(Debug)]
pub(super) enum SshInputEvent {
    Stdin(Vec<u8>),
    StdinEof,
    Resize { cols: u16, rows: u16 },
    Signal(i32),
}

pub(super) fn spawn_stdin_poll_reader(
    stop_flag: Arc<AtomicBool>,
    tx: mpsc::UnboundedSender<SshInputEvent>,
) {
    let _ = std::thread::Builder::new()
        .name("stratabox-ssh-stdin".to_string())
        .spawn(move || {
            let mut buf = [0u8; STDIN_CHUNK_BYTES];
            while !stop_flag.load(Ordering::Acquire) {
                let mut pfd = libc::pollfd {
                    fd: libc::STDIN_FILENO,
                    events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                    revents: 0,
                };
                // SAFETY: `pfd` is a valid stack `pollfd` polling `STDIN_FILENO`.
                let rc = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, 50) };
                if rc == 0 {
                    continue;
                }
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    let _ = tx.send(SshInputEvent::StdinEof);
                    break;
                }
                if (pfd.revents & libc::POLLNVAL) != 0 {
                    let _ = tx.send(SshInputEvent::StdinEof);
                    break;
                }

                // SAFETY: `buf` is a valid mutable stack buffer.
                let n = unsafe {
                    libc::read(
                        libc::STDIN_FILENO,
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n == 0 {
                    let _ = tx.send(SshInputEvent::StdinEof);
                    break;
                }
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if matches!(
                        err.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) {
                        continue;
                    }
                    let _ = tx.send(SshInputEvent::StdinEof);
                    break;
                }
                if tx.send(SshInputEvent::Stdin(buf[..(n as usize)].to_vec())).is_err() {
                    break;
                }
            }
        });
}
