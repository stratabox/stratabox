use super::*;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

#[test]
fn raw_term_guard_switches_pty_to_raw_mode_and_restores_termios_on_drop_and_panic() {
    let mut master_raw: libc::c_int = -1;
    let mut slave_raw: libc::c_int = -1;
    let mut ws = libc::winsize {
        ws_row: 37,
        ws_col: 114,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let rc = unsafe {
        libc::openpty(
            &mut master_raw,
            &mut slave_raw,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut ws as *mut libc::winsize,
        )
    };
    assert_eq!(rc, 0, "openpty must succeed");
    let _master = unsafe { OwnedFd::from_raw_fd(master_raw) };
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };
    let sfd = slave.as_raw_fd();

    assert_eq!(query_winsize_fd(sfd), Some((114, 37)));

    let mut before: libc::termios = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::tcgetattr(sfd, &mut before) }, 0);
    assert_ne!(before.c_lflag & (libc::ECHO | libc::ICANON), 0);

    {
        let guard = RawTermGuard::enter_on_fd(sfd).expect("enter_on_fd");
        assert_eq!(guard.original_termios().c_lflag, before.c_lflag);
        let mut during: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(sfd, &mut during) }, 0);
        assert_eq!(
            during.c_lflag & (libc::ECHO | libc::ICANON | libc::ISIG),
            0,
            "cfmakeraw must clear ECHO, ICANON, and ISIG"
        );
    }

    let mut after_drop: libc::termios = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::tcgetattr(sfd, &mut after_drop) }, 0);
    assert_eq!(
        after_drop.c_lflag, before.c_lflag,
        "RawTermGuard Drop must restore original c_lflag"
    );
    assert_eq!(after_drop.c_iflag, before.c_iflag);
    assert_eq!(after_drop.c_oflag, before.c_oflag);

    // Also verify restoration across stack unwinding (panic).
    let unwind_res = std::panic::catch_unwind(|| {
        let _guard = RawTermGuard::enter_on_fd(sfd).expect("enter_on_fd before panic");
        let mut during_panic: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(sfd, &mut during_panic) }, 0);
        assert_eq!(during_panic.c_lflag & libc::ICANON, 0);
        panic!("simulated panic inside raw terminal session");
    });
    assert!(unwind_res.is_err());

    let mut after_panic: libc::termios = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::tcgetattr(sfd, &mut after_panic) }, 0);
    assert_eq!(
        after_panic.c_lflag, before.c_lflag,
        "RawTermGuard must restore original termios even when panicking"
    );
}
