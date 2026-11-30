use super::*;

#[test]
fn parse_proc_stat_handles_parens_and_spaces_in_comm() {
    let sample = "4242 (weird (proc) name) Z 100 4200 4200 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 12345 0 0";
    let parsed = parse_proc_stat(sample).expect("valid stat line");
    assert_eq!(parsed, (4242, 'Z', 100, 4200));
}

#[tokio::test]
async fn child_tracker_spawn_command_prevents_reaper_stealing_exit_status() {
    let tracker = ChildTracker::new();
    let reaper_tracker = tracker.clone();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    // Hammer `reap_orphan_zombies()` continuously on a background OS thread while spawning
    // short-lived `/bin/sh -c "exit 42"` children to prove zero `ECHILD` status loss.
    let bg = std::thread::spawn(move || {
        while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
            reaper_tracker.reap_orphan_zombies();
            std::thread::yield_now();
        }
    });

    for _ in 0..25 {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg("exit 42");
        let (mut child, _pid, _guard) = tracker.spawn_command(&mut cmd).unwrap();
        let status = child.wait().await.expect("wait must not fail with ECHILD");
        assert_eq!(status.code(), Some(42));
    }

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = bg.join();
}

#[tokio::test]
async fn close_range_cloexec_preserves_stdlib_pre_exec_errno_pipe() {
    assert_eq!(CLOSE_RANGE_CLOEXEC_FLAG, 4);
    let mut cmd = Command::new("/bin/true");
    unsafe {
        cmd.pre_exec(|| {
            mark_high_fds_cloexec_except(None)?;
            Err(io::Error::from_raw_os_error(libc::EINVAL))
        });
    }
    let err = cmd
        .spawn()
        .expect_err("pre_exec failure should surface as io::Error without aborting");
    assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
}
