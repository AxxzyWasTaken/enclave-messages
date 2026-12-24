//! Alone in its own binary because it measures CPU time of the whole process.
#![cfg(target_os = "linux")]

use std::time::Duration;

use enclave_facetime::session::{FaceTimeMediaSession, FaceTimeSessionConfig};

/// User + system CPU time of this process in clock ticks (100 Hz).
fn cpu_ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let after_comm = stat.rsplit_once(") ").unwrap().1;
    let fields: Vec<&str> = after_comm.split(' ').collect();
    fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()
}

#[test]
fn session_stays_idle_after_its_peer_disappears() {
    let cfg = |id: i64| FaceTimeSessionConfig::new("group", b"s".to_vec(), [id as u8; 16], id);
    let (a, b) = FaceTimeMediaSession::start_loopback_pair(cfg(1), cfg(2)).unwrap();
    b.shutdown();
    std::thread::sleep(Duration::from_millis(100));
    let before = cpu_ticks();
    std::thread::sleep(Duration::from_secs(1));
    let used = cpu_ticks() - before;
    assert!(used < 20, "burned {used} ticks while idle");
    a.shutdown();
}
