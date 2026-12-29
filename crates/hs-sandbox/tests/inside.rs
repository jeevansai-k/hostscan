//! Tries to break out of the sandbox.
//!
//! The sandbox cannot be left again, so the attempts run in a separate process:
//! this test program starts itself.

// Not covered by the exemption for test functions, because these are helpers.
#![allow(clippy::unwrap_used)]

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;

use hs_fsroot::Root;
use hs_sandbox::enter;

const ROOT: &str = "HOSTSCAN_TEST_ROOT";

/// Not a test of its own. `attempts_to_break_out_fail` runs it.
#[test]
#[ignore = "started by another test"]
fn inside() {
    let Some(dir) = std::env::var_os(ROOT) else {
        return;
    };
    let dir = Path::new(&dir);
    let root = Root::open(dir).unwrap();
    let restricted = enter(&root).unwrap();
    println!("restricted: {restricted}");

    // What the scanner needs still works.
    assert_eq!(root.read("/etc/os-release", 100).unwrap(), b"ID=debian");

    let denied = |what: &str, result: std::io::Result<()>| {
        let kind = result.expect_err(what).kind();
        assert_eq!(kind, ErrorKind::PermissionDenied, "{what}");
    };
    denied("TCP out", TcpStream::connect("127.0.0.1:9").map(drop));
    denied("TCP in", TcpListener::bind("127.0.0.1:0").map(drop));
    denied("UDP", UdpSocket::bind("127.0.0.1:0").map(drop));
    denied("local socket", UnixStream::pair().map(drop));
    denied("program", Command::new("/bin/true").status().map(drop));
    denied("thread", std::thread::Builder::new().spawn(|| ()).map(drop));
    denied("delete", fs::remove_file(dir.join("etc/os-release")));
    denied(
        "rename",
        fs::rename(dir.join("etc/os-release"), dir.join("etc/x")),
    );
    denied("folder", fs::create_dir(dir.join("new")));
    if restricted {
        denied("unlisted folder in the root", root.list("/home").map(drop));
        denied(
            "unlisted file in the root",
            root.read("/home/secret", 100).map(drop),
        );
        denied(
            "file outside the root",
            File::open("/etc/hostname").map(drop),
        );
        denied("new file", File::create(dir.join("etc/new")).map(drop));
        let write = OpenOptions::new()
            .write(true)
            .open(dir.join("etc/os-release"));
        denied("change a readable file", write.map(drop));
    }
    println!("all attempts failed");
}

#[test]
fn attempts_to_break_out_fail() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("etc")).unwrap();
    fs::create_dir_all(dir.path().join("home")).unwrap();
    fs::write(dir.path().join("etc/os-release"), "ID=debian").unwrap();
    fs::write(dir.path().join("home/secret"), "secret").unwrap();

    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "inside",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ROOT, dir.path())
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
    assert!(text.contains("all attempts failed"), "{text}");
    println!("{text}");
}
