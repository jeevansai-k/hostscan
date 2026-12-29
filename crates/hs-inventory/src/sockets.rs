//! Finds programs that accept connections.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use hs_fsroot::Root;
use hs_types::{Listener, Package, Protocol};

use crate::MIB;
use crate::owners::{canonical, find_owners};

/// Task name for the helper that can see other users' processes.
pub const SOCKET_TASK: &str = "socket-programs";

const TCP_LISTEN: &str = "0A";
/// UDP has no listening state. This one means "not connected to one peer".
const UDP_UNCONNECTED: &str = "07";

/// Finds all listening sockets, the programs behind them, and their packages.
pub(crate) fn listeners(root: &Root, packages: &[Package]) -> Vec<Listener> {
    let mut found = Vec::new();
    for (file, protocol, state) in [
        ("tcp", Protocol::Tcp, TCP_LISTEN),
        ("tcp6", Protocol::Tcp, TCP_LISTEN),
        ("udp", Protocol::Udp, UDP_UNCONNECTED),
        ("udp6", Protocol::Udp, UDP_UNCONNECTED),
    ] {
        let content = root
            .read(&format!("/proc/net/{file}"), 64 * MIB)
            .unwrap_or_default();
        let text = String::from_utf8_lossy(&content);
        found.extend(text.lines().skip(1).filter_map(|line| {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            let (address, state_field, inode) = (fields.get(1)?, fields.get(3)?, fields.get(9)?);
            let address = parse_address(address).filter(|_| *state_field == state)?;
            Some((protocol, address, (*inode).to_owned()))
        }));
    }

    let mut programs = programs(root);
    if let Some(output) = root
        .helper()
        .and_then(|helper| helper.run(SOCKET_TASK).ok())
    {
        programs.extend(parse_programs(&output));
    }
    let paths: HashSet<String> = found
        .iter()
        .filter_map(|(.., inode)| programs.get(inode))
        .cloned()
        .collect();
    let owners = find_owners(root, packages, &paths);
    let activated = if paths.iter().any(|path| is_systemd(path)) {
        activated_services(root, packages)
    } else {
        HashMap::new()
    };

    let mut listeners: Vec<_> = found
        .into_iter()
        .map(|(protocol, address, inode)| {
            let program = programs.get(&inode).cloned();
            let owner = program.as_ref().and_then(|path| owners.get(path)).copied();
            // systemd can listen for a service and start it when needed.
            let service = program
                .as_deref()
                .filter(|path| is_systemd(path))
                .and_then(|_| activated.get(&(protocol, address.port())))
                .copied();
            let package = service.or(owner);
            Listener {
                protocol,
                address,
                program,
                package,
            }
        })
        .collect();
    listeners.sort_by_key(|listener| (listener.address, listener.protocol));
    // Several sockets can share an address, one for each worker process.
    listeners.dedup();
    listeners
}

fn is_systemd(program: &str) -> bool {
    canonical(program) == "/usr/lib/systemd/systemd"
}

/// For each port that a systemd socket unit names, the package that installed
/// the unit. Ubuntu starts its SSH server this way.
fn activated_services(root: &Root, packages: &[Package]) -> HashMap<(Protocol, u16), usize> {
    const DIRECTORIES: [&str; 2] = ["/usr/lib/systemd/system", "/lib/systemd/system"];
    let mut units: Vec<(String, Protocol, u16)> = Vec::new();
    for directory in DIRECTORIES {
        for name in root.list(directory).unwrap_or_default() {
            if !name.ends_with(".socket") {
                continue;
            }
            let path = format!("{directory}/{name}");
            let content = root.read(&path, MIB).unwrap_or_default();
            for line in String::from_utf8_lossy(&content).lines() {
                if let Some((protocol, port)) = parse_listen(line) {
                    units.push((path.clone(), protocol, port));
                }
            }
        }
    }
    let owners = find_owners(
        root,
        packages,
        &units.iter().map(|(path, ..)| path.clone()).collect(),
    );
    let mut services = HashMap::new();
    for (path, protocol, port) in units {
        if let Some(package) = owners.get(&path) {
            services.entry((protocol, port)).or_insert(*package);
        }
    }
    services
}

/// Reads a line such as `ListenStream=0.0.0.0:22`. Other kinds of sockets have
/// a path and not a port.
fn parse_listen(line: &str) -> Option<(Protocol, u16)> {
    let (key, value) = line.split_once('=')?;
    let protocol = match key.trim() {
        "ListenStream" => Protocol::Tcp,
        "ListenDatagram" => Protocol::Udp,
        _ => return None,
    };
    let port = value.trim().rsplit(':').next()?.parse().ok()?;
    Some((protocol, port))
}

/// Addresses are in hexadecimal, as one 32-bit word (or four) in the byte
/// order of the machine.
fn parse_address(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.split_once(':')?;
    if !ip.is_ascii() {
        return None;
    }
    let words = (0..ip.len() / 8).map(|i| {
        let word = u32::from_str_radix(ip.get(i * 8..i * 8 + 8)?, 16).ok()?;
        Some(word.to_ne_bytes())
    });
    let words: Vec<[u8; 4]> = words.collect::<Option<_>>()?;
    let ip = match words[..] {
        [v4] if ip.len() == 8 => IpAddr::V4(Ipv4Addr::from(v4)),
        [a, b, c, d] if ip.len() == 32 => {
            let bytes: [u8; 16] = [a, b, c, d].concat().try_into().ok()?;
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some(SocketAddr::new(
        ip.to_canonical(),
        u16::from_str_radix(port, 16).ok()?,
    ))
}

/// Maps the inode of each socket to the program that holds it, for all
/// processes that are visible to us.
fn programs(root: &Root) -> HashMap<String, String> {
    let mut programs = HashMap::new();
    let processes = root.list("/proc").unwrap_or_default();
    for pid in processes
        .iter()
        .filter(|name| name.bytes().all(|c| c.is_ascii_digit()))
    {
        let fds = format!("/proc/{pid}/fd");
        // Do not trouble the helper with each process. It has its own task for this.
        if root.open_dir(&fds).is_err() {
            continue;
        }
        let Ok(files) = root.list(&fds) else {
            continue;
        };
        let Ok(program) = root.read_link(&format!("/proc/{pid}/exe")) else {
            continue;
        };
        // The file may have been replaced by an update since it was started.
        let program = program.strip_suffix(" (deleted)").unwrap_or(&program);
        for file in files {
            let target = root
                .read_link(&format!("/proc/{pid}/fd/{file}"))
                .unwrap_or_default();
            if let Some(inode) = target
                .strip_prefix("socket:[")
                .and_then(|t| t.strip_suffix(']'))
            {
                programs
                    .entry(inode.to_owned())
                    .or_insert_with(|| program.to_owned());
            }
        }
    }
    programs
}

/// Runs the helper's side of [`SOCKET_TASK`].
#[must_use]
pub fn socket_task(root: &Root) -> Vec<u8> {
    let mut output = Vec::new();
    for (inode, program) in programs(root) {
        // A NUL cannot be part of a path, unlike a line break.
        output.extend_from_slice(format!("{inode} {program}\0").as_bytes());
    }
    output
}

fn parse_programs(output: &[u8]) -> HashMap<String, String> {
    output
        .split(|c| *c == 0)
        .filter_map(|entry| std::str::from_utf8(entry).ok()?.split_once(' '))
        .map(|(inode, program)| (inode.to_owned(), program.to_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_socket_units() {
        for (line, expected) in [
            ("ListenStream=22", Some((Protocol::Tcp, 22))),
            ("ListenStream = 0.0.0.0:22", Some((Protocol::Tcp, 22))),
            ("ListenStream=[::]:631", Some((Protocol::Tcp, 631))),
            ("ListenDatagram=69", Some((Protocol::Udp, 69))),
            ("ListenStream=/run/docker.sock", None),
            ("ListenStream=", None),
            ("SocketMode=0660", None),
        ] {
            assert_eq!(parse_listen(line), expected, "{line}");
        }
    }

    #[test]
    #[cfg(target_endian = "little")]
    fn reads_addresses() {
        let cases = [
            ("0100007F:1F90", "127.0.0.1:8080"),
            ("00000000:0016", "0.0.0.0:22"),
            ("00000000000000000000000000000000:0050", "[::]:80"),
            ("00000000000000000000000001000000:0277", "[::1]:631"),
            // IPv4 through an IPv6 socket.
            ("0000000000000000FFFF00000100007F:0050", "127.0.0.1:80"),
        ];
        for (text, expected) in cases {
            assert_eq!(parse_address(text).unwrap().to_string(), expected, "{text}");
        }
        for bad in [
            "",
            ":",
            "0100007F",
            "0100007F:",
            "01:1",
            "zz00007F:0016",
            "0100007F:10000",
            "é100007:0016",
        ] {
            assert_eq!(parse_address(bad), None, "{bad}");
        }
    }
}
