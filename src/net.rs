use anyhow::{Context, Result};
use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Returns all non-loopback IP addresses currently assigned to local network interfaces,
/// mapped with their interface name.
pub fn local_interface_addrs() -> Result<Vec<(String, IpAddr)>> {
    let mut addrs = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    let rc = unsafe { libc::getifaddrs(&mut ifap) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("getifaddrs failed");
    }

    struct Guard(*mut libc::ifaddrs);
    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _guard = Guard(ifap);

    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() && !ifa.ifa_name.is_null() {
            let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .into_owned();
            let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            if family == libc::AF_INET {
                let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
                addrs.push((name, IpAddr::V4(ip)));
            } else if family == libc::AF_INET6 {
                let sa6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                let ip = Ipv6Addr::from(sa6.sin6_addr.s6_addr);
                addrs.push((name, IpAddr::V6(ip)));
            }
        }
        cur = ifa.ifa_next;
    }

    Ok(addrs)
}

/// Returns local interface IPs that are NOT loopback and NOT on tailscale0.
/// Used to prevent dialing the server's own LAN IP (which routes over `lo` and bypasses firewall).
pub fn non_tailnet_local_ips() -> HashSet<IpAddr> {
    let Ok(addrs) = local_interface_addrs() else {
        return HashSet::new();
    };
    addrs
        .into_iter()
        .filter(|(name, ip)| name != "tailscale0" && !ip.is_loopback())
        .map(|(_, ip)| ip.to_canonical())
        .collect()
}

/// Returns true if `expected` is currently assigned to any local interface.
pub fn has_interface_ip(expected: IpAddr) -> bool {
    let target = expected.to_canonical();
    local_interface_addrs()
        .map(|addrs| addrs.into_iter().any(|(_, ip)| ip.to_canonical() == target))
        .unwrap_or(false)
}

/// Returns the difference `CLOCK_BOOTTIME - CLOCK_MONOTONIC` in nanoseconds.
/// A sudden jump in this delta indicates the host suspended and resumed.
pub fn suspend_clock_delta_ms() -> Option<i64> {
    let mut boot = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mut mono = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc1 = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut boot) };
    let rc2 = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut mono) };
    if rc1 != 0 || rc2 != 0 {
        return None;
    }
    let boot_ms = boot.tv_sec * 1000 + boot.tv_nsec / 1_000_000;
    let mono_ms = mono.tv_sec * 1000 + mono.tv_nsec / 1_000_000;
    Some(boot_ms - mono_ms)
}

/// Verifies on Linux that a loopback TCP connection (`peer` -> `local`) is owned by `expected_uid`
/// by inspecting `/proc/net/tcp` (or `/proc/net/tcp6`).
pub fn verify_loopback_peer_uid(peer: SocketAddr, local: SocketAddr, expected_uid: u32) -> bool {
    match (peer, local) {
        (SocketAddr::V4(p), SocketAddr::V4(l)) => {
            let Ok(contents) = fs::read_to_string("/proc/net/tcp") else {
                return false;
            };
            let want_local = format_proc_v4(*p.ip(), p.port());
            let want_remote = format_proc_v4(*l.ip(), l.port());
            match_proc_tcp_uid(&contents, &want_local, &want_remote, expected_uid)
        }
        (SocketAddr::V6(p), SocketAddr::V6(l)) => {
            let Ok(contents) = fs::read_to_string("/proc/net/tcp6") else {
                return false;
            };
            let want_local = format_proc_v6(*p.ip(), p.port());
            let want_remote = format_proc_v6(*l.ip(), l.port());
            match_proc_tcp_uid(&contents, &want_local, &want_remote, expected_uid)
        }
        _ => false,
    }
}

fn format_proc_v4(ip: Ipv4Addr, port: u16) -> String {
    // /proc/net/tcp stores IPv4 in host byte order (little-endian on x86_64) as 8 uppercase hex chars.
    let raw = u32::from_ne_bytes(ip.octets());
    format!("{raw:08X}:{port:04X}")
}

fn format_proc_v6(ip: Ipv6Addr, port: u16) -> String {
    // /proc/net/tcp6 stores IPv6 as four 32-bit words in host byte order.
    let octets = ip.octets();
    let w0 = u32::from_ne_bytes([octets[0], octets[1], octets[2], octets[3]]);
    let w1 = u32::from_ne_bytes([octets[4], octets[5], octets[6], octets[7]]);
    let w2 = u32::from_ne_bytes([octets[8], octets[9], octets[10], octets[11]]);
    let w3 = u32::from_ne_bytes([octets[12], octets[13], octets[14], octets[15]]);
    format!("{w0:08X}{w1:08X}{w2:08X}{w3:08X}:{port:04X}")
}

fn match_proc_tcp_uid(
    contents: &str,
    want_local: &str,
    want_remote: &str,
    expected_uid: u32,
) -> bool {
    for line in contents.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let _sl = fields.next();
        let Some(local_addr) = fields.next() else {
            continue;
        };
        let Some(rem_addr) = fields.next() else {
            continue;
        };
        let Some(state) = fields.next() else {
            continue;
        };
        if local_addr != want_local || rem_addr != want_remote {
            continue;
        }
        // Only match active client sockets (ESTABLISHED=01 or SYN_SENT=02 or FIN_WAIT1=04 or CLOSE_WAIT=08).
        if !matches!(state, "01" | "02" | "04" | "08") {
            continue;
        }
        // Columns after state: tx_queue:rx_queue (4), tr:tm->when (5), retrnsmt (6), uid (7)
        let Some(uid_str) = fields.nth(3) else {
            continue;
        };
        if let Ok(uid) = uid_str.parse::<u32>()
            && uid == expected_uid
        {
            return true;
        }
    }
    false
}

pub fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_tcp_v4_matching() {
        let sample = concat!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
            "   0: 0100007F:C350 0100007F:0438 01 00000000:00000000 00:00000000 00000000  1000        0 12345\n",
            "   1: 0100007F:C351 0100007F:0438 01 00000000:00000000 00:00000000 00000000  2000        0 12346\n",
        );
        let local = format_proc_v4(Ipv4Addr::LOCALHOST, 50000);
        let remote = format_proc_v4(Ipv4Addr::LOCALHOST, 1080);
        assert!(match_proc_tcp_uid(sample, &local, &remote, 1000));
        assert!(!match_proc_tcp_uid(sample, &local, &remote, 2000));
        let other = format_proc_v4(Ipv4Addr::LOCALHOST, 50001);
        assert!(!match_proc_tcp_uid(sample, &other, &remote, 1000));
        assert!(match_proc_tcp_uid(sample, &other, &remote, 2000));
    }

    #[test]
    fn suspend_clock_delta_works() {
        assert!(suspend_clock_delta_ms().is_some());
    }
}
