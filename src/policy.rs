use crate::config::AllowRule;
use crate::net;
use crate::protocol::{Status, TargetAddr};
use ipnet::IpNet;
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone)]
pub struct TargetPolicy {
    allow_rules: Vec<AllowRule>,
    static_hosts: BTreeMap<String, IpAddr>,
    require_interface_ip: Option<IpAddr>,
    deny_local_ips: HashSet<IpAddr>,
    #[cfg(test)]
    allow_loopback_for_test: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    Denied(String),
    DnsFailed(String),
}

impl PolicyError {
    pub fn status(&self) -> Status {
        match self {
            Self::Denied(_) => Status::Denied,
            Self::DnsFailed(_) => Status::DnsFailed,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Denied(m) | Self::DnsFailed(m) => m,
        }
    }
}

impl TargetPolicy {
    pub fn new(
        allow_rules: Vec<AllowRule>,
        hosts: BTreeMap<String, IpAddr>,
        require_interface_ip: Option<IpAddr>,
    ) -> Self {
        let static_hosts = hosts
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.to_canonical()))
            .collect();
        let deny_local_ips = net::non_tailnet_local_ips();
        Self {
            allow_rules,
            static_hosts,
            require_interface_ip,
            deny_local_ips,
            #[cfg(test)]
            allow_loopback_for_test: false,
        }
    }

    #[cfg(test)]
    pub fn new_for_test(allow_rules: Vec<AllowRule>, allow_loopback: bool) -> Self {
        Self {
            allow_rules,
            static_hosts: BTreeMap::new(),
            require_interface_ip: None,
            deny_local_ips: HashSet::new(),
            allow_loopback_for_test: allow_loopback,
        }
    }

    /// Unconditional hard-deny ranges that NO allow rule can override.
    pub fn is_hard_denied(&self, raw_ip: IpAddr) -> bool {
        let ip = raw_ip.to_canonical();
        if self.deny_local_ips.contains(&ip) {
            return true;
        }
        match ip {
            IpAddr::V4(v4) => {
                // 0.0.0.0/8 (AdGuard sinkhole / "this network" -> loopback on Linux!)
                if v4.octets()[0] == 0 {
                    return true;
                }
                if v4.is_loopback() {
                    #[cfg(test)]
                    if self.allow_loopback_for_test {
                        return false;
                    }
                    return true;
                }
                if v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() {
                    return true;
                }
                false
            }
            IpAddr::V6(v6) => {
                if v6.is_unspecified() {
                    return true;
                }
                if v6.is_loopback() {
                    #[cfg(test)]
                    if self.allow_loopback_for_test {
                        return false;
                    }
                    return true;
                }
                if v6.is_multicast() {
                    return true;
                }
                // fe80::/10 link-local
                let segs = v6.segments();
                if (segs[0] & 0xffc0) == 0xfe80 {
                    return true;
                }
                false
            }
        }
    }

    fn is_tailnet_ip(ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let cgnat: IpNet = "100.64.0.0/10".parse().expect("valid cidr");
        let ts_v6: IpNet = "fd7a:115c:a1e0::/48".parse().expect("valid cidr");
        cgnat.contains(&ip) || ts_v6.contains(&ip)
    }

    pub fn is_ip_port_allowed(&self, raw_ip: IpAddr, port: u16) -> bool {
        let ip = raw_ip.to_canonical();
        if port == 0 || self.is_hard_denied(ip) {
            return false;
        }
        self.allow_rules
            .iter()
            .any(|rule| rule.cidr.contains(&ip) && rule.ports.contains(&port))
    }

    fn check_tailnet_ready(&self, ip: IpAddr) -> Result<(), PolicyError> {
        if let Some(req_ip) = self.require_interface_ip
            && Self::is_tailnet_ip(ip)
            && !net::has_interface_ip(req_ip)
        {
            return Err(PolicyError::Denied(
                "tailscale interface is not ready".into(),
            ));
        }
        Ok(())
    }

    /// Resolves and validates a target, returning the exact validated `SocketAddr`s to dial.
    pub async fn resolve_and_authorize(
        &self,
        target: &TargetAddr,
        port: u16,
    ) -> Result<Vec<SocketAddr>, PolicyError> {
        if port == 0 {
            return Err(PolicyError::Denied("port 0 is denied".into()));
        }

        let resolved: Vec<IpAddr> = match target {
            TargetAddr::Ip(ip) => vec![ip.to_canonical()],
            TargetAddr::Domain(domain) => {
                if let Some(&mapped) = self.static_hosts.get(domain) {
                    vec![mapped]
                } else {
                    let addrs = tokio::net::lookup_host((domain.as_str(), port))
                        .await
                        .map_err(|_| PolicyError::DnsFailed("DNS resolution failed".into()))?;
                    let ips: Vec<IpAddr> = addrs.map(|sa| sa.ip().to_canonical()).collect();
                    if ips.is_empty() {
                        return Err(PolicyError::DnsFailed("no addresses returned".into()));
                    }
                    ips
                }
            }
        };

        // If ANY resolved address is in the hard-deny list (e.g. AdGuard 0.0.0.0 or DNS rebinding
        // to loopback/metadata/server LAN IP), reject the entire request immediately.
        for &ip in &resolved {
            if self.is_hard_denied(ip) {
                return Err(PolicyError::Denied(
                    "target resolved to a hard-denied address".into(),
                ));
            }
        }

        // Filter remaining resolved IPs to those matching an explicit allow rule.
        // This handles dual-stack / MagicDNS names returning both IPv4 100.x and IPv6 fd7a:...
        let mut allowed_addrs = Vec::new();
        for ip in resolved {
            if self.is_ip_port_allowed(ip, port) {
                self.check_tailnet_ready(ip)?;
                let sa = SocketAddr::new(ip, port);
                if !allowed_addrs.contains(&sa) {
                    allowed_addrs.push(sa);
                }
            }
        }

        if allowed_addrs.is_empty() {
            return Err(PolicyError::Denied("target not in allowlist".into()));
        }

        Ok(allowed_addrs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn sample_policy() -> TargetPolicy {
        let mut policy = TargetPolicy::new(
            vec![
                AllowRule {
                    cidr: "100.64.0.10/32".parse().unwrap(),
                    ports: vec![443],
                },
                AllowRule {
                    cidr: "100.64.0.20/32".parse().unwrap(),
                    ports: vec![443],
                },
                AllowRule {
                    cidr: "192.0.2.1/32".parse().unwrap(),
                    ports: vec![80, 443],
                },
            ],
            BTreeMap::from([(
                "router.home.arpa".to_string(),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            )]),
            None,
        );
        policy
            .deny_local_ips
            .insert(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 61)));
        policy
    }

    #[test]
    fn allows_exact_targets_and_denies_others() {
        let p = sample_policy();
        assert!(p.is_ip_port_allowed(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)), 443));
        assert!(!p.is_ip_port_allowed(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)), 22));
        assert!(!p.is_ip_port_allowed(IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)), 443));
        assert!(!p.is_ip_port_allowed(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 61)), 443));
    }

    #[test]
    fn hard_deny_overrides_broad_allow_rules() {
        let broad = TargetPolicy::new(
            vec![
                AllowRule {
                    cidr: "0.0.0.0/0".parse().unwrap(),
                    ports: vec![80, 443],
                },
                AllowRule {
                    cidr: "::/0".parse().unwrap(),
                    ports: vec![80, 443],
                },
            ],
            BTreeMap::new(),
            None,
        );
        // AdGuard sinkhole 0.0.0.0 / :: must ALWAYS be denied.
        assert!(!broad.is_ip_port_allowed(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443));
        assert!(!broad.is_ip_port_allowed(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 443));
        // Loopback & IPv4-mapped loopback must ALWAYS be denied.
        assert!(!broad.is_ip_port_allowed(IpAddr::V4(Ipv4Addr::LOCALHOST), 443));
        assert!(!broad.is_ip_port_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST), 443));
        assert!(!broad.is_ip_port_allowed("::ffff:127.0.0.1".parse().unwrap(), 443));
        assert!(!broad.is_ip_port_allowed("::ffff:0.0.0.0".parse().unwrap(), 443));
        // Cloud metadata / link-local / multicast must ALWAYS be denied.
        assert!(!broad.is_ip_port_allowed(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80));
        assert!(!broad.is_ip_port_allowed("fe80::1".parse().unwrap(), 80));
        assert!(!broad.is_ip_port_allowed(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 443));
    }

    #[tokio::test]
    async fn static_host_resolves_without_dns() {
        let p = sample_policy();
        let addrs = p
            .resolve_and_authorize(&TargetAddr::Domain("router.home.arpa".into()), 443)
            .await
            .unwrap();
        assert_eq!(addrs, vec!["192.0.2.1:443".parse().unwrap()]);
    }
}
