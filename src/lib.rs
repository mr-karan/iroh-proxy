pub mod client;
pub mod config;
pub mod net;
pub mod pac;
pub mod paths;
pub mod policy;
pub mod protocol;
pub mod server;
pub mod socks5;

#[cfg(test)]
mod e2e_tests;

#[cfg(test)]
mod manifest_tests {
    /// UPnP/NAT-PMP/PCP must stay compiled out: iroh's default features pull in
    /// `portmapper`, which asks routers to open inbound ports.
    #[test]
    fn iroh_is_built_without_portmapper() {
        let manifest: toml::Table = toml::from_str(include_str!("../Cargo.toml")).unwrap();
        let iroh = &manifest["dependencies"]["iroh"];
        assert_eq!(iroh["default-features"].as_bool(), Some(false));
        let features: Vec<&str> = iroh["features"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap())
            .collect();
        assert_eq!(features, ["tls-ring"]);
    }
}
