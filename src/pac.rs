use crate::config::PacConfig;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_HTTP_REQ_BYTES: usize = 2048;

/// Generates a deterministic PAC script that NEVER calls `dnsResolve()` or `isInNet()`.
/// Matching is purely string-based on hostnames and exact literal IPs, so corporate VPN
/// DNS and foreign LANs are never intercepted.
pub fn render_pac_script(socks_addr: SocketAddr, cfg: &PacConfig) -> String {
    let mut out = String::new();
    out.push_str("function FindProxyForURL(url, host) {\n");
    out.push_str("  var h = host.toLowerCase();\n");
    out.push_str("  if (h.length > 0 && h.charAt(h.length - 1) === '.') {\n");
    out.push_str("    h = h.slice(0, -1);\n");
    out.push_str("  }\n");

    if !cfg.bypass_domains.is_empty() {
        out.push_str("  var bypass = {\n");
        for d in &cfg.bypass_domains {
            let clean = d.trim().trim_end_matches('.').to_ascii_lowercase();
            if is_safe_pac_token(&clean) {
                out.push_str(&format!("    \"{clean}\": true,\n"));
            }
        }
        out.push_str("  };\n");
        out.push_str("  if (bypass[h]) { return \"DIRECT\"; }\n");
    }

    if !cfg.proxy_ips.is_empty() {
        out.push_str("  var proxyIps = {\n");
        for ip in &cfg.proxy_ips {
            let s = ip.to_canonical().to_string();
            out.push_str(&format!("    \"{s}\": true,\n"));
        }
        out.push_str("  };\n");
        out.push_str(&format!(
            "  if (proxyIps[h]) {{ return \"SOCKS5 {socks_addr}\"; }}\n"
        ));
    }

    for d in &cfg.proxy_domains {
        let clean = d.trim().trim_end_matches('.').to_ascii_lowercase();
        if is_safe_pac_token(&clean) {
            out.push_str(&format!(
                "  if (h === \"{clean}\" || h.endsWith(\".{clean}\")) {{ return \"SOCKS5 {socks_addr}\"; }}\n"
            ));
        }
    }

    out.push_str("  return \"DIRECT\";\n");
    out.push_str("}\n");
    out
}

fn is_safe_pac_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Serves ONLY `GET /proxy.pac` with strict Host-header allowlisting (`127.0.0.1:<port>` or
/// `localhost:<port>`) to prevent DNS-rebinding access, no CORS headers, and `Connection: close`.
pub async fn handle_pac_http(mut stream: TcpStream, listen_port: u16, pac_body: &str) {
    let mut buf = [0u8; MAX_HTTP_REQ_BYTES];
    let read_res = tokio::time::timeout(Duration::from_secs(2), async {
        let mut total = 0usize;
        loop {
            if total >= buf.len() {
                return Err(());
            }
            let n = stream.read(&mut buf[total..]).await.map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            total += n;
            if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(total);
            }
        }
    })
    .await;

    let Ok(Ok(total)) = read_res else {
        let _ = write_http(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            "bad request\n",
        )
        .await;
        return;
    };

    let Ok(req_str) = std::str::from_utf8(&buf[..total]) else {
        let _ = write_http(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            "bad request\n",
        )
        .await;
        return;
    };

    let mut lines = req_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        let _ = write_http(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            "bad request\n",
        )
        .await;
        return;
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") {
        let _ = write_http(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            "bad request\n",
        )
        .await;
        return;
    }

    let allowed_host_ip = format!("127.0.0.1:{listen_port}");
    let allowed_host_name = format!("localhost:{listen_port}");
    let mut host_ok = false;
    let mut host_count = 0usize;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':')
            && name.eq_ignore_ascii_case("host")
        {
            host_count += 1;
            let trimmed = val.trim();
            if trimmed.eq_ignore_ascii_case(&allowed_host_ip)
                || trimmed.eq_ignore_ascii_case(&allowed_host_name)
            {
                host_ok = true;
            }
        }
    }

    if host_count != 1 || !host_ok {
        let _ = write_http(&mut stream, "403 Forbidden", "text/plain", "forbidden\n").await;
        return;
    }

    if parts[0] != "GET" {
        let _ = write_http(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain",
            "method not allowed\n",
        )
        .await;
        return;
    }

    if parts[1] != "/proxy.pac" {
        let _ = write_http(&mut stream, "404 Not Found", "text/plain", "not found\n").await;
        return;
    }

    let _ = write_http(
        &mut stream,
        "200 OK",
        "application/x-ns-proxy-autoconfig",
        pac_body,
    )
    .await;
}

async fn write_http(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn pac_has_no_dns_resolve_and_matches_exact_ips() {
        let cfg = PacConfig {
            proxy_domains: vec!["example.com".into()],
            bypass_domains: vec!["public.example.com".into(), "example.com".into()],
            proxy_ips: vec!["100.64.0.10".parse::<IpAddr>().unwrap()],
        };
        let script = render_pac_script("127.0.0.1:1080".parse().unwrap(), &cfg);
        assert!(!script.contains("dnsResolve"));
        assert!(!script.contains("isInNet"));
        assert!(script.contains("\"public.example.com\": true"));
        assert!(script.contains("\"100.64.0.10\": true"));
        assert!(script.contains("SOCKS5 127.0.0.1:1080"));
    }
}
