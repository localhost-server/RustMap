use url::Url;

fn is_ipv4_cidr_suffix(suffix: &str) -> bool {
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    suffix.parse::<u32>().map(|v| v <= 32).unwrap_or(false)
}

/// Normalize a single pasted URL/target token down to an Nmap-compatible host,
/// preserving valid Nmap targets such as CIDR blocks, IP ranges, and IPv6 literals.
pub fn normalize_target(token: &str) -> String {
    let raw = token.trim();
    if raw.is_empty() || raw.starts_with('-') {
        return raw.to_string();
    }

    // Case 1: Explicit URL scheme (e.g. https://github.com/termux/termux-docker).
    if raw.contains("://") {
        if let Ok(parsed) = Url::parse(raw) {
            if let Some(host) = parsed.host_str() {
                return host.trim_start_matches('[').trim_end_matches(']').to_string();
            }
        }
        return raw.to_string();
    }

    // Case 2: Bracketed IPv6 with optional port/path (e.g. [2001:db8::1]:8080/path).
    if raw.starts_with('[') && raw.contains(']') {
        if let Ok(parsed) = Url::parse(&format!("http://{raw}")) {
            if let Some(host) = parsed.host_str() {
                return host.trim_start_matches('[').trim_end_matches(']').to_string();
            }
        }
        return raw.to_string();
    }

    // Case 3: Plain IPv6 literal or IPv6 CIDR (multiple colons, no scheme).
    if raw.matches(':').count() >= 2 {
        return raw.to_string();
    }

    // Case 4: Valid IPv4/hostname CIDR block (e.g. 192.168.1.0/24 or example.com/24).
    if raw.contains('/') && !raw.contains('?') && !raw.contains('#') && !raw.contains(':') {
        let parts: Vec<&str> = raw.split('/').collect();
        if parts.len() == 2 && !parts[0].is_empty() && is_ipv4_cidr_suffix(parts[1]) {
            return raw.to_string();
        }
    }

    // Case 5: Scheme-less URL containing path/query/fragment or host:port.
    let has_url_delims = raw.contains('/') || raw.contains('?') || raw.contains('#');
    let has_host_port = raw
        .split_once(':')
        .map(|(host_part, port_part)| {
            let port_digits = port_part
                .split(['/', '?', '#'])
                .next()
                .unwrap_or("");
            !host_part.is_empty()
                && !port_digits.is_empty()
                && port_digits.bytes().all(|b| b.is_ascii_digit())
        })
        .unwrap_or(false);

    if has_url_delims || has_host_port {
        if let Ok(parsed) = Url::parse(&format!("http://{raw}")) {
            if let Some(host) = parsed.host_str() {
                return host.trim_start_matches('[').trim_end_matches(']').to_string();
            }
        }
    }

    raw.to_string()
}

/// Normalize whitespace-separated targets and return `(normalized, changes)`.
pub fn normalize_target_list(targets: &[String]) -> (Vec<String>, Vec<(String, String)>) {
    let mut normalized = Vec::with_capacity(targets.len());
    let mut changes = Vec::new();
    for target in targets {
        let cleaned = normalize_target(target);
        if cleaned != *target {
            changes.push((target.clone(), cleaned.clone()));
        }
        normalized.push(cleaned);
    }
    (normalized, changes)
}

pub fn normalize_target_string(input: &str) -> (String, Vec<(String, String)>) {
    let tokens: Vec<String> = input.split_whitespace().map(|s| s.to_string()).collect();
    let (cleaned, changes) = normalize_target_list(&tokens);
    (cleaned.join(" "), changes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_https_and_path() {
        assert_eq!(
            normalize_target("https://github.com/termux/termux-docker"),
            "github.com"
        );
    }

    #[test]
    fn preserves_subdomain_and_strips_port_query_fragment() {
        assert_eq!(
            normalize_target("http://api.example.co.in:8443/v1/users?id=1#top"),
            "api.example.co.in"
        );
    }

    #[test]
    fn handles_schemeless_urls_and_ports() {
        assert_eq!(normalize_target("github.com/termux/termux-docker"), "github.com");
        assert_eq!(normalize_target("example.org/"), "example.org");
        assert_eq!(normalize_target("example.in:8080/login"), "example.in");
        assert_eq!(normalize_target("192.168.1.10:8080"), "192.168.1.10");
        assert_eq!(normalize_target("example.com/8080"), "example.com");
        assert_eq!(normalize_target("example.com/24/extra"), "example.com");
    }

    #[test]
    fn handles_ipv6_urls_and_preserves_valid_nmap_targets() {
        assert_eq!(normalize_target("http://[2001:db8::1]:8080/path"), "2001:db8::1");
        assert_eq!(normalize_target("[2001:db8::1]:8080/path"), "2001:db8::1");

        for valid in [
            "scanme.nmap.org",
            "192.168.1.1",
            "192.168.1.0/24",
            "10.0.0.0/8",
            "example.com/24",
            "192.168.1.1-50",
            "10.0.0-255.1,2",
            "2001:db8::1",
            "2001:db8::/32",
            "::1",
            "fe80::1%eth0",
            "https://",
        ] {
            assert_eq!(normalize_target(valid), valid, "failed for {valid}");
        }
    }
}
