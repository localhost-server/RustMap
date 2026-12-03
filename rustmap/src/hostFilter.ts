import type { HostInfo } from "./types";

/**
 * Zenmap-style host filter supporting criteria:
 *   port:80, open:22, service:http, os:linux, host:github, status:up
 * plus negation with `!` (e.g. `!port:443`) and plain substring matching.
 */
export function hostMatchesFilter(host: HostInfo, filterText: string): boolean {
  const trimmed = filterText.trim();
  if (!trimmed) return true;

  const tokens = trimmed.split(/\s+/);
  return tokens.every((rawToken) => {
    let negate = false;
    let token = rawToken;
    if (token.startsWith("!") && token.length > 1) {
      negate = true;
      token = token.slice(1);
    }

    const matched = matchSingleToken(host, token.toLowerCase());
    return negate ? !matched : matched;
  });
}

function matchSingleToken(host: HostInfo, token: string): boolean {
  const colonIdx = token.indexOf(":");
  if (colonIdx > 0) {
    const key = token.slice(0, colonIdx);
    const val = token.slice(colonIdx + 1);
    if (!val) return true;

    if (key === "port" || key === "p") {
      return host.ports.some((p) => String(p.port_id) === val);
    }
    if (key === "open" || key === "op") {
      return host.ports.some(
        (p) => p.state === "open" && (String(p.port_id) === val || p.service_name.toLowerCase().includes(val))
      );
    }
    if (key === "service" || key === "s") {
      return host.ports.some(
        (p) =>
          p.service_name.toLowerCase().includes(val) ||
          p.product.toLowerCase().includes(val)
      );
    }
    if (key === "os") {
      return host.os_matches.some((o) => o.name.toLowerCase().includes(val));
    }
    if (key === "host" || key === "target") {
      return (
        host.address.toLowerCase().includes(val) ||
        host.hostnames.some((hn) => hn.toLowerCase().includes(val))
      );
    }
    if (key === "status") {
      return host.status.toLowerCase() === val;
    }
  }

  // Fallback: free-text match across address, hostnames, ports, services, OS.
  if (
    host.address.toLowerCase().includes(token) ||
    host.hostnames.some((hn) => hn.toLowerCase().includes(token)) ||
    host.status.toLowerCase().includes(token) ||
    host.os_matches.some((o) => o.name.toLowerCase().includes(token))
  ) {
    return true;
  }
  return host.ports.some(
    (p) =>
      String(p.port_id) === token ||
      p.service_name.toLowerCase().includes(token) ||
      p.product.toLowerCase().includes(token) ||
      p.version.toLowerCase().includes(token)
  );
}
