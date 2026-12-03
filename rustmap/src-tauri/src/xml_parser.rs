use quick_xml::events::Event;
use quick_xml::Reader;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PortInfo {
    pub protocol: String,
    pub port_id: u16,
    pub state: String,
    pub reason: String,
    pub service_name: String,
    pub product: String,
    pub version: String,
    pub extra_info: String,
    pub scripts: Vec<ScriptOutput>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScriptOutput {
    pub id: String,
    pub output: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OsMatch {
    pub name: String,
    pub accuracy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HostInfo {
    pub address: String,
    pub addr_type: String,
    pub hostnames: Vec<String>,
    pub status: String,
    pub status_reason: String,
    pub latency_ms: Option<f64>,
    pub ports: Vec<PortInfo>,
    pub os_matches: Vec<OsMatch>,
    pub host_scripts: Vec<ScriptOutput>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ParsedScan {
    pub args: String,
    pub start_str: String,
    pub elapsed: String,
    pub summary: String,
    pub hosts: Vec<HostInfo>,
}

fn attr_val(e: &quick_xml::events::BytesStart<'_>, name: &[u8]) -> String {
    for attr in e.attributes().flatten() {
        if attr.key.as_ref() == name {
            return String::from_utf8_lossy(&attr.value).into_owned();
        }
    }
    String::new()
}

pub fn parse_nmap_xml(xml: &str) -> Result<ParsedScan, String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut parsed = ParsedScan::default();
    let mut current_host: Option<HostInfo> = None;
    let mut current_port: Option<PortInfo> = None;

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e)) => {
                let tag = e.name();
                match tag.as_ref() {
                    b"nmaprun" => {
                        parsed.args = attr_val(e, b"args");
                        parsed.start_str = attr_val(e, b"startstr");
                    }
                    b"host" => {
                        current_host = Some(HostInfo::default());
                    }
                    b"status" => {
                        if let Some(h) = current_host.as_mut() {
                            h.status = attr_val(e, b"state");
                            h.status_reason = attr_val(e, b"reason");
                        }
                    }
                    b"address" => {
                        if let Some(h) = current_host.as_mut() {
                            let addr = attr_val(e, b"addr");
                            let atype = attr_val(e, b"addrtype");
                            if h.address.is_empty() || atype == "ipv4" || atype == "ipv6" {
                                h.address = addr;
                                h.addr_type = atype;
                            }
                        }
                    }
                    b"hostname" => {
                        if let Some(h) = current_host.as_mut() {
                            let name = attr_val(e, b"name");
                            if !name.is_empty() && !h.hostnames.contains(&name) {
                                h.hostnames.push(name);
                            }
                        }
                    }
                    b"times" => {
                        if let Some(h) = current_host.as_mut() {
                            if let Ok(srtt_us) = attr_val(e, b"srtt").parse::<f64>() {
                                h.latency_ms = Some((srtt_us / 1000.0 * 100.0).round() / 100.0);
                            }
                        }
                    }
                    b"port" => {
                        let port_id = attr_val(e, b"portid").parse::<u16>().unwrap_or(0);
                        let protocol = attr_val(e, b"protocol");
                        current_port = Some(PortInfo {
                            protocol,
                            port_id,
                            ..PortInfo::default()
                        });
                    }
                    b"state" => {
                        if let Some(p) = current_port.as_mut() {
                            p.state = attr_val(e, b"state");
                            p.reason = attr_val(e, b"reason");
                        }
                    }
                    b"service" => {
                        if let Some(p) = current_port.as_mut() {
                            p.service_name = attr_val(e, b"name");
                            p.product = attr_val(e, b"product");
                            p.version = attr_val(e, b"version");
                            p.extra_info = attr_val(e, b"extrainfo");
                        }
                    }
                    b"script" => {
                        let sc = ScriptOutput {
                            id: attr_val(e, b"id"),
                            output: attr_val(e, b"output"),
                        };
                        if let Some(p) = current_port.as_mut() {
                            p.scripts.push(sc);
                        } else if let Some(h) = current_host.as_mut() {
                            h.host_scripts.push(sc);
                        }
                    }
                    b"osmatch" => {
                        if let Some(h) = current_host.as_mut() {
                            h.os_matches.push(OsMatch {
                                name: attr_val(e, b"name"),
                                accuracy: attr_val(e, b"accuracy"),
                            });
                        }
                    }
                    b"finished" => {
                        parsed.elapsed = attr_val(e, b"elapsed");
                        parsed.summary = attr_val(e, b"summary");
                    }
                    _ => {}
                }
            }
            Ok(Event::End(ref e)) => match e.name().as_ref() {
                b"port" => {
                    if let (Some(h), Some(p)) = (current_host.as_mut(), current_port.take()) {
                        h.ports.push(p);
                    }
                }
                b"host" => {
                    if let Some(h) = current_host.take() {
                        parsed.hosts.push(h);
                    }
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("XML parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }

    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nmap_xml_host_and_ports() {
        let sample = r#"<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT -Pn -p 22,80 scanme.nmap.org" startstr="Thu Dec 3 16:00:00 2026">
  <host>
    <status state="up" reason="user-set"/>
    <address addr="224.0.0.1" addrtype="ipv4"/>
    <hostnames><hostname name="scanme.nmap.org" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.9"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.52"/>
        <script id="http-title" output="Go ahead and ScanMe!"/>
      </port>
    </ports>
    <times srtt="720000" rttvar="5000" to="1000000"/>
  </host>
  <runstats><finished elapsed="1.25" summary="Nmap done: 1 IP address (1 host up) scanned in 1.25 seconds"/></runstats>
</nmaprun>"#;

        let parsed = parse_nmap_xml(sample).unwrap();
        assert_eq!(parsed.hosts.len(), 1);
        let h = &parsed.hosts[0];
        assert_eq!(h.address, "224.0.0.1");
        assert_eq!(h.hostnames, vec!["scanme.nmap.org"]);
        assert_eq!(h.ports.len(), 2);
        assert_eq!(h.ports[0].port_id, 22);
        assert_eq!(h.ports[0].product, "OpenSSH");
        assert_eq!(h.ports[1].scripts[0].id, "http-title");
        assert_eq!(parsed.elapsed, "1.25");
    }
}
