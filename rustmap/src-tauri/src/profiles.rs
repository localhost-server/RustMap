use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProfile {
    pub id: String,
    pub name: String,
    pub command: String,
    pub description: String,
}

pub fn default_profiles() -> Vec<ScanProfile> {
    vec![
        ScanProfile {
            id: "proxy-fast".into(),
            name: "Proxy Fast TCP (Top 100)".into(),
            command: "nmap -sT -Pn -F -T3".into(),
            description: "Fast TCP connect scan of top 100 ports tuned for rotating proxies/Tor.".into(),
        },
        ScanProfile {
            id: "quick".into(),
            name: "Quick scan".into(),
            command: "nmap -T4 -F".into(),
            description: "Scans the top 100 most common ports quickly.".into(),
        },
        ScanProfile {
            id: "quick-plus".into(),
            name: "Quick scan plus".into(),
            command: "nmap -sV -T4 -O -F --version-light".into(),
            description: "Quick scan with light service/version detection (auto-adapted when proxied).".into(),
        },
        ScanProfile {
            id: "intense".into(),
            name: "Intense scan".into(),
            command: "nmap -T4 -A -v".into(),
            description: "Comprehensive scan with version detection and default NSE scripts.".into(),
        },
        ScanProfile {
            id: "intense-no-ping".into(),
            name: "Intense scan, no ping".into(),
            command: "nmap -T4 -A -v -Pn".into(),
            description: "Intense scan skipping host discovery pings.".into(),
        },
        ScanProfile {
            id: "regular".into(),
            name: "Regular scan".into(),
            command: "nmap".into(),
            description: "Standard top-1000 TCP port scan.".into(),
        },
        ScanProfile {
            id: "web-ports".into(),
            name: "Web & Infra Ports".into(),
            command: "nmap -sT -Pn -sV -p 21,22,25,53,80,110,143,443,445,3306,5432,6379,8080,8443".into(),
            description: "Targeted scan of common web, SSH, mail, and database ports with banners.".into(),
        },
    ]
}
