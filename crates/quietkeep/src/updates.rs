//! Update awareness: informs the user when a newer QuietKeep release exists and nothing more.
//! It never downloads and never installs. The download, checksum verification and install
//! stay manual and deliberate because an update mechanism that fetches code is an attack
//! surface, as supply chain incidents in other projects have shown.

use serde::{Deserialize, Serialize};

pub const RELEASES_API: &str = "https://api.github.com/repos/NetworkOptional/QuietKeep/releases?per_page=20";
pub const RELEASES_PAGE: &str = "https://github.com/NetworkOptional/QuietKeep/releases";

pub const INTERVAL_KEY: &str = "update_check.interval_minutes";
pub const LAST_CHECK_KEY: &str = "update_check.last_at";
pub const LATEST_KEY: &str = "update_check.latest";
pub const URL_KEY: &str = "update_check.url";
pub const ERROR_KEY: &str = "update_check.error";

/// Off, daily or weekly. Manual checks always work regardless.
pub const INTERVALS: [u32; 3] = [0, 1440, 10080];

#[derive(Clone, Serialize, Deserialize)]
pub struct UpdateState {
    pub current: String,
    pub latest: Option<String>,
    pub url: Option<String>,
    pub checked_at: i64,
    pub newer: bool,
    pub error: Option<String>,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    draft: bool,
}

fn parse_tag(tag: &str) -> Option<semver::Version> {
    semver::Version::parse(tag.trim_start_matches('v')).ok()
}

/// Queries the GitHub release listing and returns the newest published version, its page
/// and whether it is newer than the running build. The only information leaving the machine
/// is the HTTPS request itself: no identifiers, no counters, nothing about the hosts.
pub fn check_now() -> Result<(String, String, bool), String> {
    let resp = ureq::get(RELEASES_API)
        .set("User-Agent", concat!("quietkeep/", env!("CARGO_PKG_VERSION")))
        .set("Accept", "application/vnd.github+json")
        .timeout(std::time::Duration::from_secs(15))
        .call()
        .map_err(|e| format!("the update check could not reach GitHub: {e}"))?;
    let body = resp.into_string().map_err(|e| e.to_string())?;
    let releases: Vec<Release> = serde_json::from_str(&body)
        .map_err(|_| "GitHub returned an unexpected answer".to_string())?;
    let mut best: Option<(semver::Version, String)> = None;
    for r in releases.into_iter().filter(|r| !r.draft) {
        if let Some(v) = parse_tag(&r.tag_name) {
            if best.as_ref().map(|(bv, _)| v > *bv).unwrap_or(true) {
                best = Some((v, r.html_url));
            }
        }
    }
    let Some((v, url)) = best else {
        return Err("no published releases found".into());
    };
    let current = parse_tag(env!("CARGO_PKG_VERSION"))
        .ok_or_else(|| "the running version string is invalid".to_string())?;
    Ok((v.to_string(), url, v > current))
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "hits the real GitHub API; run explicitly to verify the check end to end"]
    fn live_github_check() {
        let (latest, url, _newer) = super::check_now().expect("check should succeed");
        assert!(!latest.is_empty());
        assert!(url.starts_with("https://github.com/NetworkOptional/QuietKeep/releases"));
        println!("latest: {latest} at {url}");
    }

    #[test]
    fn parses_tags() {
        assert!(super::parse_tag("v1.0.0-rc.4").is_some());
        assert!(super::parse_tag("1.0.0").is_some());
        assert!(super::parse_tag("junk").is_none());
        let a = super::parse_tag("v1.0.0-rc.4").unwrap();
        let b = super::parse_tag("v1.0.0").unwrap();
        assert!(b > a, "stable must outrank rc");
    }
}
