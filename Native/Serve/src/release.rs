//! Where a client finds published versions: the official site or GitHub.
//! A feed only names versions, sizes and hashes. No address in it is ever used.
use serde_json::Value;

/// Publicly readable copies of every release.
const GITHUB: &str = "https://github.com/haha6ha/hahascale-open/releases";
pub const SITE: &str = "https://haha2.cc.cd";
/// No feed is larger.
pub const FEED: usize = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Source {
    #[default]
    Site,
    Github,
}
impl Source {
    pub const ALL: [Source; 2] = [Source::Site, Source::Github];
    /// The word in saved settings and commands.
    pub fn word(self) -> &'static str {
        match self {
            Source::Site => "site",
            Source::Github => "github",
        }
    }
    /// Anything unknown is the official site.
    pub fn parse(word: &str) -> Source {
        if word.trim() == "github" { Source::Github } else { Source::Site }
    }
    /// The feed of the newest versions, or of one version. The version must be valid.
    pub fn feed(self, version: Option<&str>) -> String {
        match (self, version) {
            (Source::Site, None) => format!("{SITE}/releases.json"),
            (Source::Github, None) => format!("{GITHUB}/latest/download/releases.json"),
            (_, Some(v)) => self.file(v, &format!("releases-{v}.json")),
        }
    }
    /// A published file of one version. Every version stays available.
    pub fn file(self, version: &str, name: &str) -> String {
        match self {
            Source::Site => format!("{SITE}/downloads/{name}"),
            Source::Github => format!("{GITHUB}/download/v{version}/{name}"),
        }
    }
}
/// Where an answer may lead. GitHub keeps its files on hosts of its own.
pub fn follow(url: &str) -> bool {
    let host = url.strip_prefix("https://").and_then(|v| v.split(['/', '?', '#']).next()).unwrap_or_default();
    let plain = host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    plain && (host == "github.com" || host.ends_with(".githubusercontent.com"))
}
pub fn numbers(version: &str) -> Option<[u32; 3]> {
    let mut parts = version.split('.').map(|v| {
        let plain = (1..=5).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit()) && (v == "0" || !v.starts_with('0'));
        plain.then(|| v.parse().ok()).flatten()
    });
    let found = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(found)
}
/// The version of one platform in a feed.
pub fn version(feed: &[u8], platform: &str) -> Option<String> {
    let feed: Value = serde_json::from_slice(feed).ok()?;
    let own = &feed[platform];
    let latest = own["latest"].as_str().filter(|v| numbers(v).is_some())?;
    (feed["schema"] == 1 && own["files"].is_array()).then(|| latest.into())
}
/// Size and SHA-256 of a file in a feed.
pub fn file(feed: &[u8], platform: &str, name: &str) -> Option<(usize, String)> {
    let feed: Value = serde_json::from_slice(feed).ok()?;
    let row = feed[platform]["files"].as_array()?.iter().find(|f| f["name"] == name)?;
    let hash = row["sha256"].as_str().filter(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))?;
    let size = row["size"].as_u64().filter(|n| (1..=256 << 20).contains(n))?;
    Some((size as usize, hash.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn addresses() {
        assert_eq!(Source::Site.feed(None), "https://haha2.cc.cd/releases.json");
        assert_eq!(Source::Site.feed(Some("2.3.0")), "https://haha2.cc.cd/downloads/releases-2.3.0.json");
        assert_eq!(Source::Github.feed(Some("2.3.0")), "https://github.com/haha6ha/hahascale-open/releases/download/v2.3.0/releases-2.3.0.json");
        assert_eq!((Source::parse("github\n"), Source::parse("http://x")), (Source::Github, Source::Site));
        for good in ["https://github.com/a/b", "https://release-assets.githubusercontent.com/x?y=1"] {
            assert!(follow(good), "{good}");
        }
        for bad in ["http://github.com/", "https://github.com.evil.test/", "https://evil.test/github.com", "https://github.com:1/", "https://a@github.com/", "https://evilgithubusercontent.com/", ""] {
            assert!(!follow(bad), "{bad}");
        }
    }
    #[test]
    fn feeds() {
        let hash = "a".repeat(64);
        let feed = format!(r#"{{"schema":1,"windows":{{"latest":"2.3.0","files":[{{"name":"a.exe","size":5,"sha256":"{hash}"}},{{"name":"b","size":0,"sha256":"{hash}"}},{{"name":"c","size":5,"sha256":"x"}}]}}}}"#);
        assert_eq!(version(feed.as_bytes(), "windows").as_deref(), Some("2.3.0"));
        assert_eq!(version(feed.as_bytes(), "linux"), None);
        assert_eq!(file(feed.as_bytes(), "windows", "a.exe"), Some((5, hash)));
        assert!(["b", "c", "d"].iter().all(|n| file(feed.as_bytes(), "windows", n).is_none()));
        for bad in ["", "{}", r#"{"schema":2,"windows":{"latest":"2.3.0","files":[]}}"#, r#"{"schema":1,"windows":{"latest":"2.3","files":[]}}"#, r#"{"schema":1,"windows":{"latest":"2.3.0"}}"#] {
            assert_eq!(version(bad.as_bytes(), "windows"), None, "{bad}");
        }
        assert!(numbers("1.10.0") > numbers("1.9.12"));
        assert!(["1.9", "1.9.1.1", "01.9.1", "1.9.x", "1.9.123456", "2.2.0-r1", ""].iter().all(|v| numbers(v).is_none()));
    }
}
