//! The websites that a guard-aid/2 allows (`limits.sites`), rule for rule as guard's proof reads them
//! (guard `zk/session/src/sites.rs`, which has the same tests).
//!
//! | rule | allows |
//! |---|---|
//! | `*` | every site |
//! | `docs.example.org`, `docs.example.org:8443` | this host; another port than 443 must be named |
//! | `*.example.org` | every name under the domain, not `example.org` itself |
//! | `example.org/a/b/` | the addresses under this path |
//! | `example.org/a/b` | this path alone |
//!
//! The query is free. The host and the port must be written in their usual way ([`plain`]). A path with `%`, `\`, `;`,
//! an empty segment, `.` or `..` fits no rule with a path: a server may read it as another path (`..;` is `..` to
//! some).

use ai_passport::fetch::parse_https_url;

/// Whether a rule of `sites` allows `url`, an address that [`parse_https_url`] accepts.
pub(crate) fn allows(sites: &[String], url: &str) -> bool {
    let Ok(parsed) = parse_https_url(url) else {
        return false;
    };
    if !plain(url) {
        return false;
    }
    let host = parsed.allow_key();
    let path = path(url);
    sites.iter().any(|site| match site.split_once('/') {
        None => names(site, &host),
        Some((name, under)) => names(name, &host) && leads_to(under, path),
    })
}

/// Whether the host and the port of `url` are written in their one usual way. TLS libraries and servers do not agree on
/// the others: a dot at the end, an empty label, an address of numbers, `:+443` or `:0443`.
fn plain(url: &str) -> bool {
    let rest = url.strip_prefix("https://").unwrap_or(url);
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let label = |label: &str| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-');
    let last = host.rsplit('.').next().unwrap_or_default();
    host.split('.').all(label)
        && !last.bytes().all(|b| b.is_ascii_digit())
        && port
            .is_none_or(|port| port.bytes().all(|b| b.is_ascii_digit()) && !port.starts_with('0'))
}

/// The path of `url` without its first `/`.
fn path(url: &str) -> &str {
    let rest = url.strip_prefix("https://").unwrap_or(url);
    let tail = rest.find(['/', '?']).map_or("", |at| &rest[at..]);
    let path = tail.split('?').next().unwrap_or_default();
    path.strip_prefix('/').unwrap_or(path)
}

fn names(rule: &str, host: &str) -> bool {
    if rule == "*" {
        return true;
    }
    let Some(domain) = rule.strip_prefix("*.") else {
        return rule == host;
    };
    let below = host
        .strip_suffix(domain)
        .and_then(|below| below.strip_suffix('.'));
    below.is_some_and(|below| below.split('.').all(|label| !label.is_empty()))
}

fn leads_to(rule: &str, path: &str) -> bool {
    let plain = !path.contains(['%', '\\', ';']);
    let mut segments = path.split('/').rev();
    // Only the last segment may be empty: the path ends with a slash.
    let last = segments.next().unwrap_or_default();
    let whole = segments.all(|s| !matches!(s, "" | "." | "..")) && !matches!(last, "." | "..");
    let fits = match rule.ends_with('/') || rule.is_empty() {
        true => path.starts_with(rule),
        false => path == rule,
    };
    plain && whole && fits
}

#[cfg(test)]
mod tests {
    use super::allows;

    fn allowed(site: &str, url: &str) -> bool {
        allows(&[site.to_owned()], url)
    }

    #[test]
    fn a_host_is_exact() {
        assert!(allowed("a.org", "https://a.org/x?y=%2F"));
        assert!(allowed("a.org", "https://A.org"));
        assert!(allowed("a.org", "https://a.org:443/"));
        assert!(allowed("a.org:8443", "https://a.org:8443/"));
        for url in [
            "https://b.a.org/",
            "https://a.org.evil.net/",
            "https://a.org:8443/",
            "https://a.org./",
            "https://a.org@evil.net/",
            "https://evil.net/a.org",
            "http://a.org/",
        ] {
            assert!(!allowed("a.org", url), "{url}");
        }
        assert!(allowed("*", "https://b.net:8443/x/../y"));
        assert!(!allowed("*", "http://b.net/"));
        assert!(!allows(&[], "https://a.org/"));
    }

    /// Not even `*` allows a second way to write a host or a port.
    #[test]
    fn an_address_has_one_spelling() {
        for good in [
            "a.org",
            "a.org:8443",
            "a.org:443",
            "A.org",
            "1a.x2",
            "localhost:80",
        ] {
            assert!(allowed("*", &format!("https://{good}/x")), "{good}");
        }
        for bad in [
            "a.org.",
            "a..org",
            ".a.org",
            "-a.org",
            "a-.org",
            "10.0.0.1",
            "a.1",
            "a.org:0443",
            "a.org:+443",
            "a.org:",
            "a.org:08443",
            "2130706433",
        ] {
            assert!(!allowed("*", &format!("https://{bad}/x")), "{bad}");
        }
        assert!(!allowed("a.org", "https://a.org:0443/"));
        assert!(!allowed("a.org:8443", "https://a.org:+8443/"));
    }

    #[test]
    fn a_domain_covers_the_names_under_it() {
        assert!(allowed("*.a.org", "https://b.a.org/x"));
        assert!(allowed("*.a.org", "https://C.b.A.org?x"));
        for url in [
            "https://a.org/",
            "https://.a.org/",
            "https://b..a.org/",
            "https://ba.org/",
            "https://b.a.org.evil.net/",
            "https://b.a.org:8443/",
            "https://b.a.org./",
            "https://evil.net/b.a.org",
            "https://evil.net?.a.org",
        ] {
            assert!(!allowed("*.a.org", url), "{url}");
        }
    }

    #[test]
    fn a_path_has_one_reading() {
        let under = "a.org/ethereum/ERCs/";
        assert!(allowed(under, "https://a.org/ethereum/ERCs/master/x.md"));
        assert!(allowed(under, "https://a.org/ethereum/ERCs/?x=../%2e"));
        for url in [
            "https://a.org/ethereum/ERCs",
            "https://a.org/ethereum/ERCsX/y",
            "https://a.org/Ethereum/ERCs/x",
            "https://a.org/ethereum/ERCs/../other/x",
            "https://a.org/ethereum/ERCs/..",
            "https://a.org/ethereum/ERCs/./x",
            "https://a.org/ethereum/ERCs/%2e%2e/x",
            "https://a.org/ethereum/ERCs/..\\x",
            "https://a.org/ethereum/ERCs/..;/other/x",
            "https://a.org/ethereum/ERCs/x;y=1",
            "https://a.org/ethereum/ERCs//x",
            "https://a.org//ethereum/ERCs/x",
            "https://a.org?/ethereum/ERCs/x",
            "https://a.org/x?/ethereum/ERCs/",
            "https://b.org/ethereum/ERCs/x",
        ] {
            assert!(!allowed(under, url), "{url}");
        }
        assert!(allowed("a.org/x", "https://a.org/x?y"));
        assert!(!allowed("a.org/x", "https://a.org/x/"));
        assert!(!allowed("a.org/x", "https://a.org/xy"));
        assert!(allowed("*.org/x/", "https://a.org/x/y"));
    }
}
