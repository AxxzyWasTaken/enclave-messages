//! Bounded, SSRF-safe OpenGraph / HTML rich link metadata fetcher for URL preview cards.

use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::desktop::write_atomic_0600;
use crate::live_backend::sanitize_message_id;

const LINK_CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const LINK_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REDIRECT_HOPS: usize = 3;
const MAX_HTML_BYTES: usize = 256 * 1024;
const MAX_IMAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_TITLE_CHARS: usize = 200;
const MAX_SUMMARY_CHARS: usize = 360;
const MAX_SITE_NAME_CHARS: usize = 80;
const LINK_USER_AGENT: &str = "Mozilla/5.0 (compatible; EnclaveLinkPreview/1.0)";

/// Resolved link metadata ready to enrich a [`messages_types::ParsedBalloon::UrlPreview`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedLinkMetadata {
    pub url: String,
    pub title: Option<String>,
    pub summary: Option<String>,
    pub site_name: Option<String>,
    pub image_path: Option<PathBuf>,
    pub image_bytes: Option<Vec<u8>>,
}

/// Parsed HTTP(S) URL components (strictly no userinfo credentials).
#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedHttpUrl {
    scheme: String,
    host: String,
    port: u16,
    path_and_query: String,
    canonical: String,
}

fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl, String> {
    let trimmed = raw.trim();
    let (scheme, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r, 443u16)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r, 80u16)
    } else {
        return Err("Only http:// and https:// URLs are supported".to_owned());
    };

    let without_frag = rest.split('#').next().unwrap_or(rest);
    let (authority, path_and_query) = match without_frag.find(['/', '?']) {
        Some(idx) => {
            let (a, tail) = without_frag.split_at(idx);
            let pq = if tail.starts_with('/') {
                tail.to_owned()
            } else {
                format!("/{tail}")
            };
            (a, pq)
        }
        None => (without_frag, "/".to_owned()),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err("Invalid URL authority".to_owned());
    }

    let (host, port) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| "Malformed IPv6 host".to_owned())?;
        let host = &authority[1..close];
        let tail = &authority[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| "Invalid port in URL".to_owned())?
        } else {
            return Err("Malformed IPv6 authority".to_owned());
        };
        (host.to_ascii_lowercase(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| "Invalid port in URL".to_owned())?;
        (h.to_ascii_lowercase(), port)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };

    if host.is_empty()
        || host.eq_ignore_ascii_case("localhost")
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.contains(char::is_whitespace)
    {
        return Err("Disallowed non-public host".to_owned());
    }

    let canonical = if port == default_port {
        if host.contains(':') {
            format!("{scheme}://[{host}]{path_and_query}")
        } else {
            format!("{scheme}://{host}{path_and_query}")
        }
    } else if host.contains(':') {
        format!("{scheme}://[{host}]:{port}{path_and_query}")
    } else {
        format!("{scheme}://{host}:{port}{path_and_query}")
    };

    Ok(ParsedHttpUrl {
        scheme: scheme.to_owned(),
        host,
        port,
        path_and_query,
        canonical,
    })
}

/// Resolve a relative redirect/image reference against a parsed base URL.
fn resolve_relative_url(base: &ParsedHttpUrl, reference: &str) -> Option<String> {
    let r = reference.trim();
    if r.is_empty() {
        return None;
    }
    if r.starts_with("https://") || r.starts_with("http://") {
        return Some(r.to_owned());
    }
    if r.starts_with("//") {
        return Some(format!("{}:{r}", base.scheme));
    }
    let default_port = if base.scheme == "https" { 443 } else { 80 };
    let origin = if base.port == default_port {
        format!("{}://{}", base.scheme, base.host)
    } else {
        format!("{}://{}:{}", base.scheme, base.host, base.port)
    };
    if r.starts_with('/') {
        return Some(format!("{origin}{r}"));
    }
    let base_dir = base
        .path_and_query
        .split('?')
        .next()
        .unwrap_or("/")
        .rsplit_once('/')
        .map(|(dir, _)| dir)
        .unwrap_or("");
    Some(format!("{origin}{base_dir}/{r}"))
}

/// True ONLY for globally routable unicast IPs (strict SSRF protection against localhost, LAN,
/// link-local metadata endpoints, Tailscale/CGNAT `100.64.0.0/10`, and IPv4-mapped IPv6).
pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_globally_routable_v4(v4),
        IpAddr::V6(v6) => is_globally_routable_v6(v6),
    }
}

fn is_globally_routable_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
    {
        return false;
    }
    // RFC 6598 Shared Address Space / CGNAT / Tailscale (100.64.0.0/10)
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    // RFC 1122 "this network" (0.0.0.0/8)
    if a == 0 {
        return false;
    }
    // RFC 6890 IETF protocol assignments (192.0.0.0/24), benchmarking (198.18.0.0/15), reserved (>= 240.0.0.0)
    if (a == 192 && b == 0 && c == 0) || (a == 198 && (b == 18 || b == 19)) || a >= 240 {
        return false;
    }
    true
}

fn is_globally_routable_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_globally_routable_v4(v4);
    }
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let seg0 = ip.segments()[0];
    // Unique local (fc00::/7), link-local (fe80::/10), site-local (fec0::/10)
    if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xffc0) == 0xfec0 {
        return false;
    }
    // Documentation (2001:db8::/32)
    if seg0 == 0x2001 && ip.segments()[1] == 0x0db8 {
        return false;
    }
    true
}

fn validate_public_url(parsed: &ParsedHttpUrl) -> Result<(), String> {
    if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        if !is_globally_routable_ip(ip) {
            return Err(format!("Blocked non-public IP address: {ip}"));
        }
        return Ok(());
    }
    let addrs: Vec<_> = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {}: {e}", parsed.host))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("No DNS records found for {}", parsed.host));
    }
    for addr in &addrs {
        if !is_globally_routable_ip(addr.ip()) {
            return Err(format!(
                "Blocked non-public address {} resolved for {}",
                addr.ip(),
                parsed.host
            ));
        }
    }
    Ok(())
}

fn build_preview_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(LINK_CONNECT_TIMEOUT)
        .timeout_read(LINK_READ_TIMEOUT)
        .timeout_write(LINK_CONNECT_TIMEOUT)
        .redirects(0)
        .user_agent(LINK_USER_AGENT)
        .build()
}

fn fetch_url_following_safe_redirects(
    agent: &ureq::Agent,
    initial_url: &str,
    accept: &str,
) -> Result<(ParsedHttpUrl, ureq::Response), String> {
    let mut current = parse_http_url(initial_url)?;
    for _ in 0..=MAX_REDIRECT_HOPS {
        validate_public_url(&current)?;
        let resp = match agent
            .get(&current.canonical)
            .set("Accept", accept)
            .call()
        {
            Ok(r) => r,
            Err(ureq::Error::Status(code, r)) if (300..400).contains(&code) => r,
            Err(ureq::Error::Status(code, _)) => {
                return Err(format!("HTTP {code} fetching link preview"));
            }
            Err(ureq::Error::Transport(t)) => {
                return Err(format!("Network error fetching link preview: {t}"));
            }
        };
        let status = resp.status();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = resp
                .header("Location")
                .ok_or_else(|| format!("HTTP {status} redirect missing Location header"))?;
            let next_url = resolve_relative_url(&current, loc)
                .ok_or_else(|| "Invalid redirect Location URL".to_owned())?;
            current = parse_http_url(&next_url)?;
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(format!("HTTP {status} fetching link preview"));
        }
        return Ok((current, resp));
    }
    Err("Too many redirects fetching link preview".to_owned())
}

/// Fetch OpenGraph / HTML metadata (and optional thumbnail) safely for `url`.
///
/// If `att_dir` and `msg_guid` are provided, any fetched thumbnail image is cached atomically
/// at `0600` inside `att_dir`.
pub fn fetch_link_metadata_safe(
    url: &str,
    att_dir: Option<&Path>,
    msg_guid: Option<&str>,
    keep_image_bytes: bool,
) -> Result<ResolvedLinkMetadata, String> {
    let agent = build_preview_agent();
    let (final_url, resp) = fetch_url_following_safe_redirects(
        &agent,
        url,
        "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
    )?;

    let content_type = resp
        .header("Content-Type")
        .unwrap_or("")
        .to_ascii_lowercase();
    if !content_type.is_empty()
        && !content_type.contains("text/html")
        && !content_type.contains("application/xhtml")
    {
        return Ok(ResolvedLinkMetadata {
            url: final_url.canonical,
            title: None,
            summary: None,
            site_name: Some(
                final_url
                    .host
                    .strip_prefix("www.")
                    .unwrap_or(&final_url.host)
                    .to_owned(),
            ),
            image_path: None,
            image_bytes: None,
        });
    }

    let mut html_bytes = Vec::with_capacity(16 * 1024);
    resp.into_reader()
        .take(MAX_HTML_BYTES as u64)
        .read_to_end(&mut html_bytes)
        .map_err(|e| format!("Failed reading link preview HTML: {e}"))?;
    let html = String::from_utf8_lossy(&html_bytes);

    let parsed = parse_html_link_metadata(&html);
    let default_site = final_url
        .host
        .strip_prefix("www.")
        .unwrap_or(&final_url.host)
        .to_owned();
    let site_name = parsed.site_name.or(Some(default_site));

    let mut image_path = None;
    let mut image_bytes = None;
    if let Some(raw_img) = parsed.image_url.as_deref()
        && let Some(resolved_img) = resolve_relative_url(&final_url, raw_img)
        && let Ok((_, img_resp)) = fetch_url_following_safe_redirects(
            &agent,
            &resolved_img,
            "image/png,image/jpeg,image/webp,image/gif;q=0.8",
        )
    {
        let img_ct = img_resp
            .header("Content-Type")
            .unwrap_or("")
            .to_ascii_lowercase();
        let ext = if img_ct.contains("image/png") {
            Some("png")
        } else if img_ct.contains("image/jpeg") || img_ct.contains("image/jpg") {
            Some("jpg")
        } else if img_ct.contains("image/webp") {
            Some("webp")
        } else if img_ct.contains("image/gif") {
            Some("gif")
        } else {
            None
        };
        if let Some(ext) = ext {
            let mut bytes = Vec::new();
            let read_ok = img_resp
                .into_reader()
                .take((MAX_IMAGE_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .is_ok();
            if read_ok && !bytes.is_empty() && bytes.len() <= MAX_IMAGE_BYTES {
                if let (Some(dir), Some(guid)) = (att_dir, msg_guid) {
                    let safe = sanitize_message_id(guid);
                    let path = dir.join(format!("lp_{safe}.{ext}"));
                    if write_atomic_0600(&path, &bytes).is_ok() {
                        image_path = Some(path);
                    }
                }
                if keep_image_bytes {
                    image_bytes = Some(bytes);
                }
            }
        }
    }

    Ok(ResolvedLinkMetadata {
        url: final_url.canonical,
        title: parsed.title,
        summary: parsed.summary,
        site_name,
        image_path,
        image_bytes,
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ParsedHtmlMetadata {
    pub title: Option<String>,
    pub summary: Option<String>,
    pub site_name: Option<String>,
    pub image_url: Option<String>,
}

/// Extract OpenGraph, Twitter Card, and standard HTML metadata without pulling in an HTML parser.
pub(crate) fn parse_html_link_metadata(html: &str) -> ParsedHtmlMetadata {
    let mut og_title: Option<String> = None;
    let mut tw_title: Option<String> = None;
    let mut html_title: Option<String> = None;
    let mut og_desc: Option<String> = None;
    let mut tw_desc: Option<String> = None;
    let mut meta_desc: Option<String> = None;
    let mut og_site: Option<String> = None;
    let mut og_image: Option<String> = None;
    let mut tw_image: Option<String> = None;

    // Limit scan to the head / first 64 KiB for speed and bounded CPU cost.
    let head_slice = match find_ascii_ci(html, "</head>") {
        Some(end) => &html[..end.min(html.len())],
        None => {
            let limit = html.len().min(64 * 1024);
            let mut end = limit;
            while end > 0 && !html.is_char_boundary(end) {
                end -= 1;
            }
            &html[..end]
        }
    };

    // Extract `<title>...</title>`.
    if let Some(t_start) = find_ascii_ci(head_slice, "<title")
        && let Some(gt_rel) = head_slice[t_start..].find('>')
    {
        let content_start = t_start + gt_rel + 1;
        if let Some(close_rel) = find_ascii_ci(&head_slice[content_start..], "</title>") {
            let raw = &head_slice[content_start..content_start + close_rel];
            html_title = clean_text(raw, MAX_TITLE_CHARS);
        }
    }

    // Scan all `<meta ...>` tags.
    let mut pos = 0usize;
    while let Some(rel) = find_ascii_ci(&head_slice[pos..], "<meta") {
        let tag_start = pos + rel;
        let after_kw = tag_start + 5;
        let Some(tag_end_rel) = head_slice[after_kw..].find('>') else {
            break;
        };
        let tag_body = &head_slice[after_kw..after_kw + tag_end_rel];
        pos = after_kw + tag_end_rel + 1;

        let attrs = parse_html_attrs(tag_body);
        let key = attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("property") || k.eq_ignore_ascii_case("name"))
            .map(|(_, v)| v.to_ascii_lowercase());
        let content = attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content"))
            .map(|(_, v)| v.as_str());

        let (Some(k), Some(c)) = (key, content) else {
            continue;
        };
        match k.as_str() {
            "og:title" if og_title.is_none() => og_title = clean_text(c, MAX_TITLE_CHARS),
            "twitter:title" if tw_title.is_none() => tw_title = clean_text(c, MAX_TITLE_CHARS),
            "og:description" if og_desc.is_none() => og_desc = clean_text(c, MAX_SUMMARY_CHARS),
            "twitter:description" if tw_desc.is_none() => {
                tw_desc = clean_text(c, MAX_SUMMARY_CHARS)
            }
            "description" if meta_desc.is_none() => meta_desc = clean_text(c, MAX_SUMMARY_CHARS),
            "og:site_name" if og_site.is_none() => og_site = clean_text(c, MAX_SITE_NAME_CHARS),
            "og:image" | "og:image:secure_url" if og_image.is_none() => {
                og_image = clean_url_attr(c)
            }
            "twitter:image" | "twitter:image:src" if tw_image.is_none() => {
                tw_image = clean_url_attr(c)
            }
            _ => {}
        }
    }

    ParsedHtmlMetadata {
        title: og_title.or(tw_title).or(html_title),
        summary: og_desc.or(tw_desc).or(meta_desc),
        site_name: og_site,
        image_url: og_image.or(tw_image),
    }
}

fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return None;
    }
    hb.windows(nb.len())
        .position(|w| w.eq_ignore_ascii_case(nb))
}

fn parse_html_attrs(tag: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let bytes = tag.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        if i == name_start {
            break;
        }
        let name = tag[name_start..i].to_owned();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let s = tag[val_start..i].to_owned();
            if i < bytes.len() {
                i += 1;
            }
            s
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            tag[val_start..i].to_owned()
        };
        attrs.push((name, val));
    }
    attrs
}

fn clean_url_attr(raw: &str) -> Option<String> {
    let decoded = decode_html_entities(raw);
    let trimmed = decoded.trim();
    (!trimmed.is_empty() && trimmed.len() <= 2048).then(|| trimmed.to_owned())
}

fn clean_text(raw: &str, max_chars: usize) -> Option<String> {
    let decoded = decode_html_entities(raw);
    let collapsed: String = decoded.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let truncated: String = collapsed.chars().take(max_chars).collect();
    Some(truncated)
}

pub(crate) fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';')
            && semi <= 12
        {
            let entity = &after[..semi];
            let replacement = match entity {
                "amp" => Some('&'.to_string()),
                "lt" => Some('<'.to_string()),
                "gt" => Some('>'.to_string()),
                "quot" => Some('"'.to_string()),
                "apos" => Some('\''.to_string()),
                "nbsp" => Some(' '.to_string()),
                s if s.starts_with("#x") || s.starts_with("#X") => u32::from_str_radix(&s[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| c.to_string()),
                s if s.starts_with('#') => s[1..]
                    .parse::<u32>()
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| c.to_string()),
                _ => None,
            };
            if let Some(rep) = replacement {
                out.push_str(&rep);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_blocks_loopback_private_link_local_tailscale_and_v4_mapped_v6() {
        let blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.5",
            "169.254.169.254",
            "100.64.0.1",
            "100.72.252.5",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:100.72.252.5",
            "2001:db8::1",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!is_globally_routable_ip(ip), "expected {raw} to be blocked");
        }

        let allowed = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"];
        for raw in allowed {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(is_globally_routable_ip(ip), "expected {raw} to be allowed");
        }
    }

    #[test]
    fn parse_http_url_rejects_local_and_credentialed_urls() {
        assert!(parse_http_url("http://localhost:8080/secret").is_err());
        assert!(parse_http_url("https://user:pass@example.com/a").is_err());
        assert!(parse_http_url("file:///etc/passwd").is_err());
        assert!(parse_http_url("http://printer.local/status").is_err());
        let ok = parse_http_url("https://Example.COM/path?a=1#frag").unwrap();
        assert_eq!(ok.host, "example.com");
        assert_eq!(ok.canonical, "https://example.com/path?a=1");
    }

    #[test]
    fn parse_html_extracts_opengraph_twitter_and_entities() {
        let html = r#"
        <!doctype html>
        <html><head>
          <title>Fallback &amp; Title</title>
          <meta property="og:title" content="Aurora &amp; Silicon &#x2014; Launch" />
          <meta name="description" content="Plain meta desc" />
          <meta property="og:description" content="Fast &quot;native&quot; Linux messaging." />
          <meta property="og:site_name" content="Aurora" />
          <meta property="og:image" content="/assets/og.png?v=1&amp;w=1200" />
        </head><body></body></html>
        "#;
        let meta = parse_html_link_metadata(html);
        assert_eq!(meta.title.as_deref(), Some("Aurora & Silicon — Launch"));
        assert_eq!(
            meta.summary.as_deref(),
            Some("Fast \"native\" Linux messaging.")
        );
        assert_eq!(meta.site_name.as_deref(), Some("Aurora"));
        assert_eq!(
            meta.image_url.as_deref(),
            Some("/assets/og.png?v=1&w=1200")
        );

        let base = parse_http_url("https://example.com/blog/post").unwrap();
        assert_eq!(
            resolve_relative_url(&base, meta.image_url.as_deref().unwrap()).as_deref(),
            Some("https://example.com/assets/og.png?v=1&w=1200")
        );
    }
}
