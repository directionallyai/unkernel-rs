//! Host-side object-store proxy for a guest: S3-style requests to `169.254.169.254:9000` are checked, re-signed with
//! credentials only this process holds, and forwarded to the real store (S3, GCS interop, MinIO, moto).
//!
//! The guest sends whatever authorization it likes; it is ignored. The proxy only serves one bucket (optionally one
//! key prefix), only the object and listing operations a store client needs, and never forwards the guest's
//! credentials, ACL or SSE headers. A guest therefore cannot reach other buckets, change bucket settings, or read the
//! credentials.
//!
//! Requests are path style (`/<bucket>/<key>`). Bodies are buffered whole (`Content-Length` only).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Read as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::{digest, hmac};
use serde::Deserialize;

use crate::net::HttpService;

/// Largest object body this proxy returns to a guest.
const MAX_RESPONSE: u64 = 256 * 1024 * 1024;

/// Query parameters a guest may send. Anything else (`acl`, `policy`, `delete`, `lifecycle`, ...) is refused.
const ALLOWED_QUERY: &[&str] = &[
    "list-type",
    "prefix",
    "delimiter",
    "max-keys",
    "continuation-token",
    "start-after",
    "encoding-type",
    "fetch-owner",
    "uploads",
    "uploadId",
    "partNumber",
    "key-marker",
    "upload-id-marker",
    "max-uploads",
    "versionId",
    "x-id",
];

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreProxyConfig {
    /// Base URL of the store, e.g. `https://s3.eu-west-1.amazonaws.com` or `http://127.0.0.1:9100`.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Only keys under this prefix are reachable (empty: the whole bucket).
    #[serde(default)]
    pub prefix: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    #[serde(default)]
    pub session_token: Option<String>,
}

impl std::fmt::Debug for StoreProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreProxyConfig")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("credentials", &"<redacted>")
            .finish_non_exhaustive()
    }
}

pub struct StoreProxy {
    cfg: StoreProxyConfig,
    agent: ureq::Agent,
}

/// Read the configuration (JSON, see [`StoreProxyConfig`]) from an environment variable. The value stays in this
/// process; the guest never sees it.
pub fn store_proxy_from_env(var: &str) -> Result<StoreProxy, String> {
    let text = std::env::var(var).map_err(|_| format!("{var} is not set"))?;
    store_proxy_from_json(&text).map_err(|e| format!("{var}: {e}"))
}

pub fn store_proxy_from_json(text: &str) -> Result<StoreProxy, String> {
    let cfg: StoreProxyConfig =
        serde_json::from_str(text).map_err(|e| format!("not a store proxy configuration: {e}"))?;
    StoreProxy::new(cfg)
}

impl StoreProxy {
    pub fn new(cfg: StoreProxyConfig) -> Result<Self, String> {
        let url = url::Url::parse(&cfg.endpoint).map_err(|e| format!("endpoint: {e}"))?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return Err("endpoint must be an http(s) URL with a host".into());
        }
        if url.path() != "/" && !url.path().is_empty() {
            return Err("endpoint must not have a path".into());
        }
        if cfg.bucket.is_empty() || cfg.bucket.contains(['/', '\0']) {
            return Err("invalid bucket".into());
        }
        if cfg.prefix.starts_with('/') || cfg.prefix.contains('\0') {
            return Err("prefix must not start with '/'".into());
        }
        if cfg.region.is_empty() || cfg.access_key_id.is_empty() || cfg.secret_access_key.is_empty()
        {
            return Err("region, access_key_id and secret_access_key are required".into());
        }
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(10))
            .timeout(Duration::from_secs(300))
            .build();
        Ok(Self { cfg, agent })
    }

    #[must_use]
    pub fn into_service(self) -> HttpService {
        let proxy = std::sync::Arc::new(self);
        HttpService(std::sync::Arc::new(move |raw: &[u8]| proxy.handle(raw)))
    }

    /// Answer one raw HTTP/1.x request with a raw HTTP response.
    #[must_use]
    pub fn handle(&self, raw: &[u8]) -> Vec<u8> {
        match self.forward(raw) {
            Ok(response) => response,
            Err((status, code, message)) => {
                // A refusal is unusual (a bug or a probing guest), so it is worth a line on the host's stderr. Only
                // the request line is logged: no headers, no body.
                let line = raw.split(|b| *b == b'\r').next().unwrap_or_default();
                eprintln!(
                    "store-proxy: {status} {code} ({message}) for {}",
                    String::from_utf8_lossy(&line[..line.len().min(200)])
                );
                error_response(status, code, &message)
            }
        }
    }

    fn forward(&self, raw: &[u8]) -> Result<Vec<u8>, (u16, &'static str, String)> {
        let req = parse(raw).ok_or((400, "BadRequest", "unreadable request".to_string()))?;
        if req.chunked {
            return Err((
                501,
                "NotImplemented",
                "chunked request bodies are not supported".into(),
            ));
        }
        let (key, query) = self.check(&req)?;

        // Canonical path and query (RFC 3986, each piece encoded once), used for both the URL and the signature.
        let path = if key.is_none() {
            format!("/{}", self.cfg.bucket)
        } else {
            format!(
                "/{}/{}",
                self.cfg.bucket,
                encode_path(key.as_deref().unwrap_or(""))
            )
        };
        let canonical_query = canonical_query(&query);

        let mut headers: Vec<(String, String)> = Vec::new();
        for (name, value) in &req.headers {
            if forwarded_header(name) {
                headers.push((name.clone(), value.trim().to_string()));
            }
        }
        if let Some(source) = req.header("x-amz-copy-source") {
            self.check_copy_source(source)?;
        }

        let endpoint = url::Url::parse(&self.cfg.endpoint)
            .map_err(|e| (500, "InternalError", e.to_string()))?;
        let host = match endpoint.port() {
            Some(port) => format!("{}:{port}", endpoint.host_str().unwrap_or_default()),
            None => endpoint.host_str().unwrap_or_default().to_string(),
        };
        let payload_hash = hex(digest::digest(&digest::SHA256, req.body).as_ref());
        let amz_date = amz_date(SystemTime::now());
        headers.push(("host".into(), host));
        headers.push(("x-amz-content-sha256".into(), payload_hash.clone()));
        headers.push(("x-amz-date".into(), amz_date.clone()));
        if let Some(token) = &self.cfg.session_token {
            headers.push(("x-amz-security-token".into(), token.clone()));
        }
        let authorization = sign(
            &self.cfg,
            &req.method,
            &path,
            &canonical_query,
            &headers,
            &payload_hash,
            &amz_date,
        );

        let mut url = format!("{}{}", self.cfg.endpoint.trim_end_matches('/'), path);
        if !canonical_query.is_empty() {
            url.push('?');
            url.push_str(&canonical_query);
        }
        let mut upstream = self.agent.request(&req.method, &url);
        for (name, value) in &headers {
            if name != "host" {
                upstream = upstream.set(name, value);
            }
        }
        upstream = upstream.set("authorization", &authorization);
        let result =
            if req.body.is_empty() && matches!(req.method.as_str(), "GET" | "HEAD" | "DELETE") {
                upstream.call()
            } else {
                upstream.send_bytes(req.body)
            };
        let response = match result {
            Ok(r) | Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => {
                return Err((
                    502,
                    "BadGateway",
                    format!("the store is unreachable: {}", t.kind()),
                ));
            }
        };

        let status = response.status();
        let mut head = format!("HTTP/1.1 {status} {}\r\n", response.status_text());
        let is_head = req.method == "HEAD";
        for name in response.headers_names() {
            // A HEAD answer has no body, so its Content-Length (the object's size) is the store's.
            if (passthrough_header(&name)
                || (is_head && name.eq_ignore_ascii_case("content-length")))
                && let Some(value) = response.header(&name)
                && !value.contains(['\r', '\n'])
            {
                let _ = write!(head, "{name}: {value}\r\n");
            }
        }
        let mut body = Vec::new();
        if !is_head {
            response
                .into_reader()
                .take(MAX_RESPONSE + 1)
                .read_to_end(&mut body)
                .map_err(|_| {
                    (
                        502,
                        "BadGateway",
                        "the store's answer was cut off".to_string(),
                    )
                })?;
            if body.len() as u64 > MAX_RESPONSE {
                return Err((502, "BadGateway", "the store's answer is too large".into()));
            }
            let _ = write!(head, "Content-Length: {}\r\n", body.len());
        }
        head.push_str("Connection: close\r\n\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Policy: one bucket, the allowed query parameters, keys under the prefix. Returns the decoded key (`None` for
    /// a bucket-level request, which is only a listing) and the decoded query pairs.
    fn check(&self, req: &Request<'_>) -> Result<Checked, Denied> {
        let deny = |m: &str| (403, "AccessDenied", m.to_string());
        if !matches!(
            req.method.as_str(),
            "GET" | "HEAD" | "PUT" | "POST" | "DELETE"
        ) {
            return Err((405, "MethodNotAllowed", "method not allowed".into()));
        }
        let (raw_path, raw_query) = req.target.split_once('?').unwrap_or((&req.target, ""));
        let path =
            percent_decode(raw_path).ok_or((400, "BadRequest", "bad path encoding".to_string()))?;
        let rest = path
            .strip_prefix('/')
            .ok_or((400, "BadRequest", "bad path".to_string()))?;
        let (bucket, key) = match rest.split_once('/') {
            Some((b, k)) => (b, k),
            None => (rest, ""),
        };
        if bucket != self.cfg.bucket {
            return Err(deny("this bucket is not available"));
        }
        let mut query = Vec::new();
        for pair in raw_query.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let k =
                percent_decode(k).ok_or((400, "BadRequest", "bad query encoding".to_string()))?;
            let v =
                percent_decode(v).ok_or((400, "BadRequest", "bad query encoding".to_string()))?;
            // A presigned URL carries the guest's own (meaningless) signature in the query; it is replaced.
            if k.to_ascii_lowercase().starts_with("x-amz-") {
                continue;
            }
            if !ALLOWED_QUERY.contains(&k.as_str()) {
                return Err(deny("this operation is not available"));
            }
            query.push((k, v));
        }
        if key.is_empty() {
            // Bucket level: listings (and listing uploads) only.
            if req.method != "GET" {
                return Err(deny("this operation is not available"));
            }
            let prefix = query
                .iter()
                .find(|(k, _)| k == "prefix")
                .map_or("", |(_, v)| v.as_str());
            if !prefix.starts_with(&self.cfg.prefix) {
                return Err(deny("the listing is outside the permitted prefix"));
            }
            if self.cfg.prefix.is_empty() || prefix.starts_with(&self.cfg.prefix) {
                return Ok((None, query));
            }
        }
        if !key.starts_with(&self.cfg.prefix) || key.split('/').any(|s| s == "." || s == "..") {
            return Err(deny("this key is not available"));
        }
        Ok((Some(key.to_string()), query))
    }

    fn check_copy_source(&self, source: &str) -> Result<(), (u16, &'static str, String)> {
        let decoded = percent_decode(source.split('?').next().unwrap_or("")).unwrap_or_default();
        let decoded = decoded.trim_start_matches('/');
        let ok = decoded
            .strip_prefix(&self.cfg.bucket)
            .and_then(|r| r.strip_prefix('/'))
            .is_some_and(|k| {
                k.starts_with(&self.cfg.prefix) && !k.split('/').any(|s| s == ".." || s == ".")
            });
        if ok {
            Ok(())
        } else {
            Err((
                403,
                "AccessDenied",
                "the copy source is not available".into(),
            ))
        }
    }
}

type Denied = (u16, &'static str, String);
type Checked = (Option<String>, Vec<(String, String)>);

struct Request<'a> {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    chunked: bool,
    body: &'a [u8],
}

impl Request<'_> {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

fn parse(raw: &[u8]) -> Option<Request<'_>> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = std::str::from_utf8(&raw[..end - 4]).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    if !first.next()?.starts_with("HTTP/1.") || !target.starts_with('/') {
        return None;
    }
    let mut headers = Vec::new();
    let mut length = 0usize;
    let mut chunked = false;
    for line in lines {
        let (k, v) = line.split_once(':')?;
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim().to_string();
        if k == "content-length" {
            length = v.parse().ok()?;
        } else if k == "transfer-encoding" || (k == "content-encoding" && v.contains("aws-chunked"))
        {
            chunked = true;
        }
        headers.push((k, v));
    }
    let body = raw.get(end..end.checked_add(length)?)?;
    Some(Request {
        method,
        target,
        headers,
        chunked,
        body,
    })
}

/// Headers a guest may set on the upstream request. Everything else, including its authorization, date, payload
/// hash, ACL and encryption headers, is dropped.
fn forwarded_header(name: &str) -> bool {
    matches!(
        name,
        "content-type"
            | "content-md5"
            | "range"
            | "if-match"
            | "if-none-match"
            | "if-modified-since"
            | "if-unmodified-since"
            | "cache-control"
            | "x-amz-sdk-checksum-algorithm"
    ) || name.starts_with("x-amz-checksum-")
        || name.starts_with("x-amz-copy-source")
        || name.starts_with("x-amz-meta-")
}

fn passthrough_header(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    matches!(
        n.as_str(),
        "content-type"
            | "etag"
            | "last-modified"
            | "content-range"
            | "accept-ranges"
            | "cache-control"
            | "content-encoding"
    ) || (n.starts_with("x-amz-") && n != "x-amz-id-2")
}

fn error_response(status: u16, code: &str, message: &str) -> Vec<u8> {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{code}</Code><Message>{}</Message></Error>",
        message
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    );
    format!(
        "HTTP/1.1 {status} Error\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

// ---- SigV4 -------------------------------------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
}

/// The `Authorization` header value for a request. `headers` are lowercase names; every one of them is signed.
fn sign(
    cfg: &StoreProxyConfig,
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    headers: &[(String, String)],
    payload_hash: &str,
    amz_date: &str,
) -> String {
    let mut sorted: BTreeMap<&str, String> = BTreeMap::new();
    for (k, v) in headers {
        let v = v.split_whitespace().collect::<Vec<_>>().join(" ");
        sorted
            .entry(k.as_str())
            .and_modify(|e| {
                e.push(',');
                e.push_str(&v);
            })
            .or_insert(v);
    }
    let mut canonical_headers = String::new();
    for (k, v) in &sorted {
        let _ = writeln!(canonical_headers, "{k}:{v}");
    }
    let signed_headers = sorted.keys().copied().collect::<Vec<_>>().join(";");
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let date = &amz_date[..8];
    let scope = format!("{date}/{}/s3/aws4_request", cfg.region);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex(digest::digest(&digest::SHA256, canonical_request.as_bytes()).as_ref())
    );
    let k_date = hmac_sha256(
        format!("AWS4{}", cfg.secret_access_key).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac_sha256(k_date.as_ref(), cfg.region.as_bytes());
    let k_service = hmac_sha256(k_region.as_ref(), b"s3");
    let k_signing = hmac_sha256(k_service.as_ref(), b"aws4_request");
    let signature = hex(hmac_sha256(k_signing.as_ref(), to_sign.as_bytes()).as_ref());
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        cfg.access_key_id
    )
}

/// `YYYYMMDDTHHMMSSZ`.
fn amz_date(now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

fn encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if unreserved(b) || (keep_slash && b == b'/') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn encode_path(key: &str) -> String {
    encode(key, true)
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hi = (*bytes.get(i + 1)? as char).to_digit(16)?;
                let lo = (*bytes.get(i + 2)? as char).to_digit(16)?;
                out.push(u8::try_from(hi * 16 + lo).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok().filter(|s| !s.contains('\0'))
}

fn canonical_query(pairs: &[(String, String)]) -> String {
    let mut encoded: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| (encode(k, false), encode(v, false)))
        .collect();
    encoded.sort();
    encoded
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    fn cfg(endpoint: &str, prefix: &str) -> StoreProxyConfig {
        StoreProxyConfig {
            endpoint: endpoint.into(),
            region: "us-east-1".into(),
            bucket: "examplebucket".into(),
            prefix: prefix.into(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
        }
    }

    #[test]
    fn signature_matches_the_documented_aws_example() {
        // "GET Object" with a Range header from the AWS Signature Version 4 documentation.
        let headers = vec![
            (
                "host".to_string(),
                "examplebucket.s3.amazonaws.com".to_string(),
            ),
            ("range".to_string(), "bytes=0-9".to_string()),
            (
                "x-amz-content-sha256".to_string(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            ),
            ("x-amz-date".to_string(), "20130524T000000Z".to_string()),
        ];
        let auth = sign(
            &cfg("https://examplebucket.s3.amazonaws.com", ""),
            "GET",
            "/test.txt",
            "",
            &headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "20130524T000000Z",
        );
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn dates_and_encodings() {
        assert_eq!(
            amz_date(UNIX_EPOCH + Duration::from_secs(1_369_353_600)),
            "20130524T000000Z"
        );
        assert_eq!(
            amz_date(UNIX_EPOCH + Duration::from_secs(1_782_432_000 + 3 * 3600 + 7 * 60 + 9)),
            "20260626T030709Z"
        );
        assert_eq!(encode_path("a b/c+d/é"), "a%20b/c%2Bd/%C3%A9");
        assert_eq!(percent_decode("a%20b+c%2B").as_deref(), Some("a b c+"));
        assert_eq!(percent_decode("%zz"), None);
        let q = canonical_query(&[
            ("prefix".into(), "a/b".into()),
            ("list-type".into(), "2".into()),
        ]);
        assert_eq!(q, "list-type=2&prefix=a%2Fb");
    }

    /// One-shot fake store: records the request it gets and answers with a canned response.
    fn fake_store(response: &'static str) -> (String, Arc<Mutex<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = listener.accept() {
                let mut buf = vec![0u8; 65536];
                let mut got = Vec::new();
                loop {
                    let n = s.read(&mut buf).unwrap_or(0);
                    got.extend_from_slice(&buf[..n]);
                    if n == 0 || got.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                *log.lock().unwrap() = got;
                let _ = s.write_all(response.as_bytes());
            }
        });
        (url, seen)
    }

    fn proxy(endpoint: &str, prefix: &str) -> StoreProxy {
        StoreProxy::new(cfg(endpoint, prefix)).unwrap()
    }

    fn text(v: &[u8]) -> String {
        String::from_utf8_lossy(v).into_owned()
    }

    #[test]
    fn forwards_signed_and_drops_the_guests_authorization() {
        let (url, seen) =
            fake_store("HTTP/1.1 200 OK\r\nETag: \"abc\"\r\nContent-Length: 5\r\n\r\nhello");
        let p = proxy(&url, "repos/");
        let out = text(&p.handle(
            b"GET /examplebucket/repos/a%20b HTTP/1.1\r\nHost: 169.254.169.254:9000\r\n\
              Authorization: AWS4-HMAC-SHA256 Credential=GUESTKEY/x\r\nx-amz-acl: public-read\r\n\
              x-amz-security-token: guesttoken\r\nRange: bytes=0-1\r\n\r\n",
        ));
        assert!(out.starts_with("HTTP/1.1 200 OK"), "{out}");
        assert!(
            out.to_ascii_lowercase().contains("etag: \"abc\"") && out.ends_with("hello"),
            "{out}"
        );
        let sent = text(&seen.lock().unwrap()).to_ascii_lowercase();
        assert!(
            sent.starts_with("get /examplebucket/repos/a%20b http/1.1"),
            "{sent}"
        );
        assert!(sent.contains("credential=akiaiosfodnn7example/"), "{sent}");
        assert!(
            !sent.contains("guestkey")
                && !sent.contains("guesttoken")
                && !sent.contains("public-read"),
            "{sent}"
        );
        assert!(
            sent.contains("range: bytes=0-1") && sent.contains("x-amz-content-sha256:"),
            "{sent}"
        );
        assert!(!sent.contains("169.254.169.254"), "{sent}");
    }

    #[test]
    fn head_keeps_the_objects_size() {
        let (url, _) = fake_store("HTTP/1.1 200 OK\r\nETag: \"e\"\r\nContent-Length: 1234\r\n\r\n");
        let out = text(&proxy(&url, "").handle(b"HEAD /examplebucket/k HTTP/1.1\r\n\r\n"))
            .to_ascii_lowercase();
        assert!(
            out.contains("content-length: 1234") && out.ends_with("\r\n\r\n"),
            "{out}"
        );
    }

    #[test]
    fn upstream_errors_pass_through_and_a_dead_store_is_a_502() {
        let (url, _) =
            fake_store("HTTP/1.1 412 Precondition Failed\r\nContent-Length: 4\r\n\r\nfail");
        let out = text(&proxy(&url, "").handle(
            b"PUT /examplebucket/k HTTP/1.1\r\nIf-None-Match: *\r\nContent-Length: 2\r\n\r\nhi",
        ));
        assert!(
            out.starts_with("HTTP/1.1 412") && out.ends_with("fail"),
            "{out}"
        );
        let dead =
            text(&proxy("http://127.0.0.1:1", "").handle(b"GET /examplebucket/k HTTP/1.1\r\n\r\n"));
        assert!(dead.starts_with("HTTP/1.1 502"), "{dead}");
    }

    #[test]
    fn policy_keeps_the_guest_in_its_bucket_and_prefix() {
        let (url, seen) = fake_store("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let p = proxy(&url, "repos/");
        let denied = |raw: &str| {
            let out = text(&p.handle(raw.as_bytes()));
            assert!(
                out.starts_with("HTTP/1.1 403") || out.starts_with("HTTP/1.1 405"),
                "{raw} -> {out}"
            );
        };
        denied("GET /otherbucket/repos/a HTTP/1.1\r\n\r\n");
        denied("GET /examplebucket/other/a HTTP/1.1\r\n\r\n");
        denied("GET /examplebucket/repos/../secret HTTP/1.1\r\n\r\n");
        denied("GET /examplebucket/repos/%2e%2e/secret HTTP/1.1\r\n\r\n");
        denied("GET /examplebucket/repos/a?acl HTTP/1.1\r\n\r\n");
        denied("GET /examplebucket/repos/a?X-Amz-Algorithm=x&acl HTTP/1.1\r\n\r\n");
        denied("PUT /examplebucket/repos/a?policy HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
        denied("POST /examplebucket?delete HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
        denied("PUT /examplebucket HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
        denied("DELETE /examplebucket HTTP/1.1\r\n\r\n");
        denied("GET / HTTP/1.1\r\n\r\n");
        denied("GET /examplebucket?list-type=2 HTTP/1.1\r\n\r\n");
        denied("GET /examplebucket?list-type=2&prefix=other/ HTTP/1.1\r\n\r\n");
        denied(
            "PUT /examplebucket/repos/b HTTP/1.1\r\nx-amz-copy-source: /examplebucket/other/a\r\nContent-Length: 0\r\n\r\n",
        );
        denied(
            "PUT /examplebucket/repos/b HTTP/1.1\r\nx-amz-copy-source: /otherbucket/repos/a\r\nContent-Length: 0\r\n\r\n",
        );
        denied("PATCH /examplebucket/repos/a HTTP/1.1\r\n\r\n");
        assert!(
            seen.lock().unwrap().is_empty(),
            "a denied request reached the store"
        );
        for ok in [
            "GET /examplebucket?list-type=2&prefix=repos%2Fa HTTP/1.1\r\n\r\n",
            "HEAD /examplebucket/repos/a HTTP/1.1\r\n\r\n",
            "GET /examplebucket/repos/a?x-id=GetObject&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=00 HTTP/1.1\r\n\r\n",
            "PUT /examplebucket/repos/b HTTP/1.1\r\nx-amz-copy-source: examplebucket/repos/a\r\nContent-Length: 0\r\n\r\n",
            "POST /examplebucket/repos/a?uploads HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
        ] {
            let out = text(&p.handle(ok.as_bytes()));
            assert!(out.starts_with("HTTP/1.1 200"), "{ok} -> {out}");
        }
    }

    #[test]
    fn rejects_bad_configuration_and_hides_credentials() {
        let mut bad = cfg("ftp://x", "");
        assert!(StoreProxy::new(bad.clone()).is_err());
        bad.endpoint = "http://x/with/path".into();
        assert!(StoreProxy::new(bad).is_err());
        let mut no_key = cfg("http://x", "");
        no_key.secret_access_key.clear();
        assert!(StoreProxy::new(no_key).is_err());
        assert!(store_proxy_from_json("{\"endpoint\":\"http://x\",\"nope\":1}").is_err());
        let shown = format!("{:?}", cfg("http://x", ""));
        assert!(
            !shown.contains("wJalr") && !shown.contains("AKIA"),
            "{shown}"
        );
    }
}
