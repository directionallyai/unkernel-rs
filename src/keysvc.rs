//! Host-side key service for guests that keep their data encrypted at rest (an "envelope service").
//!
//! The guest reaches it over plain HTTP at a link-local address (see `net::KEYSVC_IP`), like a cloud metadata
//! service, and never sees a master key. A program in the guest makes a random data key per object, encrypts the
//! object itself, and asks this service to **wrap** the small data key (bound to the object's name and the key
//! generation) or to **unwrap** it again. The master keys stay in host memory.
//!
//! Protocol (JSON bodies, `Connection: close`, one request per connection):
//! * `PUT /v1/token` → `{"token": "<hex>", "expires_in": 3600}`. A session token, like IMDSv2: a bare `GET` from a
//!   confused or exploited program cannot read anything. Requests carrying `X-Forwarded-For` are refused.
//! * `GET /v1/stores/<store>` (bearer token) → `{"generation": N, "generations": [..]}`.
//! * `POST /v1/stores/<store>/wrap` `{"aad": b64, "dek": b64(32 bytes)}` → `{"generation": N, "wrapped": b64}`.
//! * `POST /v1/stores/<store>/unwrap` `{"aad": b64, "wrapped": b64}` → `{"dek": b64}`.
//!
//! A wrapped key is `generation (u32 BE) | nonce (12) | AES-256-GCM(dek) (48)`. The wrapping key is
//! `HKDF-SHA256(master_generation, salt "unkernel-keysvc-v1", info "wrap|<store>")`; the GCM associated data is
//! the store, the generation and the caller's `aad`, so a wrapped key does not unwrap for another object, store
//! or generation.
//!
//! * `POST /v1/stores/<store>/names/encrypt` `{"items": [{"aad": b64, "pt": b64}]}` → `{"items": [b64]}` and
//!   `POST .../names/decrypt` `{"items": [{"aad": b64, "ct": b64}]}` → `{"items": [b64 | null]}` (null = does not
//!   authenticate). Deterministic AES-256-SIV, so the same name always encrypts the same way and a bucket can be
//!   listed and looked up by name. At most 256 items per call. The name key comes from the store's *lowest*
//!   generation and does not change when newer generations are added, so rotating bodies never moves objects.
//!
//! Only the stores the host configured are served. Nothing in a request or response (tokens, keys, wrapped keys)
//! goes to the audit log; the service keeps its own in-memory record of operations without payloads.

use aes_siv::{KeyInit as _, aead::generic_array::GenericArray, siv::Aes256Siv};
use base64::Engine as _;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hkdf;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const TOKEN_TTL: Duration = Duration::from_secs(3600);
const MAX_TOKENS: usize = 64;
const MAX_AUDIT: usize = 4096;
const DEK_LEN: usize = 32;
const MAX_NAME_BATCH: usize = 256;
const WRAPPED_LEN: usize = 4 + NONCE_LEN + DEK_LEN + 16;

/// The master keys of one store: one 32-byte key per generation; the highest wraps new data keys.
#[derive(Clone)]
pub struct StoreKeys {
    generations: BTreeMap<u32, [u8; 32]>,
}

impl StoreKeys {
    #[must_use]
    pub fn new(generations: BTreeMap<u32, [u8; 32]>) -> Option<Self> {
        (!generations.is_empty() && !generations.contains_key(&0)).then_some(Self { generations })
    }

    /// Parse `1:<64 hex>,2:<64 hex>` (the format of walgit's `store.encryption_key_env`, without `names:`).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut generations = BTreeMap::new();
        for part in spec.trim().split(',') {
            let (g, hex) = part
                .trim()
                .split_once(':')
                .ok_or("expected <generation>:<hex>")?;
            let g: u32 = g.trim().parse().map_err(|_| "generation is not a number")?;
            let raw = decode_hex(hex.trim()).ok_or("key is not hex")?;
            let key: [u8; 32] = raw.try_into().map_err(|_| "key must be 32 bytes")?;
            if generations.insert(g, key).is_some() {
                return Err(format!("generation {g} listed twice"));
            }
        }
        Self::new(generations).ok_or_else(|| "no keys, or generation 0".to_string())
    }

    fn current(&self) -> u32 {
        *self.generations.keys().next_back().unwrap_or(&0)
    }
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn encode_hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

/// One operation the service handled, with no key material or payload in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyAudit {
    /// Unix time in milliseconds.
    pub ts_ms: u64,
    pub op: &'static str,
    pub store: String,
    pub generation: Option<u32>,
    pub status: u16,
}

type AuditSink = Box<dyn Fn(&KeyAudit) + Send + Sync>;

pub struct KeyService {
    stores: HashMap<String, StoreKeys>,
    tokens: Mutex<Vec<([u8; 32], Instant)>>,
    audit: Mutex<Vec<KeyAudit>>,
    /// Requests per minute this service answers at most (all kinds); `None` is unlimited.
    rate: Option<u32>,
    window: Mutex<std::collections::VecDeque<Instant>>,
    sink: Option<AuditSink>,
}

type Outcome = (&'static str, Option<u32>, (u16, Value));

struct Request<'a> {
    method: &'a str,
    path: &'a str,
    bearer: Option<&'a str>,
    forwarded: bool,
    body: &'a [u8],
}

fn parse(raw: &[u8]) -> Option<Request<'_>> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = std::str::from_utf8(&raw[..end - 4]).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, path, version) = (first.next()?, first.next()?, first.next()?);
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    let (mut bearer, mut forwarded, mut len) = (None, false, 0usize);
    for line in lines {
        let (k, v) = line.split_once(':')?;
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("authorization") {
            bearer = v
                .strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "));
        } else if k.eq_ignore_ascii_case("x-forwarded-for") || k.eq_ignore_ascii_case("forwarded") {
            forwarded = true;
        } else if k.eq_ignore_ascii_case("content-length") {
            len = v.parse().ok()?;
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
    }
    let body = raw.get(end..end.checked_add(len)?)?;
    Some(Request {
        method,
        path,
        bearer,
        forwarded,
        body,
    })
}

fn respond(status: u16, body: &Value) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        429 => "Too Many Requests",
        _ => "Error",
    };
    let body = body.to_string();
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn err(status: u16, msg: &str) -> (u16, Value) {
    (status, json!({ "error": msg }))
}

fn b64(s: &Value) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s.as_str()?)
        .ok()
}

fn wrap_key(master: &[u8; 32], store: &str) -> LessSafeKey {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"unkernel-keysvc-v1");
    let prk = salt.extract(master);
    let info = [b"wrap|".as_slice(), store.as_bytes()];
    let mut key = [0u8; 32];
    // 32 bytes is within HKDF-SHA256's output limit, so neither step fails.
    if let Ok(okm) = prk.expand(&info, hkdf::HKDF_SHA256)
        && okm.fill(&mut key).is_ok()
        && let Ok(k) = UnboundKey::new(&AES_256_GCM, &key)
    {
        return LessSafeKey::new(k);
    }
    unreachable!("a 32-byte AES key is always accepted")
}

/// Equal-length byte comparison that does not stop at the first difference.
/// HKDF output length of 64 bytes (the AES-256-SIV key size).
struct Len64;
impl hkdf::KeyType for Len64 {
    fn len(&self) -> usize {
        64
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn gcm_aad(store: &str, generation: u32, aad: &[u8]) -> Vec<u8> {
    let mut a = Vec::with_capacity(store.len() + aad.len() + 12);
    a.extend_from_slice(&(store.len() as u32).to_be_bytes());
    a.extend_from_slice(store.as_bytes());
    a.extend_from_slice(&generation.to_be_bytes());
    a.extend_from_slice(aad);
    a
}

/// Build the service from an environment variable holding a JSON object `{"<store id>": "1:<64 hex>,2:<64 hex>"}`
/// (the format of [`StoreKeys::parse`]). The value stays in this process; it is never passed to the guest.
pub fn key_service_from_env(var: &str) -> Result<KeyService, String> {
    let text = std::env::var(var).map_err(|_| format!("{var} is not set"))?;
    key_service_from_json(&text).map_err(|e| format!("{var}: {e}"))
}

/// [`key_service_from_env`] on the text itself.
pub fn key_service_from_json(text: &str) -> Result<KeyService, String> {
    let map: HashMap<String, String> = serde_json::from_str(text)
        .map_err(|e| format!("not a JSON object of store id to key list: {e}"))?;
    if map.is_empty() {
        return Err("lists no store".to_string());
    }
    let mut stores = HashMap::new();
    for (id, spec) in map {
        if id.is_empty() || id.contains([',', '\0']) {
            return Err(format!("invalid store id {id:?}"));
        }
        let keys = StoreKeys::parse(&spec).map_err(|e| format!("store {id:?}: {e}"))?;
        stores.insert(id, keys);
    }
    Ok(KeyService::new(stores))
}

impl KeyService {
    #[must_use]
    pub fn new(stores: HashMap<String, StoreKeys>) -> Self {
        Self {
            stores,
            tokens: Mutex::new(Vec::new()),
            audit: Mutex::new(Vec::new()),
            rate: None,
            window: Mutex::new(std::collections::VecDeque::new()),
            sink: None,
        }
    }

    /// Answer at most `per_minute` requests a minute (more get `429`). A guest that loops on the service, or a program
    /// walking a whole bucket's names, is slowed down instead of being served without bound.
    #[must_use]
    pub fn with_rate_limit(mut self, per_minute: u32) -> Self {
        self.rate = Some(per_minute.max(1));
        self
    }

    /// Call `sink` for every operation as it happens (e.g. to append to a log file). Records carry no key material.
    #[must_use]
    pub fn with_audit_sink(mut self, sink: impl Fn(&KeyAudit) + Send + Sync + 'static) -> Self {
        self.sink = Some(Box::new(sink));
        self
    }

    fn within_rate(&self) -> bool {
        let Some(limit) = self.rate else {
            return true;
        };
        let Ok(mut w) = self.window.lock() else {
            return false;
        };
        let now = Instant::now();
        while w
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            w.pop_front();
        }
        if w.len() >= limit as usize {
            return false;
        }
        w.push_back(now);
        true
    }

    /// Operations handled so far (no payloads), oldest first, capped.
    #[must_use]
    pub fn audit_log(&self) -> Vec<KeyAudit> {
        self.audit.lock().map(|a| a.clone()).unwrap_or_default()
    }

    fn note(&self, op: &'static str, store: &str, generation: Option<u32>, status: u16) {
        let entry = KeyAudit {
            ts_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0)),
            op,
            store: store.to_string(),
            generation,
            status,
        };
        if let Some(sink) = &self.sink {
            sink(&entry);
        }
        if let Ok(mut a) = self.audit.lock() {
            if a.len() >= MAX_AUDIT {
                a.remove(0);
            }
            a.push(entry);
        }
    }

    fn new_token(&self) -> Option<String> {
        let mut raw = [0u8; 32];
        crate::sandbox::fill_random(&mut raw);
        let mut t = self.tokens.lock().ok()?;
        let now = Instant::now();
        t.retain(|(_, exp)| *exp > now);
        if t.len() >= MAX_TOKENS {
            t.remove(0);
        }
        t.push((raw, now + TOKEN_TTL));
        Some(encode_hex(&raw))
    }

    fn token_ok(&self, presented: &str) -> bool {
        let Some(raw) = decode_hex(presented) else {
            return false;
        };
        let Ok(t) = self.tokens.lock() else {
            return false;
        };
        let now = Instant::now();
        // compare against every live token, without stopping at the first match
        t.iter().fold(false, |ok, (tok, exp)| {
            (*exp > now && ct_eq(tok, &raw)) | ok
        })
    }

    /// Answer one complete HTTP request (headers and body) with a complete HTTP response.
    #[must_use]
    pub fn handle(&self, raw: &[u8]) -> Vec<u8> {
        let (status, body) = self.route(raw);
        respond(status, &body)
    }

    fn route(&self, raw: &[u8]) -> (u16, Value) {
        if !self.within_rate() {
            self.note("rate-limited", "", None, 429);
            return err(429, "too many requests");
        }
        let Some(req) = parse(raw) else {
            return err(400, "malformed request");
        };
        if req.forwarded {
            return err(403, "forwarded requests are refused");
        }
        if req.path == "/v1/token" {
            if req.method != "PUT" {
                return err(405, "use PUT");
            }
            return match self.new_token() {
                Some(t) => {
                    self.note("token", "", None, 200);
                    (
                        200,
                        json!({ "token": t, "expires_in": TOKEN_TTL.as_secs() }),
                    )
                }
                None => err(400, "no token available"),
            };
        }
        if !req.bearer.is_some_and(|t| self.token_ok(t)) {
            self.note("unauthorized", "", None, 401);
            return err(401, "missing or expired token");
        }
        let Some(rest) = req.path.strip_prefix("/v1/stores/") else {
            return err(404, "unknown path");
        };
        // store ids may contain '/', so the action is a known last segment, not the first split
        let (store, action) = ["/wrap", "/unwrap", "/names/encrypt", "/names/decrypt"]
            .iter()
            .find_map(|a| rest.strip_suffix(a).map(|st| (st, &a[1..])))
            .unwrap_or((rest, ""));
        let Some(keys) = self.stores.get(store) else {
            self.note("unknown-store", store, None, 404);
            return err(404, "unknown store");
        };
        let (op, generation, (status, body)) = match (req.method, action) {
            ("GET", "") => (
                "info",
                Some(keys.current()),
                (
                    200,
                    json!({ "generation": keys.current(), "generations": keys.generations.keys().collect::<Vec<_>>() }),
                ),
            ),
            ("POST", "wrap") => self.wrap(keys, store, req.body),
            ("POST", "unwrap") => self.unwrap(keys, store, req.body),
            ("POST", "names/encrypt") => self.names(keys, store, req.body, true),
            ("POST", "names/decrypt") => self.names(keys, store, req.body, false),
            (_, "" | "wrap" | "unwrap" | "names/encrypt" | "names/decrypt") => {
                ("bad-method", None, err(405, "wrong method"))
            }
            _ => ("unknown-action", None, err(404, "unknown path")),
        };
        self.note(op, store, generation, status);
        (status, body)
    }

    fn wrap(&self, keys: &StoreKeys, store: &str, body: &[u8]) -> Outcome {
        let Ok(v) = serde_json::from_slice::<Value>(body) else {
            return ("wrap", None, err(400, "body is not JSON"));
        };
        let (Some(aad), Some(dek)) = (b64(&v["aad"]), b64(&v["dek"])) else {
            return ("wrap", None, err(400, "aad and dek must be base64"));
        };
        if dek.len() != DEK_LEN {
            return ("wrap", None, err(400, "dek must be 32 bytes"));
        }
        let generation = keys.current();
        let Some(master) = keys.generations.get(&generation) else {
            return ("wrap", None, err(400, "no key"));
        };
        let mut nonce = [0u8; NONCE_LEN];
        crate::sandbox::fill_random(&mut nonce);
        let mut sealed = dek;
        let tag = wrap_key(master, store).seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(gcm_aad(store, generation, &aad)),
            &mut sealed,
        );
        let Ok(tag) = tag else {
            return ("wrap", Some(generation), err(400, "sealing failed"));
        };
        let mut out = Vec::with_capacity(WRAPPED_LEN);
        out.extend_from_slice(&generation.to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        out.extend_from_slice(tag.as_ref());
        (
            "wrap",
            Some(generation),
            (
                200,
                json!({ "generation": generation, "wrapped": base64::engine::general_purpose::STANDARD.encode(out) }),
            ),
        )
    }

    fn names(&self, keys: &StoreKeys, store: &str, body: &[u8], encrypt: bool) -> Outcome {
        let op = if encrypt {
            "names-encrypt"
        } else {
            "names-decrypt"
        };
        let Ok(v) = serde_json::from_slice::<Value>(body) else {
            return (op, None, err(400, "body is not JSON"));
        };
        let Some(items) = v["items"].as_array().filter(|i| i.len() <= MAX_NAME_BATCH) else {
            return (op, None, err(400, "items must be an array of at most 256"));
        };
        let Some(lowest) = keys.generations.values().next() else {
            return (op, None, err(400, "no key"));
        };
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"unkernel-keysvc-v1");
        let info = [b"names|".as_slice(), store.as_bytes()];
        let mut key = [0u8; 64];
        if salt
            .extract(lowest)
            .expand(&info, Len64)
            .and_then(|o| o.fill(&mut key))
            .is_err()
        {
            return (op, None, err(400, "key derivation failed"));
        }
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let Some(aad) = b64(&item["aad"]) else {
                return (op, None, err(400, "aad must be base64"));
            };
            let mut siv = Aes256Siv::new(GenericArray::from_slice(&key));
            if encrypt {
                let Some(pt) = b64(&item["pt"]) else {
                    return (op, None, err(400, "pt must be base64"));
                };
                let Ok(ct) = siv.encrypt([aad.as_slice()], &pt) else {
                    return (op, None, err(400, "sealing failed"));
                };
                out.push(Value::String(
                    base64::engine::general_purpose::STANDARD.encode(ct),
                ));
            } else {
                let Some(ct) = b64(&item["ct"]) else {
                    return (op, None, err(400, "ct must be base64"));
                };
                out.push(match siv.decrypt([aad.as_slice()], &ct) {
                    Ok(pt) => Value::String(base64::engine::general_purpose::STANDARD.encode(pt)),
                    Err(_) => Value::Null,
                });
            }
        }
        (op, None, (200, json!({ "items": out })))
    }

    fn unwrap(&self, keys: &StoreKeys, store: &str, body: &[u8]) -> Outcome {
        let Ok(v) = serde_json::from_slice::<Value>(body) else {
            return ("unwrap", None, err(400, "body is not JSON"));
        };
        let (Some(aad), Some(wrapped)) = (b64(&v["aad"]), b64(&v["wrapped"])) else {
            return ("unwrap", None, err(400, "aad and wrapped must be base64"));
        };
        if wrapped.len() != WRAPPED_LEN {
            return ("unwrap", None, err(400, "wrapped key has the wrong length"));
        }
        let generation = u32::from_be_bytes([wrapped[0], wrapped[1], wrapped[2], wrapped[3]]);
        let Some(master) = keys.generations.get(&generation) else {
            return (
                "unwrap",
                Some(generation),
                err(403, "key generation is not configured"),
            );
        };
        let Ok(nonce) = Nonce::try_assume_unique_for_key(&wrapped[4..4 + NONCE_LEN]) else {
            return ("unwrap", Some(generation), err(400, "bad nonce"));
        };
        let mut buf = wrapped[4 + NONCE_LEN..].to_vec();
        let opened = wrap_key(master, store).open_in_place(
            nonce,
            Aad::from(gcm_aad(store, generation, &aad)),
            &mut buf,
        );
        match opened {
            Ok(dek) => (
                "unwrap",
                Some(generation),
                (
                    200,
                    json!({ "dek": base64::engine::general_purpose::STANDARD.encode(&*dek) }),
                ),
            ),
            Err(_) => (
                "unwrap",
                Some(generation),
                err(
                    403,
                    "wrapped key does not open for this store, generation and aad",
                ),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc() -> KeyService {
        let a = StoreKeys::parse(&format!("1:{},2:{}", "11".repeat(32), "22".repeat(32))).unwrap();
        let b = StoreKeys::parse(&format!("1:{}", "33".repeat(32))).unwrap();
        KeyService::new(HashMap::from([
            ("acme/app".to_string(), a),
            ("other".to_string(), b),
        ]))
    }

    fn req(method: &str, path: &str, token: Option<&str>, body: &str) -> Vec<u8> {
        let auth = token.map_or(String::new(), |t| format!("Authorization: Bearer {t}\r\n"));
        format!("{method} {path} HTTP/1.1\r\nHost: 169.254.169.254\r\n{auth}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    fn call(
        s: &KeyService,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: &str,
    ) -> (u16, Value) {
        let raw = s.handle(&req(method, path, token, body));
        let text = String::from_utf8(raw).unwrap();
        let status: u16 = text[9..12].parse().unwrap();
        let body = text.split("\r\n\r\n").nth(1).unwrap();
        (status, serde_json::from_str(body).unwrap())
    }

    fn token(s: &KeyService) -> String {
        call(s, "PUT", "/v1/token", None, "").1["token"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn e(b: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    fn wrap(s: &KeyService, t: &str, store: &str, aad: &[u8], dek: &[u8]) -> (u16, Value) {
        call(
            s,
            "POST",
            &format!("/v1/stores/{store}/wrap"),
            Some(t),
            &json!({"aad": e(aad), "dek": e(dek)}).to_string(),
        )
    }

    fn unwrap(s: &KeyService, t: &str, store: &str, aad: &[u8], wrapped: &str) -> (u16, Value) {
        call(
            s,
            "POST",
            &format!("/v1/stores/{store}/unwrap"),
            Some(t),
            &json!({"aad": e(aad), "wrapped": wrapped}).to_string(),
        )
    }

    #[test]
    fn wraps_and_unwraps_with_the_newest_generation() {
        let s = svc();
        let t = token(&s);
        let dek = [7u8; 32];
        let (st, w) = wrap(&s, &t, "acme/app", b"object-1", &dek);
        assert_eq!(st, 200);
        assert_eq!(w["generation"], 2);
        let (st, u) = unwrap(
            &s,
            &t,
            "acme/app",
            b"object-1",
            w["wrapped"].as_str().unwrap(),
        );
        assert_eq!(st, 200);
        assert_eq!(u["dek"], e(&dek));
        // the same data key wraps differently every time
        let (_, w2) = wrap(&s, &t, "acme/app", b"object-1", &dek);
        assert_ne!(w["wrapped"], w2["wrapped"]);
    }

    #[test]
    fn a_wrapped_key_does_not_open_for_another_object_store_or_generation() {
        let s = svc();
        let t = token(&s);
        let (_, w) = wrap(&s, &t, "acme/app", b"object-1", &[1u8; 32]);
        let wrapped = w["wrapped"].as_str().unwrap().to_string();
        assert_eq!(
            unwrap(&s, &t, "acme/app", b"object-2", &wrapped).0,
            403,
            "other object"
        );
        assert_eq!(
            unwrap(&s, &t, "other", b"object-1", &wrapped).0,
            403,
            "other store (generation 2 is not configured there)"
        );
        let mut raw = base64::engine::general_purpose::STANDARD
            .decode(&wrapped)
            .unwrap();
        raw[3] = 1; // claim generation 1
        assert_eq!(
            unwrap(&s, &t, "acme/app", b"object-1", &e(&raw)).0,
            403,
            "generation is authenticated"
        );
        let last = raw.len() - 1;
        raw[3] = 2;
        raw[last] ^= 1;
        assert_eq!(
            unwrap(&s, &t, "acme/app", b"object-1", &e(&raw)).0,
            403,
            "bit flip"
        );
    }

    #[test]
    fn old_generations_still_unwrap() {
        let old = StoreKeys::parse(&format!("1:{}", "11".repeat(32))).unwrap();
        let new =
            StoreKeys::parse(&format!("1:{},2:{}", "11".repeat(32), "22".repeat(32))).unwrap();
        let s1 = KeyService::new(HashMap::from([("acme/app".to_string(), old)]));
        let t1 = token(&s1);
        let (_, w) = wrap(&s1, &t1, "acme/app", b"o", &[9u8; 32]);
        assert_eq!(w["generation"], 1);
        let s2 = KeyService::new(HashMap::from([("acme/app".to_string(), new)]));
        let t2 = token(&s2);
        let (st, u) = unwrap(&s2, &t2, "acme/app", b"o", w["wrapped"].as_str().unwrap());
        assert_eq!((st, u["dek"].clone()), (200, json!(e(&[9u8; 32]))));
        assert_eq!(
            wrap(&s2, &t2, "acme/app", b"o", &[9u8; 32]).1["generation"],
            2
        );
    }

    #[test]
    fn needs_a_token_and_only_serves_configured_stores() {
        let s = svc();
        assert_eq!(call(&s, "GET", "/v1/stores/acme/app", None, "").0, 401);
        assert_eq!(
            call(
                &s,
                "GET",
                "/v1/stores/acme/app",
                Some("00".repeat(32).as_str()),
                ""
            )
            .0,
            401
        );
        assert_eq!(call(&s, "GET", "/v1/token", None, "").0, 405);
        let t = token(&s);
        let (st, info) = call(&s, "GET", "/v1/stores/acme/app", Some(&t), "");
        assert_eq!(
            (st, info["generation"].clone(), info["generations"].clone()),
            (200, json!(2), json!([1, 2]))
        );
        assert_eq!(call(&s, "GET", "/v1/stores/nope", Some(&t), "").0, 404);
        assert_eq!(call(&s, "GET", "/v2/whatever", Some(&t), "").0, 404);
    }

    #[test]
    fn refuses_forwarded_requests_and_garbage() {
        let s = svc();
        let raw =
            b"PUT /v1/token HTTP/1.1\r\nX-Forwarded-For: 1.2.3.4\r\nContent-Length: 0\r\n\r\n";
        assert!(String::from_utf8_lossy(&s.handle(raw)).starts_with("HTTP/1.1 403"));
        assert!(String::from_utf8_lossy(&s.handle(b"garbage")).starts_with("HTTP/1.1 400"));
        let t = token(&s);
        for body in [
            "",
            "{",
            "{}",
            r#"{"aad":"!!","dek":"!!"}"#,
            &json!({"aad": e(b""), "dek": e(&[0u8; 5])}).to_string(),
        ] {
            assert_eq!(
                call(&s, "POST", "/v1/stores/acme/app/wrap", Some(&t), body).0,
                400,
                "{body}"
            );
        }
        assert_eq!(unwrap(&s, &t, "acme/app", b"", &e(&[0u8; 10])).0, 400);
    }

    #[test]
    fn the_audit_log_has_operations_but_no_secrets() {
        let s = svc();
        let t = token(&s);
        let (_, w) = wrap(&s, &t, "acme/app", b"object-1", &[5u8; 32]);
        unwrap(
            &s,
            &t,
            "acme/app",
            b"object-2",
            w["wrapped"].as_str().unwrap(),
        );
        let log = s.audit_log();
        let ops: Vec<_> = log.iter().map(|a| (a.op, a.status)).collect();
        assert_eq!(ops, [("token", 200), ("wrap", 200), ("unwrap", 403)]);
        let dump = format!("{log:?}");
        assert!(!dump.contains(&t) && !dump.contains(w["wrapped"].as_str().unwrap()));
    }

    fn names(s: &KeyService, t: &str, store: &str, dir: &str, items: Value) -> (u16, Value) {
        call(
            s,
            "POST",
            &format!("/v1/stores/{store}/names/{dir}"),
            Some(t),
            &json!({ "items": items }).to_string(),
        )
    }

    #[test]
    fn names_are_deterministic_reversible_and_bound_to_their_parent() {
        let s = svc();
        let t = token(&s);
        let items =
            json!([{"aad": e(b""), "pt": e(b"repos")}, {"aad": e(b"repos/"), "pt": e(b"acme")}]);
        let (st, a) = names(&s, &t, "acme/app", "encrypt", items.clone());
        assert_eq!(st, 200);
        assert_eq!(
            a,
            names(&s, &t, "acme/app", "encrypt", items).1,
            "same input, same ciphertext"
        );
        let (c0, c1) = (
            a["items"][0].as_str().unwrap(),
            a["items"][1].as_str().unwrap(),
        );
        assert_ne!(c0, c1);
        let (st, d) = names(
            &s,
            &t,
            "acme/app",
            "decrypt",
            json!([{"aad": e(b""), "ct": c0}, {"aad": e(b"repos/"), "ct": c1}]),
        );
        assert_eq!(
            (st, d["items"].clone()),
            (200, json!([e(b"repos"), e(b"acme")]))
        );
        // under another parent, or from another store, or damaged: null, not an error and not a guess
        let (_, d) = names(
            &s,
            &t,
            "acme/app",
            "decrypt",
            json!([{"aad": e(b"other/"), "ct": c1}, {"aad": e(b"repos/"), "ct": e(b"junk-junk-junk-junk")}]),
        );
        assert_eq!(d["items"], json!([null, null]));
        let (_, d) = names(
            &s,
            &t,
            "other",
            "decrypt",
            json!([{"aad": e(b"repos/"), "ct": c1}]),
        );
        assert_eq!(d["items"], json!([null]));
    }

    #[test]
    fn names_survive_a_new_key_generation_and_bad_batches_are_refused() {
        let old = StoreKeys::parse(&format!("1:{}", "11".repeat(32))).unwrap();
        let new =
            StoreKeys::parse(&format!("1:{},2:{}", "11".repeat(32), "22".repeat(32))).unwrap();
        let (s1, s2) = (
            KeyService::new(HashMap::from([("x".to_string(), old)])),
            KeyService::new(HashMap::from([("x".to_string(), new)])),
        );
        let item = json!([{"aad": e(b""), "pt": e(b"repos")}]);
        let (t1, t2) = (token(&s1), token(&s2));
        assert_eq!(
            names(&s1, &t1, "x", "encrypt", item.clone()).1,
            names(&s2, &t2, "x", "encrypt", item).1
        );
        let many: Vec<_> = (0..=MAX_NAME_BATCH)
            .map(|_| json!({"aad": e(b""), "pt": e(b"a")}))
            .collect();
        assert_eq!(names(&s2, &t2, "x", "encrypt", json!(many)).0, 400);
        assert_eq!(names(&s2, &t2, "x", "encrypt", json!("nope")).0, 400);
        assert_eq!(
            names(
                &s2,
                &t2,
                "x",
                "encrypt",
                json!([{"aad": "!!", "pt": e(b"a")}])
            )
            .0,
            400
        );
        assert_eq!(names(&s2, &t2, "nope", "encrypt", json!([])).0, 404);
        assert_eq!(
            call(&s2, "GET", "/v1/stores/x/names/encrypt", Some(&t2), "").0,
            405
        );
    }

    #[test]
    fn token_table_is_bounded_and_store_keys_parse_strictly() {
        let s = svc();
        let first = token(&s);
        for _ in 0..MAX_TOKENS {
            token(&s);
        }
        assert_eq!(
            call(&s, "GET", "/v1/stores/acme/app", Some(&first), "").0,
            401,
            "oldest token was dropped"
        );
        for bad in [
            "",
            "1",
            "x:00",
            &format!("0:{}", "00".repeat(32)),
            &format!("1:{}", "00".repeat(31)),
            &format!("1:{0},1:{0}", "00".repeat(32)),
        ] {
            assert!(StoreKeys::parse(bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod interop {
    use super::*;

    // Vectors shared with walgit's `LocalKeys` (walgit-store tests/sealed.rs, module `interop`): same two master keys,
    // store "acme/app". The first two were produced here and open there; WALGIT_WRAPPED was produced there.
    const NAME_CT: &str = "5WydQVKceGciLltu2d4ROFH8ORM=";
    const WRAPPED: &str =
        "AAAAApA4OjRODFILK1D/+CuD/JTi+WFrTKzjpKVdCKISo7qsQqkBF3hbVgHaFg74K8Su7HEXL62lioqWePk3iA==";
    const WALGIT_WRAPPED: &str =
        "AAAAAmhWhxo3XyheEcuS5aWTJp1eqR8hrlErjBo6kUlr40VrsL+rJqxXu2t6OZgnA3MpBX5bnldVLWs7dQejDw==";

    fn call(s: &KeyService, tok: &str, path: &str, body: Value) -> Value {
        let b = body.to_string();
        let raw = format!(
            "POST {path} HTTP/1.1\r\nAuthorization: Bearer {tok}\r\nContent-Length: {}\r\n\r\n{b}",
            b.len()
        );
        let out = String::from_utf8(s.handle(raw.as_bytes())).unwrap();
        serde_json::from_str(out.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    }

    #[test]
    fn matches_walgits_local_keys_byte_for_byte() {
        let keys =
            StoreKeys::parse(&format!("1:{},2:{}", "11".repeat(32), "22".repeat(32))).unwrap();
        let s = KeyService::new(HashMap::from([("acme/app".to_string(), keys)]));
        let t = s.new_token().unwrap();
        let e = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let names = call(
            &s,
            &t,
            "/v1/stores/acme/app/names/encrypt",
            json!({"items":[{"aad": e(b"repos/"), "pt": e(b"acme")}]}),
        );
        assert_eq!(names["items"][0], NAME_CT);
        let dek = call(
            &s,
            &t,
            "/v1/stores/acme/app/unwrap",
            json!({"aad": e(b"object-1"), "wrapped": WRAPPED}),
        );
        assert_eq!(dek["dek"], e(&[7u8; 32]));
        let dek = call(
            &s,
            &t,
            "/v1/stores/acme/app/unwrap",
            json!({"aad": e(b"object-2"), "wrapped": WALGIT_WRAPPED}),
        );
        assert_eq!(
            dek["dek"],
            e(&[9u8; 32]),
            "a key wrapped by walgit's LocalKeys must open here"
        );
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn svc() -> KeyService {
        KeyService::new(HashMap::from([(
            "s".to_string(),
            StoreKeys::parse(&format!("1:{}", "11".repeat(32))).unwrap(),
        )]))
    }

    fn token_request() -> &'static [u8] {
        b"PUT /v1/token HTTP/1.1\r\nContent-Length: 0\r\n\r\n"
    }

    #[test]
    fn a_rate_limit_answers_429_after_the_limit_and_says_so_in_the_audit_log() {
        let s = svc().with_rate_limit(3);
        let statuses: Vec<_> = (0..5)
            .map(|_| String::from_utf8_lossy(&s.handle(token_request())[9..12]).into_owned())
            .collect();
        assert_eq!(statuses, ["200", "200", "200", "429", "429"]);
        let log: Vec<_> = s.audit_log().iter().map(|a| (a.op, a.status)).collect();
        assert_eq!(&log[3..], [("rate-limited", 429), ("rate-limited", 429)]);
    }

    #[test]
    fn without_a_limit_nothing_is_refused() {
        let s = svc();
        assert!((0..200).all(|_| s.handle(token_request()).starts_with(b"HTTP/1.1 200")));
    }

    #[test]
    fn the_audit_sink_sees_every_operation_once_with_a_timestamp_and_no_secrets() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        let s = svc().with_audit_sink(move |a| sink.lock().unwrap().push(a.clone()));
        let out = String::from_utf8(s.handle(token_request())).unwrap();
        let token =
            serde_json::from_str::<Value>(out.split("\r\n\r\n").nth(1).unwrap()).unwrap()["token"]
                .as_str()
                .unwrap()
                .to_string();
        let _ = s.handle(b"GET /v1/stores/nope HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen.iter().map(|a| (a.op, a.status)).collect::<Vec<_>>(),
            [("token", 200), ("unauthorized", 401)]
        );
        assert!(seen.iter().all(|a| a.ts_ms > 1_700_000_000_000));
        assert!(!format!("{seen:?}").contains(&token));
        assert_eq!(s.audit_log().len(), 2);
    }
}

#[cfg(test)]
mod config_tests {
    use super::*;

    #[test]
    fn the_key_service_config_is_validated() {
        let k = "11".repeat(32);
        let ok = format!(r#"{{"acme/app": "1:{k},2:{k}", "other": "1:{k}"}}"#);
        assert!(key_service_from_json(&ok).is_ok());
        for bad in [
            "".to_string(),
            "[]".to_string(),
            "{}".to_string(),
            r#"{"x": "zz"}"#.to_string(),
            format!(r#"{{"": "1:{k}"}}"#),
            format!(r#"{{"a,b": "1:{k}"}}"#),
            format!(r#"{{"x": "0:{k}"}}"#),
            r#"{"x": 5}"#.to_string(),
        ] {
            assert!(key_service_from_json(&bad).is_err(), "{bad:?}");
        }
        assert!(
            key_service_from_env("UNKERNEL_RS_TEST_SURELY_UNSET_VAR")
                .err()
                .is_some_and(|e| e.contains("is not set"))
        );
    }
}
