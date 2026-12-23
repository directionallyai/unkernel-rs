//! With the `embed-kernel` feature, fetch the pinned `unkernel.wasm` at build time (checking its SHA-256) so the
//! binary carries its kernel and a normal start needs no download. `UNKERNEL_BUNDLE_PATH` points the build at a
//! local copy instead (offline builds, CI caches); it is checked against the same pin.
use sha2::{Digest, Sha256};
use std::{env, fs, io::Read, path::PathBuf};

fn pinned(src: &str, name: &str) -> String {
    let at = src
        .find(&format!("pub const {name}"))
        .unwrap_or_else(|| panic!("{name} not found in src/cache.rs"));
    let rest = &src[at..];
    let start = rest.find('"').expect("opening quote") + 1;
    let len = rest[start..].find('"').expect("closing quote");
    rest[start..start + len].to_string()
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/cache.rs");
    println!("cargo:rerun-if-env-changed=UNKERNEL_BUNDLE_PATH");
    if env::var_os("CARGO_FEATURE_EMBED_KERNEL").is_none() {
        return;
    }
    let src = fs::read_to_string("src/cache.rs").expect("read src/cache.rs");
    let version = pinned(&src, "DEFAULT_UNKERNEL_VERSION");
    let want = pinned(&src, "DEFAULT_BUNDLE_SHA256");
    let bytes = match env::var_os("UNKERNEL_BUNDLE_PATH") {
        Some(path) => fs::read(&path).unwrap_or_else(|e| panic!("read {path:?}: {e}")),
        None => {
            let mut last = String::new();
            let mut got = None;
            for url in [
                format!("https://cdn.jsdelivr.net/npm/unkernel@{version}/dist/unkernel.wasm"),
                format!("https://unpkg.com/unkernel@{version}/dist/unkernel.wasm"),
            ] {
                let mut buf = Vec::new();
                match ureq::get(&url)
                    .call()
                    .map(|r| r.into_reader().take(64 << 20).read_to_end(&mut buf))
                {
                    Ok(Ok(_)) => {
                        got = Some(buf);
                        break;
                    }
                    Ok(Err(e)) => last = format!("{url}: {e}"),
                    Err(e) => last = format!("{url}: {e}"),
                }
            }
            got.unwrap_or_else(|| {
                panic!("could not download unkernel.wasm ({last}); set UNKERNEL_BUNDLE_PATH")
            })
        }
    };
    let got: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(got, want, "unkernel.wasm does not match the pinned SHA-256");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("unkernel.wasm");
    fs::write(out, bytes).expect("write embedded kernel");
}
