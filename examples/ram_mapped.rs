//! Boot, checkpoint RAM, save it mapped, restore it from the mapping a few times, and time each step.
//!
//!     cargo run --release --example ram_mapped -- [--distro-file IMAGE] [--mem 512] [--cpus 2]
use std::time::Instant;
use unkernel_rs::{ExecOptions, RamSnapshot, Vm, VmConfig};

fn main() -> wasmtime::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let cfg = VmConfig {
        memory_mib: arg("--mem").map(|v| v.parse().unwrap()).unwrap_or(128),
        cpus: arg("--cpus").map(|v| v.parse().unwrap()).unwrap_or(1),
        distro_file: arg("--distro-file").map(Into::into),
        ..VmConfig::default()
    };
    let path = std::env::temp_dir().join(format!("ram-mapped-{}.ukmap", std::process::id()));

    let t = Instant::now();
    let vm = Vm::boot(cfg.clone())?;
    println!(
        "boot                 {:>7.0} ms",
        t.elapsed().as_secs_f64() * 1e3
    );
    vm.exec(&ExecOptions::shell(
        "echo marker-from-first-boot > /tmp/m; python3 -c 'print(1)' >/dev/null 2>&1; true",
    ))?;
    let t = Instant::now();
    let snap = vm.ram_snapshot()?;
    println!(
        "capture              {:>7.0} ms  ({} MiB of pages kept)",
        t.elapsed().as_secs_f64() * 1e3,
        snap.saved_bytes() >> 20
    );
    let t = Instant::now();
    snap.save_mapped(&path)?;
    let meta = std::fs::metadata(&path)?;
    println!(
        "save_mapped          {:>7.0} ms  (file {} MiB apparent)",
        t.elapsed().as_secs_f64() * 1e3,
        meta.len() >> 20
    );
    drop(vm);

    // Baselines: the same checkpoint restored by copying its page runs (in memory, and from an uncompressed file).
    let t = Instant::now();
    let copied = snap.restore(None, None)?;
    let copy_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    copied.exec(&ExecOptions::shell("true"))?;
    println!(
        "copy restore (RAM)   {:>7.0} ms   first exec {:>5.0} ms",
        copy_ms,
        t.elapsed().as_secs_f64() * 1e3
    );
    drop(copied);
    let raw = path.with_extension("ukram");
    snap.save_uncompressed(&raw)?;
    let t = Instant::now();
    let from_file = RamSnapshot::load_with_config(&raw, &cfg)?;
    let load_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    let copied = from_file.restore(None, None)?;
    let restore_ms = t.elapsed().as_secs_f64() * 1e3;
    copied.exec(&ExecOptions::shell("true"))?;
    println!(
        "copy restore (file)  {:>7.0} ms   load {:>5.0} ms   restore+exec {:>5.0} ms",
        load_ms + restore_ms,
        load_ms,
        t.elapsed().as_secs_f64() * 1e3
    );
    drop(copied);
    std::fs::remove_file(&raw)?;

    for (label, verified) in [("load (verified)", true), ("load (unverified)", false)] {
        let t = Instant::now();
        let loaded = if verified {
            RamSnapshot::load_mapped(&path, &cfg)?
        } else {
            RamSnapshot::load_mapped_unverified(&path, &cfg)?
        };
        println!("{label:<20} {:>7.0} ms", t.elapsed().as_secs_f64() * 1e3);
        let t = Instant::now();
        let restored = loaded.restore(None, None)?;
        let restore_ms = t.elapsed().as_secs_f64() * 1e3;
        let t = Instant::now();
        let out = restored.exec(&ExecOptions::shell("cat /tmp/m; echo second > /tmp/m2"))?;
        println!(
            "  restore            {:>7.0} ms   first exec {:>5.0} ms   saw: {:?}",
            restore_ms,
            t.elapsed().as_secs_f64() * 1e3,
            out.stdout_lossy().trim()
        );
        drop(restored);
        // a second restore from the same mapping must not see the first one's writes
        let again = loaded.restore(None, None)?;
        let out = again.exec(&ExecOptions::shell("ls /tmp/m2 2>&1; cat /tmp/m"))?;
        println!("  restore again      saw: {:?}", out.stdout_lossy().trim());
    }
    let before = std::fs::read(&path)?.len();
    println!("file unchanged size  {}", before == meta.len() as usize);
    std::fs::remove_file(&path)?;
    Ok(())
}
