//! Guest RAM backed by a private (copy-on-write) mapping of a RAM checkpoint file.
//!
//! A checkpoint written by `RamSnapshot::save_mapped` holds the guest's whole memory image at a page-aligned offset, as a
//! sparse file: free pages are holes and read as zeros. Restoring maps that image `MAP_PRIVATE` as the guest's linear
//! memory instead of reading and copying page runs: pages are faulted in on first touch, writes are copy-on-write and the
//! file is never modified, and many restores of one checkpoint share the same page cache. Unix only; elsewhere a mapped
//! checkpoint is read into memory like any other.
//!
//! The mapping is made by a Wasmtime [`MemoryCreator`] installed on the shared engine. It serves every guest memory the
//! engine creates (anonymous zeroed memory with the same reservation and guard layout as Wasmtime's own when no image is
//! pending), and the one memory created inside [`with_image`] on the calling thread from that image.
//!
//! Trust: pages that have not been touched yet are read from the file when first used, so the file must not be changed
//! while a restored VM runs. `RamSnapshot::load_mapped` therefore requires a file owned by this user that no one else can
//! write. Guest memory is untrusted anyway; this protects the host's own bookkeeping (metadata is read once, up front).

use std::fs::File;
use std::sync::Arc;

/// A region of a checkpoint file to map as guest RAM. Only unix maps it; elsewhere the pages are read instead, so the
/// fields are never used there.
#[derive(Debug)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct MappedImage {
    pub file: Arc<File>,
    pub offset: u64,
    pub len: usize,
}

#[cfg(unix)]
pub(crate) use unix::{MmapCreator, with_image};

/// Non-unix hosts have no mapping: run `f` as is (the caller has loaded the pages instead).
#[cfg(not(unix))]
pub(crate) fn with_image<T>(_image: Option<&Arc<MappedImage>>, f: impl FnOnce() -> T) -> T {
    f()
}

/// Create the guest's RAM: `pages` Wasm pages of shared memory, the private mapping of `image` when one is given.
///
/// `SharedMemory::new` always uses Wasmtime's own allocator and never the engine's memory creator, which only serves
/// memories a module defines. So the memory is defined by a module (one shared memory, exported) and taken from its
/// instance; the `SharedMemory` stays valid after the store is dropped.
pub(crate) fn new_guest_memory(
    engine: &wasmtime::Engine,
    pages: u32,
    image: Option<&Arc<MappedImage>>,
) -> wasmtime::Result<wasmtime::SharedMemory> {
    use wasm_encoder::{ExportKind, ExportSection, MemorySection, MemoryType, Module as Encoded};
    let mut memories = MemorySection::new();
    memories.memory(MemoryType {
        minimum: u64::from(pages),
        maximum: Some(u64::from(pages)),
        memory64: false,
        shared: true,
        page_size_log2: None,
    });
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    let mut module = Encoded::new();
    module.section(&memories).section(&exports);
    let module = wasmtime::Module::new(engine, module.finish())?;
    let mut store = wasmtime::Store::new(engine, ());
    let instance = with_image(image, || wasmtime::Instance::new(&mut store, &module, &[]))?;
    instance
        .get_shared_memory(&mut store, "memory")
        .ok_or_else(|| wasmtime::format_err!("guest memory module exports no shared memory"))
}

#[cfg(unix)]
mod unix {
    use super::MappedImage;
    use std::cell::RefCell;
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use wasmtime::{LinearMemory, MemoryCreator, MemoryType};

    thread_local! {
        static PENDING: RefCell<Option<Arc<MappedImage>>> = const { RefCell::new(None) };
    }

    /// Run `f` (which creates one guest memory) so that, if `image` is given, that memory is the private mapping of it.
    pub(crate) fn with_image<T>(image: Option<&Arc<MappedImage>>, f: impl FnOnce() -> T) -> T {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                PENDING.with(|p| *p.borrow_mut() = None);
            }
        }
        PENDING.with(|p| *p.borrow_mut() = image.cloned());
        let _reset = Reset;
        f()
    }

    pub(crate) struct MmapCreator;

    // SAFETY: `MmapMemory` keeps one mapping of `total` bytes alive for its whole life; the part that Wasmtime may touch
    // ([0, size)) is readable and writable, the rest of the reservation and the guard are PROT_NONE.
    unsafe impl MemoryCreator for MmapCreator {
        fn new_memory(
            &self,
            _ty: MemoryType,
            minimum: usize,
            maximum: Option<usize>,
            reserved_size_in_bytes: Option<usize>,
            guard_size_in_bytes: usize,
        ) -> Result<Box<dyn LinearMemory>, String> {
            let capacity = reserved_size_in_bytes
                .unwrap_or_else(|| maximum.unwrap_or(minimum))
                .max(minimum);
            let total = capacity
                .checked_add(guard_size_in_bytes)
                .ok_or("memory reservation overflows")?;
            // SAFETY: a fresh anonymous reservation; checked below.
            let base = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    total.max(1),
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE,
                    -1,
                    0,
                )
            };
            if base == libc::MAP_FAILED {
                return Err(format!(
                    "reserve {total} bytes: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut mem = MmapMemory {
                base: base.cast(),
                size: 0,
                capacity,
                total: total.max(1),
            };
            let pending = PENDING.with(|p| p.borrow_mut().take());
            if minimum > 0 {
                match pending.filter(|img| img.len == minimum) {
                    Some(img) => {
                        // SAFETY: maps over our own reservation; `minimum` fits in `capacity`.
                        let got = unsafe {
                            libc::mmap(
                                mem.base.cast(),
                                minimum,
                                libc::PROT_READ | libc::PROT_WRITE,
                                libc::MAP_PRIVATE | libc::MAP_FIXED,
                                img.file.as_raw_fd(),
                                img.offset as libc::off_t,
                            )
                        };
                        if got == libc::MAP_FAILED {
                            return Err(format!(
                                "map RAM checkpoint: {}",
                                std::io::Error::last_os_error()
                            ));
                        }
                    }
                    None => mem.protect(0, minimum)?,
                }
            }
            mem.size = minimum;
            Ok(Box::new(mem))
        }
    }

    struct MmapMemory {
        base: *mut u8,
        size: usize,
        capacity: usize,
        total: usize,
    }

    // SAFETY: the raw pointer is an owned mapping; access discipline is Wasmtime's (see `LinearMemory`).
    unsafe impl Send for MmapMemory {}
    unsafe impl Sync for MmapMemory {}

    impl MmapMemory {
        fn protect(&self, from: usize, to: usize) -> Result<(), String> {
            // SAFETY: [from, to) lies inside this mapping's reservation.
            let rc = unsafe {
                libc::mprotect(
                    self.base.add(from).cast(),
                    to - from,
                    libc::PROT_READ | libc::PROT_WRITE,
                )
            };
            if rc != 0 {
                return Err(format!(
                    "make memory accessible: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(())
        }
    }

    impl Drop for MmapMemory {
        fn drop(&mut self) {
            // SAFETY: unmaps exactly the reservation made in `new_memory`.
            unsafe { libc::munmap(self.base.cast(), self.total) };
        }
    }

    // SAFETY: see the impl of `MemoryCreator`.
    unsafe impl LinearMemory for MmapMemory {
        fn byte_size(&self) -> usize {
            self.size
        }

        fn byte_capacity(&self) -> usize {
            self.capacity
        }

        fn grow_to(&mut self, new_size: usize) -> wasmtime::Result<()> {
            if new_size > self.capacity {
                wasmtime::bail!("cannot grow memory past its reservation");
            }
            if new_size > self.size {
                self.protect(self.size, new_size)
                    .map_err(wasmtime::Error::msg)?;
                self.size = new_size;
            }
            Ok(())
        }

        fn as_ptr(&self) -> *mut u8 {
            self.base
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::FileExt;
    use wasmtime::{Config, Engine, SharedMemory};

    fn engine() -> Engine {
        let mut cfg = Config::new();
        cfg.wasm_threads(true);
        cfg.shared_memory(true);
        cfg.with_host_memory(Arc::new(MmapCreator));
        Engine::new(&cfg).unwrap()
    }

    fn read(memory: &SharedMemory, at: usize, n: usize) -> Vec<u8> {
        memory.data()[at..at + n]
            .iter()
            .map(|b| unsafe { *b.get() })
            .collect()
    }

    #[test]
    fn anonymous_memory_is_zeroed_and_writable() {
        let engine = engine();
        let memory = new_guest_memory(&engine, 2, None).unwrap();
        assert_eq!(memory.data().len(), 2 * 65536);
        assert!(read(&memory, 0, 65536 * 2).iter().all(|&b| b == 0));
        unsafe { *memory.data()[70000].get() = 9 };
        assert_eq!(read(&memory, 70000, 1), [9]);
    }

    #[test]
    fn image_is_mapped_privately_and_never_written_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("image");
        let offset = 65536u64;
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(&vec![0u8; offset as usize]).unwrap();
        file.set_len(offset + 2 * 65536).unwrap(); // sparse image of two wasm pages
        file.write_all_at(b"snapshot", offset + 5).unwrap();
        file.write_all_at(b"tail", offset + 2 * 65536 - 4).unwrap();
        drop(file);
        let image = Arc::new(MappedImage {
            file: Arc::new(std::fs::File::open(&path).unwrap()),
            offset,
            len: 2 * 65536,
        });
        let engine = engine();
        let first = new_guest_memory(&engine, 2, Some(&image)).unwrap();
        assert_eq!(read(&first, 5, 8), b"snapshot");
        assert_eq!(read(&first, 2 * 65536 - 4, 4), b"tail");
        assert_eq!(read(&first, 100, 4), [0; 4], "holes read as zeros");
        unsafe { *first.data()[5].get() = b'S' };
        // A second restore of the same file does not see the first one's write.
        let second = new_guest_memory(&engine, 2, Some(&image)).unwrap();
        assert_eq!(read(&second, 5, 8), b"snapshot");
        assert_eq!(read(&first, 5, 8), b"Snapshot");
        assert_eq!(
            std::fs::read(&path).unwrap()[offset as usize + 5..][..8],
            *b"snapshot",
            "file unchanged"
        );
        // Without a pending image the memory is anonymous again.
        let plain = new_guest_memory(&engine, 2, None).unwrap();
        assert_eq!(read(&plain, 5, 8), [0; 8]);
        // An image of another size is not used.
        let wrong = new_guest_memory(&engine, 1, Some(&image)).unwrap();
        assert_eq!(read(&wrong, 5, 8), [0; 8]);
    }
}
