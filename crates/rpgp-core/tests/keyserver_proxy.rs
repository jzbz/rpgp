//! Dedicated single-test integration binary verifying that `HTTPS_PROXY` in the
//! process environment cannot bypass `rpgp_core::keyserver`'s network guard.
//!
//! Kept in its own integration test target rather than inside `rpgp-core`'s
//! `--lib` unit test suite so mutating process-wide environment variables never
//! races against sibling tests running in parallel.

use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

struct EnvRestore {
    key: &'static str,
    prev: Option<std::ffi::OsString>,
}

impl EnvRestore {
    fn set(key: &'static str, value: &str) -> Self {
        let prev = std::env::var_os(key);
        // SAFETY: This integration test binary contains a single test function
        // and runs no background threads before setting the variable.
        unsafe { std::env::set_var(key, value) };
        Self { key, prev }
    }

    fn remove(key: &'static str) -> Self {
        let prev = std::env::var_os(key);
        // SAFETY: Single-test binary; no concurrent environment readers yet.
        unsafe { std::env::remove_var(key) };
        Self { key, prev }
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        // SAFETY: Restoring environment state as the single test finishes.
        unsafe {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }
}

#[test]
fn an_environment_proxy_cannot_carry_a_fetch_around_the_guard() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let tally = Arc::clone(&hits);

    let _proxy = EnvRestore::set("HTTPS_PROXY", &format!("http://127.0.0.1:{port}"));
    let _no_proxy = EnvRestore::remove("NO_PROXY");
    let _no_proxy_lower = EnvRestore::remove("no_proxy");

    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut socket) = stream else { break };
            tally.fetch_add(1, Ordering::SeqCst);
            let mut scratch = [0u8; 2048];
            let _ = socket.read(&mut scratch);
            let _ = socket.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
            let _ = socket.flush();
        }
    });

    // `alice@localhost` passes WKD domain validation and attempts an HTTPS
    // fetch against `openpgpkey.localhost` or `localhost`, both of which
    // resolve inward. If reqwest honoured `HTTPS_PROXY`, it would send a
    // CONNECT to the proxy listener above before local DNS resolution.
    let found = rpgp_core::keyserver::lookup_wkd("alice@localhost")
        .expect("a refused WKD fetch returns nothing found");
    assert!(found.is_empty());
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the fetch was handed to a proxy, which resolves the name itself"
    );
}
