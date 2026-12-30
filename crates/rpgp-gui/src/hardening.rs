//! Making the process a poor target for memory inspection.
//!
//! Sequoia already does the difficult part: [`Protected`] memzeroes secret
//! buffers on drop, and both `Password` and unlocked secret key MPIs are held
//! AES-sealed in RAM, decrypted only for the span of one operation. That
//! sealing is aimed at *imperfect* readout — Spectre, Rowhammer, coldboot —
//! where a bitflip in the pre-key avalanches and leaves the attacker nothing.
//!
//! It is explicitly not aimed at a *perfect* read of the whole address space,
//! because the pre-key is a static sitting in that same address space. A core
//! file or a debugger attach hands over both halves at once. This module sets
//! `RLIMIT_CORE` to zero on Unix (Linux and macOS); on macOS the signed
//! release's hardened runtime refuses debugger attach as well, and on Linux
//! same-user `ptrace` is left to the kernel's Yama `ptrace_scope` rather than
//! `PR_SET_DUMPABLE` (see [`harden`]). On Windows it closes neither.
//!
//! What it does not close: this is not a privilege boundary. Key material
//! still passes through this process, and root, or anything holding
//! `CAP_SYS_PTRACE`, can still read it. Treat it as defence in depth.
//!
//! [`Protected`]: sequoia_openpgp::crypto::mem::Protected

/// Set to any value to leave the core-dump limit alone.
///
/// Without an escape hatch the first crash report becomes unanswerable: no
/// core and nothing for `coredumpctl`.
const ALLOW_DEBUG: &str = "RPGP_ALLOW_DEBUG";

/// Refuse to dump core on Unix by setting `RLIMIT_CORE` to zero.
///
/// On Linux this deliberately does *not* call `prctl(PR_SET_DUMPABLE, 0)`.
/// Clearing the dumpable flag makes `/proc/<pid>/root` unreadable by non-root
/// processes (even same-UID ones), which causes `xdg-desktop-portal` to reject
/// every portal request from the process with `AccessDenied` (upstream
/// `flatpak/xdg-desktop-portal#1490` fails closed to prevent sandboxed apps
/// from spoofing host processes). That breaks both Slint's
/// `org.freedesktop.portal.Settings` query (dark/light theme, accent color,
/// font size, cursor blink, double-click interval) and every `rfd`
/// `org.freedesktop.portal.FileChooser` dialog (Import, Export, Sign/Encrypt,
/// Decrypt/Verify, Save revocation certificate), since `rfd` opens a fresh
/// private D-Bus connection per dialog.
///
/// Keeping `RLIMIT_CORE = 0` suppresses classic kernel core dumps and causes
/// `systemd-coredump` to skip storing cores, while leaving same-user `ptrace`
/// restriction to `kernel.yama.ptrace_scope` (1 by default on modern Linux
/// distributions, which blocks non-ancestor `PTRACE_MODE_ATTACH` without
/// blocking `/proc/<pid>/root` `PTRACE_MODE_READ`). A non-systemd
/// `kernel.core_pattern` pipe handler that ignores `RLIMIT_CORE`, or a system
/// with `yama.ptrace_scope = 0`, is not covered.
///
/// On macOS, `RLIMIT_CORE = 0` is paired with the hardened runtime applied at
/// signing time (`packaging/macos-sign.sh`, `--options runtime` with no
/// entitlements, so `get-task-allow` is absent). A locally built macOS binary
/// is unsigned and allows debugger attach.
///
/// On Windows this does nothing: a process running as the same user can open
/// rPGP and read its memory, and nothing keeps key material out of a crash
/// dump that Windows is set up to collect.
///
/// Best-effort throughout: failing to lower the limit is logged rather than
/// aborting startup, since an app that refuses to start is worse than one that
/// is slightly easier to inspect.
pub fn harden() {
    if std::env::var_os(ALLOW_DEBUG).is_some() {
        eprintln!("rpgp: {ALLOW_DEBUG} is set: core dumps are permitted");
        return;
    }

    #[cfg(unix)]
    {
        // Classic kernel dumps honour RLIMIT_CORE directly, and
        // systemd-coredump checks `%c` (RLIMIT_CORE) and stores no core when
        // it is zero. We intentionally avoid PR_SET_DUMPABLE=0 on Linux; see
        // this function's doc comment.
        let no_core = rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        if let Err(e) = rustix::process::setrlimit(rustix::process::Resource::Core, no_core) {
            eprintln!("rpgp: could not disable core dumps: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    /// `harden()` itself, in a child process, verifying it zeroes both soft
    /// and hard `RLIMIT_CORE` on Unix — and on Linux leaves `PR_SET_DUMPABLE`
    /// set to `Dumpable` so `xdg-desktop-portal` calls keep working.
    #[test]
    #[cfg(unix)]
    fn harden_zeroes_core_dump_limit() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "--nocapture",
                "--ignored",
                "hardening::tests::hardening_probe",
            ])
            .env("RPGP_HARDEN_PROBE", "1")
            .env_remove(super::ALLOW_DEBUG)
            .output()
            .expect("re-exec the test binary");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("PROBE core=(Some(0), Some(0))"),
            "harden() did not zero RLIMIT_CORE in the child; stdout was: {text}"
        );
        #[cfg(target_os = "linux")]
        assert!(
            text.contains("dumpable=Dumpable"),
            "harden() must keep PR_SET_DUMPABLE=Dumpable so xdg-desktop-portal works; stdout was: {text}"
        );
    }

    /// The escape hatch: with `RPGP_ALLOW_DEBUG` set, `harden()` must leave
    /// `RLIMIT_CORE` unchanged so crash dumps can be collected when needed.
    #[test]
    #[cfg(unix)]
    fn allow_debug_leaves_core_dump_limit_alone() {
        let inherited = rustix::process::getrlimit(rustix::process::Resource::Core);
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "--nocapture",
                "--ignored",
                "hardening::tests::hardening_probe",
            ])
            .env("RPGP_HARDEN_PROBE", "1")
            .env(super::ALLOW_DEBUG, "1")
            .output()
            .expect("re-exec the test binary");
        let text = String::from_utf8_lossy(&out.stdout);
        let expected = format!(
            "PROBE core=({:?}, {:?})",
            inherited.current, inherited.maximum
        );
        assert!(
            text.contains(&expected),
            "RPGP_ALLOW_DEBUG did not preserve RLIMIT_CORE ({expected}); stdout was: {text}"
        );
    }

    /// Not a test: the body the two tests above re-exec. `#[ignore]` keeps it
    /// out of an ordinary run, and it only acts when the parent sets the
    /// marker, so it never alters the shared test process's limits by accident.
    #[test]
    #[ignore = "helper process for the harden tests"]
    #[cfg(unix)]
    fn hardening_probe() {
        if std::env::var_os("RPGP_HARDEN_PROBE").is_none() {
            return;
        }
        super::harden();
        let core = rustix::process::getrlimit(rustix::process::Resource::Core);
        #[cfg(target_os = "linux")]
        {
            let state = rustix::process::dumpable_behavior().unwrap();
            println!(
                "PROBE core=({:?}, {:?}) dumpable={state:?}",
                core.current, core.maximum
            );
        }
        #[cfg(not(target_os = "linux"))]
        println!("PROBE core=({:?}, {:?})", core.current, core.maximum);
    }
}
