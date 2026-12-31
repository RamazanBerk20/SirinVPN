//! Small native boundaries shared by clients and privileged platform adapters.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod files;
#[cfg(windows)]
pub mod windows;

/// Android's trusted root certificates as PEM files: Conscrypt's updatable directory
/// (Android 14+) or the system image. rustls-native-certs, and so reqwest, reads neither.
#[cfg(target_os = "android")]
pub fn android_root_certificates() -> Vec<Vec<u8>> {
    [
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts",
    ]
    .into_iter()
    .map(|directory| {
        std::fs::read_dir(directory)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| std::fs::read(entry.path()).ok())
            .collect::<Vec<_>>()
    })
    .find(|roots| !roots.is_empty())
    .unwrap_or_default()
}
