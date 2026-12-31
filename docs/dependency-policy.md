# Dependency finding review — 27 September 2026

The first hosted [dependency run](https://github.com/RamazanBerk20/SirinVPN/actions/runs/36333718092)
on `8cea53c` scanned 959 package records and returned nine advisory records with
no license violations. Two records describe the same patched GLib defect. The
other records are six Rust maintenance notices and the unused Go OpenPGP package.
That scanner exit was correctly preserved, but the gate had no distinction
between reviewed findings and new blockers.

`scripts/check-dependencies.py` now retains the complete raw OSV JSON and its
exit code, and produces a separate Markdown disposition summary. The gate allows
only the exact advisory IDs, ecosystems and versions below, **until 10 March
2027** (extended from 27 December 2026 after the 10 December 2026 review). Every other advisory or license violation blocks. New aliases are not
automatically accepted. Scanner errors, absent/incomplete reports, inconsistent
exit codes, missing lockfiles and unavailable verification tools also fail.

| Exact finding | Package and version | Disposition and scope |
|---|---|---|
| [RUSTSEC-2024-0429](https://rustsec.org/advisories/RUSTSEC-2024-0429.html), [GHSA-wrw7-89jp-8q8g](https://github.com/advisories/GHSA-wrw7-89jp-8q8g) | crates.io `glib` 0.18.5 | Fixed by the reviewed upstream backport in the Linux GTK dependency. Each scan first verifies the entire vendored tree, manifest and Cargo lock selection with `check-vendored.py`. A changed tree or registry fallback fails before any exception applies. |
| [RUSTSEC-2024-0370](https://rustsec.org/advisories/RUSTSEC-2024-0370.html) | crates.io `proc-macro-error` 1.0.4 | Build-time GTK/GLib procedural-macro dependency. Temporarily accept this maintenance notice; it does not identify a specific exploit or offer a patched version. |
| [RUSTSEC-2026-0370](https://rustsec.org/advisories/RUSTSEC-2026-0370.html) | crates.io `zvariant` 5.15.2 | Maintenance notice: merged into `zbus` 6. Inherited through `zbus` 5, which `notify-rust` 4.18 and `tauri-plugin-single-instance` 2.4 require. |
| [RUSTSEC-2026-0371](https://rustsec.org/advisories/RUSTSEC-2026-0371.html) | crates.io `zbus_names` 4.3.4 | Same `zbus` 5 dependency chain and maintenance scope. |
| [RUSTSEC-2026-0372](https://rustsec.org/advisories/RUSTSEC-2026-0372.html) | crates.io `zvariant_derive` 5.15.0 | Same `zbus` 5 dependency chain and maintenance scope. |
| [GHSA-qwgh-2vcv-g2f7](https://github.com/advisories/GHSA-qwgh-2vcv-g2f7) | crates.io `block-buffer` 0.10.4 | The advisory needs a cursor stored in the buffer's last byte, which a panicking `compress` callback can overwrite. Version 0.10.4 stores the cursor in a separate `pos` field that the callback cannot reach. The only fixed release, 0.12.1, needs the `digest` 0.11 stack, which `sha2`, `argon2` and `ed25519-dalek` do not use yet. |
| [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) | crates.io `chrono` 0.4.45 | Maintenance notice inherited through `tauri-utils` -> `serde_with` 3.22.0. Exact version, `unmaintained` classification and no-severity checks apply. |
| [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) | crates.io `curve25519-dalek` 4.1.3 | AVX-512 scalar-multiplication defect only; `serial`, `fiat` and `simd` (AVX2) backends are unaffected. In 4.1.3, AVX-512 requires compiling with nightly `rustc`. `verify_stable_rust_toolchain()` enforces the pinned stable toolchain (`1.97.1`) and checks that `.cargo/config.toml` and `.github/workflows/*.yml` do not set an AVX-512 `curve25519_dalek_backend`. Required by `ed25519-dalek` 2.2.0 and `x25519-dalek` 2.0.1 (`^4`). |

On 9 October 2026, the Go disposition was rechecked for `x/crypto` 0.57.0,
required by the `x/net` 0.60.0 security update. Both Android import graphs still
exclude OpenPGP. The exact advisory ID, verification and expiry stay unchanged;
the former 0.56.0 disposition no longer applies. On 29 October 2026, the `x/net`
0.62.0 security update moved it to `x/crypto` 0.58.0; both graphs still exclude
OpenPGP.

The Rust maintenance notices must still be classified as `unmaintained` without
a severity score; reclassified advisories block. Locked dependency versions, scheduled scans and
blocking new advisories limit this exception; they do not eliminate maintenance
risk. Replace these packages through compatible GTK/Tauri updates when available,
then remove their dispositions. Review again before the expiry date rather than
automatically extending it.

On 29 October 2026, three `zbus` 5 component crates received the same kind of
maintenance notice. They carry desktop notifications and single-instance D-Bus
calls on Linux. No stable `notify-rust` or Tauri single-instance release depends
on `zbus` 6 yet, so the same exact-version, no-severity and expiry rules apply.
Remove these dispositions when those dependents move to `zbus` 6. Remove the
`block-buffer` disposition when the RustCrypto `digest` 0.11 stack is adopted, or
earlier if a 0.10 release is reported as affected.

Remove the GLib disposition when the supported dependency stack includes the
upstream fix. Reassess the Go disposition whenever the dependency version changes;
never use the unmaintained OpenPGP package. No package-wide advisory ignore or
scanner `IgnoredVulns` entry is introduced. Existing version-bound license
metadata in `osv-scanner.toml` remains separate.

Locally, use the Go version in the bridge's `go.mod` on `PATH`, or set `GO_BIN` to
that executable. Use a fresh `--output` filename for every scan. The dependency
workflow installs that pinned Go version and publishes both raw findings and
their review summary, including on failure. A green result means this scoped
policy passed; it does not mean the scanner returned no notices or that release
qualification is complete.

On 14 November 2026 two npm license findings were reviewed. They entered the
lockfile with ESLint in 1.0.0-rc.1: `argparse` 2.0.1 (Python-2.0, through
`js-yaml` in ESLint's config loader) and `caniuse-lite` 1.0.30001826 (CC-BY-4.0
data, through `browserslist` in Babel under `eslint-plugin-react-hooks`). Both
licenses are permissive and need only attribution, and both packages are
development tools that never reach the built app. They are accepted through
exact-version `license.ignore` entries in `osv-scanner.toml`; advisories for
them stay enabled, and any other version blocks again. The same day the
blocking `quinn-proto`, `quinn-udp`, `rustix` and Go standard library advisories
were cleared by updating to 0.11.19, 0.5.16, 1.1.6 and Go 1.27.4.

The [fuzz targets](testing.md#fuzzing) are a separate, never-shipped crate outside
this scan. Their lockfile is a copy of `Cargo.lock` plus `libfuzzer-sys` and
`arbitrary`. `libfuzzer-sys` bundles LLVM libFuzzer under
`(MIT OR Apache-2.0) AND NCSA`, and NCSA is not on the license allowlist, so no
workspace crate may depend on it; the license scan of `Cargo.lock` would block it.

On 10 December 2026 the blocking advisories were cleared by updating `cookie`
to `0.18.3` (`RUSTSEC-2026-0594`, `GHSA-8wcq-xq25-7fhm`), `libz-sys` to
`1.1.33` (`RUSTSEC-2026-0544`), `serde_json` to `1.0.157`
(`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`), `snow` to `0.10.3`
(`RUSTSEC-2026-0626`, which also moved `snow` to `curve25519-dalek` `5.1.0`),
`url` to `2.5.9` (`RUSTSEC-2026-0592`), `cross-spawn` to `7.1.2`
(`GHSA-ghv9-86vm-4v8m`, `GHSA-m6qr-m48x-3xhh`, `GHSA-w3gc-668g-rf8f`), and
`minimatch` (via `apps/desktop/.pnpmfile.cjs`) to `11.0.10`
(`GHSA-c859-jr93-m5j4`, `GHSA-cf2h-pxjq-68xw`, `GHSA-hqmv-qgp3-jx75`).
Dispositions were added for `chrono` `0.4.45` (`RUSTSEC-2026-0543`,
unmaintained) and `curve25519-dalek` `4.1.3` (`RUSTSEC-2026-0620`, gated by
`verify_stable_rust_toolchain()` until `ed25519-dalek` and `x25519-dalek` adopt
`curve25519-dalek` `5.1.0+`), and the review expiry was updated to 10 March 2027.

On 31 December 2026 the advisories behind the failing weekly and `v1.0.0` runs
were cleared by updating Go to 1.27.5 with `x/net` 0.64.0, `zbus` 5.19.2,
`zvariant` 5.15.2, Tauri 2.12.7 (`tao` 0.37.3, `RUSTSEC-2026-0717`) and the
development-only `vite` 8.2.6, `js-yaml` 4.3.3, `parse5` 8.1.1 and `minimatch`
11.0.31. Tauri 2.13 needs GTK 0.19 and so would drop the reviewed `glib` 0.18
backport. The Tauri CLI stays at 2.11.1: from 2.12 its Android template moves to
Gradle 9 and SDK 37, a separate migration. The exact `minimatch` pin in `.pnpmfile.cjs` had blocked every later
fix, Dependabot's included; `typescript-eslint` 8.79 accepts the fixed line, so
the pin is gone. The Unicode dispositions were removed with their packages, and
`GO-2026-5932` because `x/crypto` 0.60.0 is no longer reported; the import check
for OpenPGP stays. Release tags no longer start a scan: GitHub ignores `paths`
for tags, and the tagged commit was already scanned.

Since then `.github/dependabot.yml` opens at most one update and one security
pull request per ecosystem (Cargo, npm, Go modules, GitHub Actions), with the
updates on Sunday before the weekly scan. Merge one only when its checks pass.
Its `ignore` entries hold back the Tauri versions named above; remove them with
the migrations. Three things stay manual: the Go version in the bridge's
`go.mod` with its `osv-scanner.toml` entry, the Gradle lockfile, and any
exact-version disposition that an update moves.
