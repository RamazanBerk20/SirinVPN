# SirinVPN 1.0.0

SirinVPN 1.0.0 is the first stable release on the **stable** channel.

A **preview** pre-release (`preview-v1.0.0`) is also published with the exact same
artifact binaries on the `preview` channel (sequence `4`) so existing
`1.0.0-rc.2` and `1.0.0-rc.3` installs can update directly through **Check
release**.

## What changed since 1.0.0-rc.3

- **Clean post-reboot session recovery on Linux.** The helper now records the
  kernel boot ID in `guard-spec.json` and treats a changed boot ID as a rebooted
  idle state instead of falsely leaving the UI in a "VPN monitor not responding"
  state, while keeping kill-switch rules fail-closed when requested. `reconnect`
  and `disconnect` also recover cleanly after reboot, and transport systemd
  units order after `network.target`.
- **Non-prompting Linux Wi-Fi auto-connect keyring check.** Background Wi-Fi
  automation checks secret availability without prompting before marking a
  network entry as attempted, so a locked session keyring at login or wake no
  longer suppresses later auto-connect attempts once unlocked.
- **Dependencies and build pins.** Updated Rust and npm lockfile dependencies
  to clear CI advisories and updated the reviewed AppImage `type2-runtime` pin to
  commit `fedfad5`.

## Updating from 1.0.0-rc.2 / 1.0.0-rc.3

- **Debian package, AppImage, Android:** Settings › General › App updates ›
  **Check release** finds 1.0.0 on the preview channel (`preview-v1.0.0`),
  verifies it and installs it in the app. On Android the update goes through
  Android's installer and keeps your data.
- **AUR (`sirinvpn`, `sirinvpn-bin`, `sirinvpn-git`):** update with your AUR
  helper or `makepkg` as usual.
- **VPS:** VPS maintenance › Update VPS.
- **From 1.0.0-rc.1:** rc.1 cannot update itself. Install 1.0.0 by hand.

## What this release contains

| File | What it is |
| --- | --- |
| `SirinVPN_1.0.0_amd64.deb` | Linux desktop app, CLI, privileged helper, Polkit policy and systemd units for Debian and Ubuntu (x86_64). Debian version `1.0.0`. |
| `SirinVPN_1.0.0_amd64.AppImage` | The same app as a portable AppImage (x86_64). |
| `SirinVPN_1.0.0_android.apk` | The Android app (Android 12 or later, ARM64 and x86_64 in one APK). |
| `SirinVPN_1.0.0_android_x86_64.apk` | The same APK under the name the manifest gives the x86_64 slot. Download the other one. |
| `sirinvpn-server-x86_64`, `sirinvpn-server-aarch64` | The VPS server for each processor type, also included in the packages. |
| `sirinvpn-release.json`, `.sig.json`, `sirinvpn-release-trust.json`, `.sig.json`, `sirinvpn-release-notes.json` | The signed release manifest, the root-signed trust policy and the signed summary. |
| `SHA256SUMS` | Checksums of every file above. |

To check a download by hand:

```sh
sha256sum -c SHA256SUMS
/usr/lib/sirinvpn/sirinvpn-release verify-trusted \
  --manifest sirinvpn-release.json --signature sirinvpn-release.sig.json \
  --trust-policy sirinvpn-release-trust.json --trust-signature sirinvpn-release-trust.sig.json \
  --artifact-directory .
```

The root key ID is
`bcf4ee209e88153b7ac8dd0c26b4f4e929f9b44eef4a767ac8984c645937ead5`. The APK's
signing certificate SHA-256 is
`73d956a5b45be05698b59daf7c104023af9cf8ad3f8028ea88e7e528ce8b20da`, the same
as rc.2 and rc.3.

## What was tested, and what was not

- **Linux:** all automated workspace, desktop, script and package-inspection
  gates pass; the post-reboot session fix was verified on CachyOS across reboot.
- **Android:** builds with the same production keystore, API 31–36 target and
  bundled server payloads; physical in-app upgrade testing across devices remains
  limited.
- **Windows:** not compiled and not packaged for this release.
- **Translations:** Turkish was written by a person; the other eight
  non-English languages are machine translations awaiting review by native
  speakers.

## Known limitations

Known platform qualifications and localization limits listed in
[1.0.0-rc.2](https://github.com/RamazanBerk20/SirinVPN/blob/v1.0.0-rc.2/docs/release-notes-1.0.0-rc.2.md#known-limitations)
and [1.0.0-rc.3](https://github.com/RamazanBerk20/SirinVPN/blob/v1.0.0-rc.3/docs/release-notes-1.0.0-rc.3.md#known-limitations)
still apply where noted above.
