# SirinVPN 1.0.1

SirinVPN 1.0.1 shares servers and their names between your own devices, repairs
the update check on Android and updates dependencies with known security
advisories.

**On Android, install this release by hand once:** the update check in earlier
versions cannot find it. See [Updating](#updating).

## What changed since 1.0.0

- **Sync between devices.** A server added on one device can now reach your
  other devices. On **Servers**, compare the code shown on both devices and
  approve the other one. The approved device then receives a single-use join
  code for each server you manage, through a server both devices use, and you
  add the server there. The code is encrypted between the two devices, so that
  server cannot read it, and no private key leaves a device.
  ([How it works](https://github.com/RamazanBerk20/SirinVPN/blob/v1.0.1/docs/architecture.md#server-sync))
- **Shared server names.** A name changed by an Owner or Admin appears on the
  other devices. A Member's rename stays on that device.
- **Check release works on Android.** It always answered that no signed release
  was found, because the app did not load Android's trusted certificates and
  refused its own storage folder.
- **Security updates of dependencies.** Go 1.27.5, `golang.org/x/net`, Tauri
  2.12.7, zbus and zvariant replace versions with published advisories.

## Updating

- **Android:** download `SirinVPN_1.0.1_android.apk` and install it over the
  existing app. Do not uninstall first: that deletes your servers and keys.
  Later updates work in the app again.
- **Debian package, AppImage:** Settings › General › App updates ›
  **Check release**. If you came from a release candidate, choose **Preview**
  there: such an installation stays on the preview channel, where the same files
  are published as `preview-v1.0.1`.
- **AUR (`sirinvpn`, `sirinvpn-bin`, `sirinvpn-git`):** update with your AUR
  helper or `makepkg` as usual.
- **VPS:** VPS maintenance › Update VPS, with the same channel rule.
- **From 1.0.0-rc.1:** rc.1 cannot update itself. Install 1.0.1 by hand.

Sync needs 1.0.1 on both devices and on the servers they share. Until then
everything else keeps working and the Servers page names the servers to update.

## What this release contains

| File | What it is |
| --- | --- |
| `SirinVPN_1.0.1_amd64.deb` | Linux desktop app, CLI, privileged helper, Polkit policy and systemd units for Debian and Ubuntu (x86_64). Debian version `1.0.1`. |
| `SirinVPN_1.0.1_amd64.AppImage` | The same app as a portable AppImage (x86_64). |
| `SirinVPN_1.0.1_android.apk` | The Android app (Android 12 or later, ARM64 and x86_64 in one APK). |
| `SirinVPN_1.0.1_android_x86_64.apk` | The same APK under the name the manifest gives the x86_64 slot. Download the other one. |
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
as 1.0.0.

## What was tested, and what was not

- **Automated:** the workspace, desktop and script tests pass. They cover server
  sync with scripted servers, including altered codes and false senders.
- **Android:** the release build was started in an emulator, and its update check
  verified the published 1.0.0 release.
- **Real devices:** the maintainer tried these builds on an Arch-based Linux
  desktop and an Android phone with two VPSes: connecting, scanning a QR code,
  repairing a VPS and syncing a server between the two devices. Other
  distributions, phones and longer use were not tested.
- **Windows:** compiled in CI, not packaged for this release.
- **Translations:** Turkish was written by a person; the other eight
  non-English languages are machine translations awaiting review by native
  speakers.

## Known limitations

- Removing a server is not synced; remove it on each device.
- A device can share only the servers it manages as Owner or Admin.
- The limitations of
  [1.0.0](https://github.com/RamazanBerk20/SirinVPN/blob/v1.0.0/docs/release-notes-1.0.0.md#known-limitations)
  still apply.
