# Release checklist: 1.0.1

The exact sequence for publishing SirinVPN `1.0.1`: a GitHub full release
`v1.0.1` on the `stable` channel (sequence `2`) and a matching GitHub
pre-release `preview-v1.0.1` on the `preview` channel (sequence `5`), over the
same artifact files. The preview one is required: an installation stays on the
channel it was signed for, so 1.0.0 installs that came from an rc through
`preview-v1.0.0` refuse a stable update ([why](releases.md#publishing-a-final-release-for-preview-users)).
It follows the [1.0.0 checklist](release-checklist-1.0.0.md). Run the steps in
order from the repository root.

**Who runs each step.** Steps marked **Owner** need a key passphrase or publish
under your name; only you can run them. An assistant can run the steps marked
**Assistant** when you ask. It must never read anything under `/run/media`,
and never creates, reads or copies a signing key or keystore.

Ledger for this release:

| Item | Value |
| --- | --- |
| Version (SemVer, manifest, app) | `1.0.1` |
| Debian package version | `1.0.1` |
| Arch `pkgver` | `1.0.1` |
| Android `versionCode` | `1000001` (1.0.0 was `1000000`) |
| Primary channel | `stable` (`v1.0.1`), sequence `2` (1.0.0 was `1`) |
| Preview bridge channel | `preview` (`preview-v1.0.1`), sequence `5` (1.0.0 was `4`) |
| Trust policy sequence | `1`, unchanged (`release/sirinvpn-release-trust.json` is not touched) |
| Android signing certificate SHA-256 | `73d956a5b45be05698b59daf7c104023af9cf8ad3f8028ea88e7e528ce8b20da` (same key since rc.2) |
| Git tags | `v1.0.1` (main release), `preview-v1.0.1` (preview pre-release) |

No key and no trust policy is created for this release: the rc.1 release key
and policy 1 sign both manifests, and the Android key made for rc.2 signs the
APK.

## 0. Before you start (Assistant)

1. These pass: `pnpm --dir apps/desktop i18n:check`, `pnpm --dir apps/desktop lint`,
   `pnpm --dir apps/desktop test`, and `./scripts/test.sh` (prefix host `cargo`
   commands with `AWS_LC_SYS_USE_SYSTEM=0` on CachyOS).
2. Shared values, as in rc.1 step 0:

   ```sh
   cd ~/Belgeler/AI/Code/SirinVPN
   umask 077
   KEYDIR="/run/user/$(id -u)/sirinvpn-signing"
   MEDIA=/run/media/ramazan/RAMAZAN
   findmnt -no FSTYPE "/run/user/$(id -u)"   # must print tmpfs
   AWS_LC_SYS_USE_SYSTEM=0 cargo build --locked --release -p sirinvpn-release -p sirinvpn-release-fetch
   TOOL="$PWD/target/release/sirinvpn-release"
   "$TOOL" trust root    # bcf4ee20…ead5, Embedded trust policy floor: sequence 1
   BT="$HOME/Android/Sdk/build-tools/36.0.0"
   ```

3. **Owner:** try the parts no automated test covers, with builds from this
   source: server sync between two of your own devices over two updated VPSes,
   the desktop app (new Tauri), and QR scanning and a VPN connection on a phone.

## a. Commit, then build Linux packages and payloads (Assistant, on request)

The build must come from the committed, clean tree that is tagged in step f. The
README already names 1.0.1 there, so `main` gets it only in step f, with the tags:

```sh
git switch main && git pull --ff-only && git merge --ff-only prepare-1.0.1
```

```sh
rm -rf target/release/bundle
./scripts/package-linux-container.sh
python3 scripts/check-linux-package.py \
  target/release/bundle/deb/SirinVPN_1.0.1_amd64.deb \
  target/release/bundle/appimage/SirinVPN_1.0.1_amd64.AppImage \
  --output target/remediation-evidence/linux-package-inspection.json
```

Check: `target/release/sirinvpn-release --version` prints `sirinvpn-release 1.0.1`,
and `check-linux-package.py` passes.

## b. Build the unsigned Android release APK (Assistant)

Needs the server payloads from step a (the APK bundles them). Step d refuses an
APK with other payloads, so an APK signed before step a cannot be used.

```sh
sh scripts/build-android.sh all release
U=apps/desktop/src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release-unsigned.apk
python3 scripts/check-android-package.py --unsigned "$U"
```

Check: the package check passes and prints `"debuggable": false`.

## c. Sign the APK with the existing Android key (Owner)

```sh
install -d -m 0700 "$KEYDIR"
gpg --no-symkey-cache --decrypt --output "$KEYDIR/sirinvpn-android.p12" \
  "$MEDIA/sirinvpn-android-key/sirinvpn-android.p12.gpg"
mkdir -p target/android
"$BT/zipalign" -P 16 -f 4 "$U" "$KEYDIR/aligned.apk"
"$BT/apksigner" sign --ks "$KEYDIR/sirinvpn-android.p12" --ks-key-alias sirinvpn \
  --out target/android/SirinVPN_1.0.1_android.apk "$KEYDIR/aligned.apk"
shred -u "$KEYDIR/sirinvpn-android.p12" "$KEYDIR/aligned.apk"
rm -f target/android/SirinVPN_1.0.1_android.apk.idsig
"$BT/apksigner" verify --print-certs --min-sdk-version 31 target/android/SirinVPN_1.0.1_android.apk
python3 scripts/check-android-package.py --expect-version 1.0.1 \
  target/android/SirinVPN_1.0.1_android.apk
```

Check: `certificate SHA-256 digest` is exactly
`73d956a5b45be05698b59daf7c104023af9cf8ad3f8028ea88e7e528ce8b20da`.

## d. Sign on both channels (Owner)

Sign the `stable` channel (sequence `2`, output `target/signed/1.0.1`) and the
`preview` channel (sequence `5`, output `target/signed/1.0.1-preview`) over the
same built artifacts in a single decryption session:

```sh
install -d -m 0700 "$KEYDIR"
gpg --no-symkey-cache --decrypt --output "$KEYDIR/release-private.pem" \
  "$MEDIA/sirinvpn-release-key/release-private.pem.gpg"
printf '%s\n' 'SirinVPN 1.0.1: sync servers and names between your devices, working update check on Android, and dependency security updates.' \
  >"$KEYDIR/release-summary-stable.txt"
printf '%s\n' 'SirinVPN 1.0.1: sync servers and names between your devices, working update check on Android, and dependency security updates. Preview bridge.' \
  >"$KEYDIR/release-summary-preview.txt"
mkdir -p target/signed
env \
  SIRINVPN_RELEASE_TRUST_POLICY=release/sirinvpn-release-trust.json \
  SIRINVPN_RELEASE_TRUST_SIGNATURE=release/sirinvpn-release-trust.sig.json \
  SIRINVPN_RELEASE_NOTES="$KEYDIR/release-summary-stable.txt" \
  SIRINVPN_ANDROID_APK=target/android/SirinVPN_1.0.1_android.apk \
  ./scripts/sign-linux-release.sh \
    "$KEYDIR/release-private.pem" 2 target/signed/1.0.1 stable
env \
  SIRINVPN_RELEASE_TRUST_POLICY=release/sirinvpn-release-trust.json \
  SIRINVPN_RELEASE_TRUST_SIGNATURE=release/sirinvpn-release-trust.sig.json \
  SIRINVPN_RELEASE_NOTES="$KEYDIR/release-summary-preview.txt" \
  SIRINVPN_ANDROID_APK=target/android/SirinVPN_1.0.1_android.apk \
  ./scripts/sign-linux-release.sh \
    "$KEYDIR/release-private.pem" 5 target/signed/1.0.1-preview preview
shred -u "$KEYDIR/release-private.pem"
rm -f "$KEYDIR/release-summary-stable.txt" "$KEYDIR/release-summary-preview.txt" && rmdir "$KEYDIR"
```

## e. Verify both signed bundles (Assistant)

For each `D` in `target/signed/1.0.1` (`1.0.1 stable 2`) and
`target/signed/1.0.1-preview` (`1.0.1 preview 5`):

```sh
"$TOOL" verify-trusted \
  --manifest "$D/sirinvpn-release.json" \
  --signature "$D/sirinvpn-release.sig.json" \
  --trust-policy "$D/sirinvpn-release-trust.json" \
  --trust-signature "$D/sirinvpn-release-trust.sig.json" \
  --artifact-directory "$D"
cmp "$D/sirinvpn-release-trust.json" release/sirinvpn-release-trust.json
(cd "$D" && sha256sum -- * > ../SHA256SUMS && mv ../SHA256SUMS .)
"$BT/apksigner" verify --print-certs "$D/SirinVPN_1.0.1_android.apk"
```

## f. Tag, push and publish both GitHub Releases (Owner, or Assistant on request)

```sh
git tag -a v1.0.1 -m "SirinVPN 1.0.1"
git tag -a preview-v1.0.1 -m "SirinVPN 1.0.1 (preview channel)"
git push origin main v1.0.1 preview-v1.0.1

D=target/signed/1.0.1
gh release create v1.0.1 --repo RamazanBerk20/SirinVPN \
  --verify-tag --latest \
  --title "SirinVPN 1.0.1" \
  --notes-file docs/release-notes-1.0.1.md \
  "$D/SirinVPN_1.0.1_amd64.deb" \
  "$D/SirinVPN_1.0.1_amd64.AppImage" \
  "$D/SirinVPN_1.0.1_android.apk" \
  "$D/SirinVPN_1.0.1_android_x86_64.apk" \
  "$D/sirinvpn-server-x86_64" \
  "$D/sirinvpn-server-aarch64" \
  "$D/sirinvpn-release.json" \
  "$D/sirinvpn-release.sig.json" \
  "$D/sirinvpn-release-trust.json" \
  "$D/sirinvpn-release-trust.sig.json" \
  "$D/sirinvpn-release-notes.json" \
  "$D/SHA256SUMS"

DP=target/signed/1.0.1-preview
gh release create preview-v1.0.1 --repo RamazanBerk20/SirinVPN \
  --verify-tag --prerelease \
  --title "SirinVPN 1.0.1 (Preview channel)" \
  --notes-file docs/release-notes-1.0.1.md \
  "$DP/SirinVPN_1.0.1_amd64.deb" \
  "$DP/SirinVPN_1.0.1_amd64.AppImage" \
  "$DP/SirinVPN_1.0.1_android.apk" \
  "$DP/SirinVPN_1.0.1_android_x86_64.apk" \
  "$DP/sirinvpn-server-x86_64" \
  "$DP/sirinvpn-server-aarch64" \
  "$DP/sirinvpn-release.json" \
  "$DP/sirinvpn-release.sig.json" \
  "$DP/sirinvpn-release-trust.json" \
  "$DP/sirinvpn-release-trust.sig.json" \
  "$DP/sirinvpn-release-notes.json" \
  "$DP/SHA256SUMS"
```

Check: `v1.0.1` is *Latest* (non-prerelease) and `preview-v1.0.1` is the newest
*Pre-release*, each with twelve assets.

## g. AUR checksums and push (Owner, or Assistant on request)

```sh
scripts/update-aur-checksums.sh
git add packaging/aur && git commit -m "Fill AUR checksums for 1.0.1"
git push origin main
for p in sirinvpn sirinvpn-git sirinvpn-bin; do
  work=$(mktemp -d)
  git clone "ssh://aur@aur.archlinux.org/$p.git" "$work/$p"
  cp -L "packaging/aur/$p/PKGBUILD" "packaging/aur/$p/.SRCINFO" \
    "packaging/aur/$p/sirinvpn.install" "$work/$p/"
  (cd "$work/$p" && git add PKGBUILD .SRCINFO sirinvpn.install \
    && git commit -m "Update to 1.0.1" && git push origin master)
  rm -rf -- "$work"
done
```

## h. After publishing (Assistant)

1. Verify `sirinvpn-release-fetch --json --source github --channel stable` finds `1.0.1` sequence `2`, and `--channel preview` finds `1.0.1` sequence `5`.
2. Verify `sha256sum -c SHA256SUMS` and `verify-trusted` on downloaded assets for both releases.
3. Keep the ledger, `SHA256SUMS` and build evidence with the release.
