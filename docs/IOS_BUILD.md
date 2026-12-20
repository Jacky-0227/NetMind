# Building & Installing the NetMind iOS App

NetMind's iOS client (`ios/`) is a **zero-external-dependency native UIKit app** written in pure Objective-C (`NetMind.m`, `Gateway.m`, `Lang.m`). It supports **iOS 16+**, **English & Simplified Chinese** (auto-follows iOS language + live in-app switcher), and compiles to a tiny **~240 KB IPA**.

## Option 1: Sideload Prebuilt Unsigned IPA (Fastest)

1. Download `NetMind-1.0.0-unsigned.ipa` from GitHub Releases.
2. Sign & install using any standard method:
   - **AltStore / SideStore** (free Apple ID, auto-refresh over Wi-Fi)
   - **Sideloadly** (Windows / macOS)
   - **TrollStore** (on supported iOS versions, permanent install)
3. On your OpenWrt router, run:
   ```sh
   /usr/share/netmind/pair-mobile.sh
   ```
4. Open **NetMind** on iPhone → tap **Pair Gateway** → paste the `netmind://...` pairing URI.

## Option 2: Build on macOS with Xcode / Command Line Tools

```bash
# Requires Xcode + iPhoneOS SDK installed
python3 ios/build.py \
  --llvm "$(xcode-select -p)/Toolchains/XcodeDefault.xctoolchain/usr/bin" \
  --sdk "$(xcrun --sdk iphoneos --show-sdk-path)" \
  --out dist/NetMind-1.0.0-unsigned.ipa
```

You can also create an empty Xcode iOS App project (Objective-C, Storyboard/SceneDelegate) and drop in `ios/NetMind.m`, `ios/Gateway.h`, `ios/Gateway.m`, `ios/Lang.h`, `ios/Lang.m` to sign and run directly on your iPhone from Xcode.

## Option 3: Automated Build via GitHub Actions

Tagging a release (`git tag v1.0.0 && git push --tags`) triggers `.github/workflows/release.yml`, which automatically builds and attaches `NetMind-<ver>-unsigned.ipa` on a `macos-latest` runner alongside OpenWrt `.ipk` (24.10) and universal `.tar.gz` (24.10 / 25.12 `apk`) packages.
