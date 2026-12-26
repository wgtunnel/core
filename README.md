<div align="center">

<img src="assets/logo.svg" alt="WG Tunnel logo" width="96" height="96" />

# WG Tunnel Core

**The shared backend behind [WG Tunnel Android](https://github.com/wgtunnel/android) and [WG Tunnel Desktop](https://github.com/wgtunnel/desktop).**

WireGuard and AmneziaWG config parsing, tunnel orchestration and recovery, DNS bootstrap and native JNI, published as Kotlin Multiplatform libraries.

[![Maven Central](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Frepo1.maven.org%2Fmaven2%2Fcom%2Fwgtunnel%2Fbackend%2Fmaven-metadata.xml&query=%2F%2Frelease&label=Maven%20Central&style=for-the-badge&labelColor=555&color=79C0FF&logo=apachemaven&logoColor=white)](https://central.sonatype.com/search?q=g:com.wgtunnel)
[![License](https://img.shields.io/github/license/wgtunnel/core?style=for-the-badge&labelColor=555&color=F2C94C)](LICENSE)

[Website](https://wgtunnel.com) · [Docs](https://wgtunnel.com/docs/getting-started/) · [Telegram](https://t.me/wgtunnel) · [Matrix](https://matrix.to/#/#wg-tunnel-space:matrix.org) · [Sponsor](https://github.com/sponsors/zaneschepke)

<!-- TOP-SPONSORS-START -->
**Sponsored by**

<a href="https://getblancvpn.com"><img src="https://raw.githubusercontent.com/wgtunnel/sponsors/master/output/top/blancvpn.svg" alt="BlancVPN" height="64" /></a>
<!-- TOP-SPONSORS-END -->

</div>

## Modules

| Artifact | Description |
| --- | --- |
| `com.wgtunnel:parser` | WireGuard / AmneziaWG conf parser (JVM) |
| `com.wgtunnel:backup` | App backup archive format and encryption (JVM) |
| `com.wgtunnel:backend` | Kotlin Multiplatform tunnel backend (pulls the Android or JVM variant) |
| `com.wgtunnel:backend-android` | Android variant of the backend |
| `com.wgtunnel:backend-jvm` | JVM / desktop variant of the backend |
| `com.wgtunnel:backend-android-jni` | AmneziaWG userspace + JNI |
| `com.wgtunnel:hevtunnel` | hev-socks5-tunnel JNI for lockdown / kill switch |

## Requirements

Install these before a source build.

- JDK 21
- Git
- `make`
- Android SDK
- Android NDK
- C toolchain (Xcode Command Line Tools on macOS, GCC/Clang on Linux, MSVC or MinGW on Windows)
- On Linux and macOS, `flock`

Go toolchain is downloaded and patched.

## Build

From the repo root:

```bash
./gradlew build
```

This builds the desktop native library for your platform only. On Linux x64, set `ALL_PLATFORMS=1`
to also cross-compile the Linux arm64 and Windows libraries, as CI does. That needs
`aarch64-linux-gnu-gcc` and MinGW-w64 (`x86_64-w64-mingw32-gcc`).

Format Kotlin:

```bash
./gradlew format
```

## Using the libraries

```kotlin
repositories {
    mavenCentral()
}

dependencies {
    implementation("com.wgtunnel:parser:<version>")
    implementation("com.wgtunnel:backup:<version>")
    implementation("com.wgtunnel:backend:<version>")
    // Android
    implementation("com.wgtunnel:backend-android-jni:<version>")
    implementation("com.wgtunnel:hevtunnel:<version>")
}
```

Replace `<version>` with the latest Maven Central version.

## Sponsors

WG Tunnel would not be possible without the sponsors that keep it going. Thank you so much to everyone below, and to everyone who supports the project privately. ❤️

If WG Tunnel is useful to you, please consider [sponsoring the project](https://github.com/sponsors/zaneschepke).

<!-- SPONSORS-START -->
<p align="center">
  <b>Top Sponsors</b>
  <br />
  <br />
  <a href="https://getblancvpn.com"><img src="https://raw.githubusercontent.com/wgtunnel/sponsors/master/output/top/blancvpn.svg" alt="BlancVPN" height="64" /></a>
</p>

<p align="center">
  <b>Backers</b>
  <br />
  <br />
  <a href="https://liberapay.com/~1937554"><img src="https://seccdn.libravatar.org/avatar/794c23cf2741c7fe1d952b1c8698f8d4?s=160&amp;d=404&amp;=1" alt="Liberapay patron" title="Liberapay patron" width="40" height="40" /></a>
</p>
<!-- SPONSORS-END -->

## License

MIT. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for third-party components (AmneziaWG, hev-socks5-tunnel, Tailscale-derived desktop firewall/router).

## Trademarks

"WG Tunnel" and the WG Tunnel logo are trademarks of Zane Schepke and aren't covered by
the MIT License. Forks must use their own name, icon and app id. See [TRADEMARKS.md](TRADEMARKS.md).
