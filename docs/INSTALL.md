# Installation

The current version is 0.3.3. `Meeting` and `StoragePlanet` are in 0.3.3 and later. Users of 0.3.2 should update; see
[CHANGELOG.md](../CHANGELOG.md).

## Python 3.9+

```bash
pip install --upgrade planet-osf   # import name: osf
pip install "planet-osf[hsm]"      # adds PKCS#11 hardware keys
```

The only dependency is [`cryptography`](https://cryptography.io). The post-quantum link suite is used when the installed
`cryptography` offers ML-KEM.

## PHP 8.1+

One file; needs the `openssl` extension, and `sodium` for device links. Both ship with most PHP installations.

```bash
curl -O https://raw.githubusercontent.com/winnerbrothers/osf/v0.3.3/php/osf.php
```

Or with Composer, straight from GitHub (the package is not on Packagist):

```bash
composer config repositories.osf vcs https://github.com/winnerbrothers/osf
composer require winnerbrothers/osf:^0.3.3
```

## JavaScript

One file for browsers (https or localhost), Node.js 20+, Deno and Bun.

```bash
npm install github:winnerbrothers/osf#v0.3.3      # import * as osf from 'planet-osf'
```

In a page, copy `js/osf.js` to your own server and import it from there. Loading security code from someone else's server
means trusting that server.

## Java 17+

No dependencies. Not on Maven Central; build it once from source:

```bash
git clone -b v0.3.3 https://github.com/winnerbrothers/osf && cd osf/java && mvn install
```

Then depend on `org.winnerbrothers:planet-osf:0.3.3`. Kotlin and Scala use the same jar. Usage: [java/README.md](../java/README.md).

## C# and .NET 8+

Not on nuget.org; reference the projects:

```bash
git clone -b v0.3.3 https://github.com/winnerbrothers/osf
dotnet add reference osf/dotnet/PlanetOsf/PlanetOsf.csproj
dotnet add reference osf/dotnet/PlanetOsf.Link/PlanetOsf.Link.csproj      # Meeting, StoragePlanet, Link
```

`PlanetOsf` has no dependencies; `PlanetOsf.Link` (meetings, storage planets, device links) uses BouncyCastle for X25519. Usage: [dotnet/README.md](../dotnet/README.md).

## Go 1.24+

```bash
go get github.com/winnerbrothers/osf/go@v0.3.3    # import osf "github.com/winnerbrothers/osf/go"
```

Standard library only. Usage: [go/README.md](../go/README.md).

## Rust

```toml
[dependencies]
osf-core = { git = "https://github.com/winnerbrothers/osf", tag = "v0.3.3" }
```

Without the default `std` feature the crate is `no_std` + `alloc`; you supply the clock and the random generator.
CI compiles it for `thumbv7em-none-eabihf` (Cortex-M4F). It has not been run on a physical microcontroller.

## C and C++

```bash
git clone -b v0.3.3 https://github.com/winnerbrothers/osf && cd osf/rust
cargo rustc --lib --release --crate-type staticlib,cdylib     # target/release/libosf_core.a and .so / .dll
cc ../examples/c/hello.c target/release/libosf_core.a -lpthread -ldl -lm -o hello && ./hello
cc ../examples/c/meeting.c target/release/libosf_core.a -lpthread -ldl -lm -o meeting && ./meeting
```

Header: `rust/include/osf.h`.
