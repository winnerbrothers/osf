# Installation

`Meeting` and `StoragePlanet` are in the `main` branch and not yet in the published package 0.3.2. To use them, take the lines marked
*main*. Both have the version number 0.3.2, so `pip` replaces an installed package only with `--force-reinstall`.

## Python 3.9+

```bash
pip install planet-osf             # import name: osf
pip install --force-reinstall "git+https://github.com/winnerbrothers/osf#subdirectory=python"      # main
pip install "planet-osf[hsm]"      # adds PKCS#11 hardware keys
```

The only dependency is [`cryptography`](https://cryptography.io). The post-quantum link suite is used when the installed
`cryptography` offers ML-KEM.

## PHP 8.1+

One file; needs the `openssl` extension, and `sodium` for device links. Both ship with most PHP installations.

```bash
curl -O https://raw.githubusercontent.com/winnerbrothers/osf/v0.3.2/php/osf.php
curl -O https://raw.githubusercontent.com/winnerbrothers/osf/main/php/osf.php      # main
```

Or with Composer, straight from GitHub (the package is not on Packagist):

```bash
composer config repositories.osf vcs https://github.com/winnerbrothers/osf
composer require winnerbrothers/osf:^0.3.2
composer require winnerbrothers/osf:dev-main      # main
```

## JavaScript

One file for browsers (https or localhost), Node.js 20+, Deno and Bun.

```bash
npm install github:winnerbrothers/osf#v0.3.2      # import * as osf from 'planet-osf'
npm install github:winnerbrothers/osf             # main
```

In a page, copy `js/osf.js` to your own server and import it from there. Loading security code from someone else's server
means trusting that server.

## Java 17+

No dependencies. Not on Maven Central; build it once from source:

```bash
git clone -b v0.3.2 https://github.com/winnerbrothers/osf && cd osf/java && mvn install
```

For *main*, leave out `-b v0.3.2`, here and for .NET.

Then depend on `org.winnerbrothers:planet-osf:0.3.2`. Kotlin and Scala use the same jar. Usage: [java/README.md](../java/README.md).

## C# and .NET 8+

Not on nuget.org; reference the projects:

```bash
git clone -b v0.3.2 https://github.com/winnerbrothers/osf
dotnet add reference osf/dotnet/PlanetOsf/PlanetOsf.csproj
```

`PlanetOsf` has no dependencies; `PlanetOsf.Link` (device links; on *main* also meetings and storage planets) uses BouncyCastle for X25519. Usage: [dotnet/README.md](../dotnet/README.md).

## Go 1.24+

```bash
go get github.com/winnerbrothers/osf/go@main      # main
go get github.com/winnerbrothers/osf/go@v0.3.2    # import osf "github.com/winnerbrothers/osf/go"
```

Standard library only. Usage: [go/README.md](../go/README.md).

## Rust

```toml
[dependencies]
osf-core = { git = "https://github.com/winnerbrothers/osf", branch = "main" }     # main, with Meeting
# osf-core = { git = "https://github.com/winnerbrothers/osf", tag = "v0.3.2" }      # the published version
```

Without the default `std` feature the crate is `no_std` + `alloc`; you supply the clock and the random generator.
CI compiles it for `thumbv7em-none-eabihf` (Cortex-M4F). It has not been run on a physical microcontroller.

## C and C++

```bash
git clone https://github.com/winnerbrothers/osf && cd osf/rust      # main; published version: git clone -b v0.3.2 ...
cargo rustc --lib --release --crate-type staticlib,cdylib     # target/release/libosf_core.a and .so / .dll
cc ../examples/c/hello.c target/release/libosf_core.a -lpthread -ldl -lm -o hello && ./hello
cc ../examples/c/meeting.c target/release/libosf_core.a -lpthread -ldl -lm -o meeting && ./meeting      # main
```

Header: `rust/include/osf.h`.
