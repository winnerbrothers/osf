#!/usr/bin/env bash
# Build the .NET packages and run every test. Needs the .NET 8 SDK, python3 with cryptography, node; php is optional.
set -eu; cd "$(dirname "$0")"
OUT=${OSF_DOTNET_OUT:-$HOME/osfdotnet}; export PYTHONDONTWRITEBYTECODE=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
command -v dotnet >/dev/null || PATH=$HOME/dotnet:$PATH
DOTNET_ROOT=${DOTNET_ROOT:-$(dirname "$(readlink -f "$(command -v dotnet)")")}; export DOTNET_ROOT
dotnet build PlanetOsf.Tests.csproj -c Release --artifacts-path "$OUT" -v quiet
T=$OUT/bin/PlanetOsf.Tests/release/PlanetOsf.Tests
"$T" & p1=$!
python3 interop.py "$T" & p2=$!
fail=0; wait $p1 || fail=1; wait $p2 || fail=1
[ $fail = 0 ] && echo "ALL PASSED"; exit $fail
