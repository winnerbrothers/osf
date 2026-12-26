#!/usr/bin/env bash
# Build with plain javac and run all tests. Needs a JDK 17+, python3 with cryptography; node and php are used if present.
# Output goes to $OSF_JAVA_OUT (default ~/osfjava), nothing is written to the repository.
set -eu; cd "$(dirname "$0")"; O=${OSF_JAVA_OUT:-$HOME/osfjava}; export PYTHONDONTWRITEBYTECODE=1
rm -rf "$O/main" "$O/test"; mkdir -p "$O/main" "$O/test"
javac --release 17 -encoding UTF-8 -Xlint:all -d "$O/main" $(find src/main -name '*.java')
javac --release 17 -encoding UTF-8 -Xlint:all -cp "$O/main" -d "$O/test" $(find src/test -name '*.java')
java -cp "$O/main:$O/test" org.winnerbrothers.osf.OsfTest ../kat/vectors.json >"$O/unit.log" 2>&1 & p1=$!
python3 interop.py "$O/main" "$O/test" >"$O/interop.log" 2>&1 & p2=$!
fail=0; wait $p1 || fail=1; wait $p2 || fail=1
cat "$O/unit.log" "$O/interop.log"
[ $fail = 0 ] && echo "ALL PASSED"; exit $fail
