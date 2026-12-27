#!/usr/bin/env bash
# Run every test of every language. Needs python3 with cryptography + pytest, php, node, cargo, cc.
set -u; cd "$(dirname "$0")/.."; R=$PWD; export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$R/rust/target} PYTHONDONTWRITEBYTECODE=1
L=$(mktemp -d); fail=0
( cd rust && cargo test -q -j3 && cargo build -q --release -j3 --example fuzz && cargo rustc -q --lib --release -j3 --crate-type staticlib && cc -Wall -Wextra -Werror -O2 "$R/interop/peer.c" -o "$CARGO_TARGET_DIR/peer-c" "$CARGO_TARGET_DIR/release/libosf_core.a" -lpthread -ldl -lm \
  && cc -Wall -Wextra -Werror -O2 "$R/interop/meet.c" -o "$CARGO_TARGET_DIR/meet-c" "$CARGO_TARGET_DIR/release/libosf_core.a" -lpthread -ldl -lm \
  && cc -Wall -Wextra -Werror -O2 "$R/interop/file.c" -o "$CARGO_TARGET_DIR/file-c" "$CARGO_TARGET_DIR/release/libosf_core.a" -lpthread -ldl -lm \
  && cc -Wall -Wextra -Werror -O2 "$R/interop/store.c" -o "$CARGO_TARGET_DIR/store-c" "$CARGO_TARGET_DIR/release/libosf_core.a" -lpthread -ldl -lm \
  && cc -Wall -Wextra -Werror -O2 "$R/examples/c/meeting.c" -o "$CARGO_TARGET_DIR/meeting-c" "$CARGO_TARGET_DIR/release/libosf_core.a" -lpthread -ldl -lm && "$CARGO_TARGET_DIR/meeting-c" | grep -q 'planets left: 0' \
  && cc -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=undefined "$R/interop/capi.c" -o "$CARGO_TARGET_DIR/capi" "$CARGO_TARGET_DIR/release/libosf_core.a" -lpthread -ldl -lm && "$CARGO_TARGET_DIR/capi" ) >"$L/rust" 2>&1 & p1=$!
( python3 tools/python_readme.py --check && python3 kat/generate_vectors.py --check && cd python && python3 -m pytest -p no:cacheprovider -q tests ) >"$L/python" 2>&1 & p2=$!
php php/tests.php >"$L/php" 2>&1 & p3=$!
node js/test.mjs >"$L/js" 2>&1 & p4=$!
wait $p1 || { fail=1; echo RUST FAILED; }; wait $p2 || { fail=1; echo PYTHON FAILED; }; wait $p3 || { fail=1; echo PHP FAILED; }; wait $p4 || { fail=1; echo JS FAILED; }
OSF_C_PEER=$CARGO_TARGET_DIR/peer-c OSF_C_MEET=$CARGO_TARGET_DIR/meet-c python3 interop/run.py >"$L/interop" 2>&1 || { fail=1; echo INTEROP FAILED; }
{ python3 interop/storage.py && python3 interop/storage.py c "$CARGO_TARGET_DIR/store-c"; } >"$L/storage" 2>&1 || { fail=1; echo STORAGE FAILED; }
{ python3 interop/files.py && python3 interop/files.py c "$CARGO_TARGET_DIR/file-c"; } >"$L/files" 2>&1 || { fail=1; echo FILES FAILED; }
OSF_RUST_FUZZ=$CARGO_TARGET_DIR/release/examples/fuzz python3 interop/fuzz.py >"$L/fuzz" 2>&1 || { fail=1; echo FUZZ FAILED; }
for f in rust python php js interop storage files fuzz; do echo "--- $f"; if [ $fail = 1 ]; then tail -40 "$L/$f"; else grep -v '^$' "$L/$f" | tail -${LINES_EACH:-3}; fi; done
rm -r "$L"; [ $fail = 0 ] && echo "ALL PASSED"; exit $fail
