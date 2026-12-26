#!/usr/bin/env bash
# Check the models with ProVerif and compare the verdicts with the expected ones. A few minutes on four cores.
# PROVERIF=/path/to/proverif ./run.sh          without it, `proverif` is taken from PATH. Made with ProVerif 2.05.
set -u; cd "$(dirname "$0")"; P=${PROVERIF:-proverif}; O=$(mktemp -d); jobs=()
check() {                                      # file, expected verdicts in order, library, name of the variant
  local t=$SECONDS got n=$1${4:+ ($4)}; "$P" ${3:+-lib "$3"} "$1.pv" >"$O/$n" 2>&1
  got=$(grep '^RESULT' "$O/$n" | grep -v '^RESULT (' | sed -E 's/.* is (true|false)\.$/\1/; s/.*cannot be proved.*/unknown/' | xargs)
  if [ "$got" = "$2" ]; then echo "ok    $n: $got ($((SECONDS - t)) s)"; else echo "FAIL  $n: '$got', expected '$2'"; tail -5 "$O/$n"; return 1; fi
}
check login "false true true" & jobs+=($!)
check tag-only "true false false" & jobs+=($!)
check tag-challenge "true true false" & jobs+=($!)
# Variants of the model. A line that is not found any more stops the script, so that no variant can be the original by mistake.
variant() {                                    # name, then pairs: text to find, text to put in its place
  local n=$1 s; s=$(cat meeting.pvl); shift
  while [ $# -gt 0 ]; do [[ "$s" == *"$1"* ]] || { echo "FAIL  variant $n: '$1' not found"; exit 1; }; s=${s/"$1"/"$2"}; shift 2; done
  printf '%s\n' "$s" >"$O/$n.pvl"
}
A_RANDOM=("new na: bitstring; new y: bitstring;" "let na = n2 in let y = n3 in"); B_RANDOM=("new nb: bitstring; new x: bitstring;" "let nb = n4 in let x = n5 in")
A_PLANET=("new sa: bitstring;" "let sa = n4 in"); B_PLANET=("new sb: bitstring;" "let sb = n6 in")
variant planets-only "${A_RANDOM[@]}" "${B_RANDOM[@]}"                                   # the two planets are the only new values
variant no-prediction "${A_RANDOM[@]}" "${B_RANDOM[@]}" "if p = predict(T1, t2) then" "" "if p = predict(T2, t3) then" ""   # as before, predictions not compared
variant nothing-new "${A_RANDOM[@]}" "${B_RANDOM[@]}" "${A_PLANET[@]}" "${B_PLANET[@]}"
variant no-exchange "exp(pa, x)) in" "g) in" "exp(pb, y)) in" "g) in"                    # no one-time key exchange
for v in "planets-only act true" "planets-only result true" "no-prediction act true" "nothing-new act false" "nothing-new result false" "no-exchange act true" "no-exchange secrecy false\ false"; do
  eval "set -- $v"; ( check "meeting-$2" "$3" "$O/$1.pvl" "$1" ) & jobs+=($!)
done
wait "${jobs[@]}"                              # the short ones first

check meeting-runs "false false" meeting.pvl & jobs+=($!)
check meeting-act "true" meeting.pvl & jobs+=($!)
check meeting-result "true" meeting.pvl & jobs+=($!)
check meeting-secrecy "true true" meeting.pvl & jobs+=($!)
check meeting-separate "true" meeting.pvl & jobs+=($!)
fail=0; for p in "${jobs[@]}"; do wait "$p" || fail=1; done; rm -r "$O"; [ $fail = 0 ] && echo "ALL AS EXPECTED"; exit $fail
