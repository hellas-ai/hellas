set -euo pipefail
script=$1 root=$(mktemp -d)
trap 'chmod -R u+rwX "$root"; rm -rf "$root"' EXIT
A=$(printf 'a%.0s' {1..64}) B=$(printf 'b%.0s' {1..64}) home=$root/home log=$root/log
fail() { echo "FAIL: $1" >&2; cat "$log" >&2; exit 1; }
mp() { printf '%s/.state-generation-%s' "$home" "$1"; }
fresh() { [ -e "$home" ] && { chmod -R u+rwX "$home"; rm -rf "$home"; }; mkdir -p "$home"; }
put() { mkdir -p "$home/chains/$1/validator"; printf '%s\n' "${2:-s}" > "$home/chains/$1/validator/state"; }
run() { st=0; TEST_STATE_KEY=$1 "$script" "$home" "$2" > "$log" 2>&1 || st=$?; }
fresh; put "$A"; put "$B"; run "$A" 0; [ "$st" = 0 ] || fail gen0; run "$A" 1; [ "$st" = 0 ] && [ ! -e "$home/chains/$A/validator" ] && [ -e "$home/chains/$B/validator" ] || fail 0-1
fresh; put "$A"; run "$A" 3; [ "$st" != 0 ] && [ -e "$home/chains/$A/validator" ] || fail missing; run "$B" 3; run "$A" 3; [ "$st" != 0 ] || fail after-B
fresh; run "$A" 2; put "$A" sA; run "$B" 3; put "$B" sB; run "$A" 2; [ "$st" = 0 ] && [ "$(cat "$home/chains/$A/validator/state")" = sA ] || fail ret
fresh; put "$A" sA; echo 3 > "$home/.state-generation"; run "$A" 2; [ "$st" != 0 ] && [ -e "$home/chains/$A/validator" ] || fail B-int; echo 2 > "$(mp "$A")"; run "$A" 2; [ "$st" = 0 ] || fail keep
fresh; put "$A" sA; echo 2 > "$home/.state-generation"; run "$A" 3; [ "$st" != 0 ] || fail leg-mis; echo 0 > "$(mp "$A")"; run "$A" 3; [ "$st" = 0 ] && [ ! -e "$home/chains/$A/validator" ] || fail rst
fresh; put "$A"; printf junk > "$(mp "$A")"; run "$A" 3; [ "$st" != 0 ] || fail bad; run '../bad' 0; [ "$st" != 0 ] || fail key0; echo "state generation: ok"
