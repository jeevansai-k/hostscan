#!/bin/sh
# Compares our RPM and Alpine version ordering with the real programs, using
# generated pairs and official images. Needs Docker.
set -eu
cd "$(dirname "$0")/.."
count=${1:-10000}

compare() { cargo run --quiet --locked -p hs-vercmp --example compare -- "$@"; }

check() { # NAME SCHEME IMAGE SCRIPT
    dir=$(mktemp -d)
    compare generate "$2" "$count" > "$dir/pairs"
    compare order "$2" < "$dir/pairs" > "$dir/ours"
    printf '%s\n' "$4" > "$dir/script"
    chmod -R a+rX "$dir"
    docker run --rm --network none -v "$dir:/t:ro" "$3" sh /t/script > "$dir/theirs"
    paste -d' ' "$dir/pairs" "$dir/ours" "$dir/theirs" | awk '$3 != $4' > "$dir/different"
    ordered=$(grep -cv '!' "$dir/ours")
    if [ -s "$dir/different" ] || [ "$(wc -l < "$dir/theirs")" -ne "$count" ]; then
        echo "FAIL: $1: $(wc -l < "$dir/different") of $count differ. Versions, ours, theirs:" >&2
        head -20 "$dir/different" >&2
        exit 1
    fi
    echo "ok: $1 agrees on $count pairs, $ordered of them valid"
    rm -r "$dir"
}

# shellcheck disable=SC2016
rpm_script='rpm --eval "%{lua:
  for line in io.lines(\"/t/pairs\") do
    local a, b = line:match(\"(%S+) (%S+)\")
    local ok, order = pcall(rpm.vercmp, a, b)
    if not ok or not order then print(\"!\\n\") elseif order < 0 then print(\"<\\n\") elseif order == 0 then print(\"=\\n\") else print(\">\\n\") end
  end}" | grep .'
# shellcheck disable=SC2016
apk_script='while read -r a b; do
  if apk version --check --quiet "$a" "$b" | grep -q .; then echo "!"; else apk version -t "$a" "$b"; fi
done < /t/pairs'

check "rpm (Rocky Linux 9)" rpm "${RPM_IMAGE:-rockylinux/rockylinux:9}" "$rpm_script" & rpm=$!
check "apk (Alpine 3.19)" apk "${APK_IMAGE:-alpine:3.19}" "$apk_script" & apk2=$!
check "apk (Alpine 3.23)" apk "${APK3_IMAGE:-alpine:3.23}" "$apk_script" & apk3=$!
failed=0
for job in $rpm $apk2 $apk3; do wait "$job" || failed=1; done
exit $failed
