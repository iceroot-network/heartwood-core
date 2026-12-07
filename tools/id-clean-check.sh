#!/bin/sh
# id-clean-check.sh <tree-root> [allowlist-file] [crates]: checks that removed classical names
# do not appear in Rust sources and banned classical-signature crates do not appear in Cargo.lock.
# The allowlist holds one file path per line (comments with #) for intentional refusal/wire entries.
# It matches whole files (case-insensitive substring, so compound identifiers count).
# Exit 0 when clean, 1 when not.
# ring is not looked for in Cargo.lock by name: rustls-webpki's optional `alloc` feature lists `ring?/alloc`,
# so the lock records ring without it being built. The resolved dependency graph is the test (cargo tree -i ring),
# and deny.toml still bans it.
root=${1:-.}; allow=${2:-}; crates=${3:-all}
cd "$root" || exit 2
names='bip340|legacy_schnorr|legendre|base58|ripemd|from_passphrase|Secp256k1Bip340|secp256k1|k256|session_proof|attestation_session|pubKeyHash|nethash|vendorField|\bwif\b|activeDelegates|delegates\.json|delegateUpdate|bip39|mnemonic|delegate'
if [ "$crates" = all ]; then dirs="packages tools fuzz"; else dirs=$(echo "$crates" | tr ',' '\n' | sed 's#^#packages/#'); fi
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
grep -rniE --include='*.rs' --include='*.toml' "$names" $dirs 2>/dev/null | grep -v '^tools/idref/' | grep -vE '^[^:]*/target/' > "$tmp"
bad=0
cut -d: -f1 "$tmp" | sort -u | while read -r f; do
  if [ -n "$allow" ] && grep -qxF "$f" "$allow"; then continue; fi
  # an entry ending in a slash allows every file under that directory (the attack tool, excluded until its port)
  if [ -n "$allow" ] && awk -v f="$f" '/^#/ || !/\/$/ {next} index(f, $0) == 1 {found=1} END {exit !found}' "$allow"; then continue; fi
  echo "id-clean-check: $f names a removed word ($(grep -c "^$f:" "$tmp") lines)"
done > "$tmp.out"
if [ -s "$tmp.out" ]; then cat "$tmp.out"; rm -f "$tmp.out"; exit 1; fi
rm -f "$tmp.out"
if grep -E '^name = "(secp256k1|secp256k1-sys|k256|ecdsa|rsa|ed25519|ed25519-dalek|curve25519-dalek|p256|p384|p521|bs58|ripemd|bip39)"$' Cargo.lock fuzz/Cargo.lock 2>/dev/null; then echo "id-clean-check: a banned classical-signature crate is in a Cargo.lock"; exit 1; fi
if [ "$crates" = all ]; then
  if cargo tree --offline --workspace --all-features --target all -e normal,build,dev -i ring 2>/dev/null | grep -q '^ring v'; then echo "id-clean-check: ring is in the resolved dependency graph"; exit 1; fi
  if cargo tree --offline --manifest-path fuzz/Cargo.toml --all-features --target all -e normal,build,dev -i ring 2>/dev/null | grep -q '^ring v'; then echo "id-clean-check: ring is in the resolved dependency graph of fuzz/"; exit 1; fi
fi
echo "id-clean-check: no removed name outside the allowlist; no banned crate in a Cargo.lock"
[ "$crates" = all ] && echo "id-clean-check: ring is not in the resolved dependency graph"
exit 0
