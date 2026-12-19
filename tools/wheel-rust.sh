#!/bin/sh
# Set up a pinned Rust compiler only inside the disposable Linux wheel container.
set -eu
if test -e /etc/alpine-release; then
    abi=musl
    digest=a397e77f0ad7c5238e11a33ac1b3dfe93afe226fe58eea5193b137046c9e1fce
else
    abi=gnu
    digest=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13
fi
work=$(mktemp -d)
trap 'rm -f "$work/rustup-init"; rmdir "$work"' EXIT
curl --proto '=https' --retry 3 -fsSL "https://static.rust-lang.org/rustup/archive/1.29.4/x86_64-unknown-linux-$abi/rustup-init" -o "$work/rustup-init"
printf '%s  %s\n' "$digest" "$work/rustup-init" | sha256sum -c -
chmod 700 "$work/rustup-init"
"$work/rustup-init" -y --no-modify-path --profile minimal --default-toolchain 1.100.1
