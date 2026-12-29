#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -a Cargo.toml Cargo.lock rust-toolchain.toml rust "$work/"
mkdir -p "$work/rust/xsiar-core/src/bin"
cp android/pocket.rs "$work/rust/xsiar-core/src/bin/pocket.rs"
root="$PWD"
cd "$work"
build() { cargo build --locked --release -p xsiar-core --bin pocket "$@"; }
if [[ "${1:-}" == host ]]; then
  build
  python "$root/android/interop.py" "$work/target/release/pocket"
  exit
fi
ndk="$ANDROID_HOME/ndk/28.2.13676358/toolchains/llvm/prebuilt/linux-x86_64/bin"
export RUSTFLAGS='-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,relro,-z,now -C strip=symbols'
export RUSTFLAGS="$RUSTFLAGS --remap-path-prefix=$work=/xsiar --remap-path-prefix=$HOME/.cargo=/cargo"
for arch in aarch64 x86_64; do
  triple="$arch-linux-android"
  abi=arm64-v8a
  if [[ "$arch" == x86_64 ]]; then abi=x86_64; fi
  export "CARGO_TARGET_${arch^^}_LINUX_ANDROID_LINKER=$ndk/${triple}29-clang"
  echo "Building $triple"
  rustup target add "$triple"
  build --target "$triple"
  dest="$root/android/build/lib/$abi"
  mkdir -p "$dest"
  cp "target/$triple/release/pocket" "$dest/libpocket.so"
  "$ndk/llvm-readelf" -lW "$dest/libpocket.so" | grep LOAD
done
