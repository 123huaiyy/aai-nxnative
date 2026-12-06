#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/build_ios"
APP="$BUILD/Payload/MewgenicsRecomp.app"
DIST="$ROOT/dist"
rm -rf "$BUILD" "$DIST"
mkdir -p "$APP" "$DIST" "$BUILD/obj"

echo "=== 1. Host AddressSanitizer C11 Verification (Recomp + No-JIT x86_64 Interp + MewAutoFix) ==="
clang -std=c11 -O2 -Wall -Wextra -fsanitize=address -DMEW_SELFTEST_MAIN \
  -I"$ROOT/runtime/include" -I"$ROOT/runtime/generated" \
  "$ROOT/runtime/src/mew_guest_mem.c" \
  "$ROOT/runtime/src/mew_x64_interp.c" \
  "$ROOT/runtime/src/mew_hook_bridge.c" \
  "$ROOT/runtime/src/mew_autofix.c" \
  "$ROOT/runtime/src/mew_recomp_selftest.c" \
  "$ROOT/runtime/generated/mew_vtable_table.c" \
  "$ROOT/runtime/generated/mew_fh4_table.c" \
  "$ROOT/runtime/generated/mew_recomp_core.c" \
  -o "$BUILD/mew_recomp_selftest_asan"
ASAN_OPTIONS=detect_leaks=0 "$BUILD/mew_recomp_selftest_asan"

echo "=== 2. Compile C11 Static Recomp + MewAutoFix Library for iOS ARM64 (Zero JIT) ==="
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
IOS_CFLAGS=(-target arm64-apple-ios16.0 -isysroot "$SDK" -std=c11 -O2 -Wall -Wextra -I"$ROOT/runtime/include" -I"$ROOT/runtime/generated")

C_SRCS=(
  "$ROOT/runtime/src/mew_guest_mem.c"
  "$ROOT/runtime/src/mew_x64_interp.c"
  "$ROOT/runtime/src/mew_hook_bridge.c"
  "$ROOT/runtime/src/mew_autofix.c"
  "$ROOT/runtime/src/mew_recomp_selftest.c"
  "$ROOT/runtime/generated/mew_vtable_table.c"
  "$ROOT/runtime/generated/mew_fh4_table.c"
  "$ROOT/runtime/generated/mew_recomp_core.c"
)
OBJS=()
for src in "${C_SRCS[@]}"; do
  base="$(basename "$src" .c)"
  obj="$BUILD/obj/${base}.o"
  xcrun --sdk iphoneos clang "${IOS_CFLAGS[@]}" -c "$src" -o "$obj"
  OBJS+=("$obj")
done
xcrun --sdk iphoneos libtool -static -o "$BUILD/libmewrecomp.a" "${OBJS[@]}"

echo "=== 3. Compile Assets (AppIcon + MewgenicsLauncherArt) ==="
xcrun actool "$ROOT/ios/MewgenicsRecompApp/Assets.xcassets" \
  --compile "$APP" \
  --platform iphoneos \
  --minimum-deployment-target 16.0 \
  --app-icon AppIcon \
  --output-partial-info-plist "$BUILD/assetcatalog_generated_info.plist"

echo "=== 4. Compile SwiftUI iOS ARM64 Binary Linked with libmewrecomp.a ==="
xcrun --sdk iphoneos swiftc \
  -target arm64-apple-ios16.0 \
  -sdk "$SDK" \
  -O \
  -parse-as-library \
  -import-objc-header "$ROOT/ios/MewgenicsRecompApp/MewRecompBridging.h" \
  -I"$ROOT/runtime/include" -I"$ROOT/runtime/generated" \
  "$ROOT/ios/MewgenicsRecompApp/MewgenicsRecompApp.swift" \
  "$BUILD/libmewrecomp.a" \
  -framework SwiftUI -framework UIKit -framework Foundation \
  -o "$APP/MewgenicsRecomp"

echo "=== 5. Merge Info.plist & Package Unsigned IPA ==="
cp "$ROOT/ios/MewgenicsRecompApp/Info.plist" "$APP/Info.plist"
python3 - "$APP/Info.plist" "$BUILD/assetcatalog_generated_info.plist" << 'PY'
import plistlib, sys
main_p, gen_p = sys.argv[1], sys.argv[2]
with open(main_p, "rb") as f: d = plistlib.load(f)
with open(gen_p, "rb") as f: g = plistlib.load(f)
d.update(g)
with open(main_p, "wb") as f: plistlib.dump(d, f, fmt=plistlib.FMT_BINARY)
PY
printf 'APPL????' > "$APP/PkgInfo"
plutil -lint "$APP/Info.plist"
file "$APP/MewgenicsRecomp"

(cd "$BUILD" && zip -qr "$DIST/Mewgenics-iOS-Recomp-unsigned.ipa" Payload)
unzip -tq "$DIST/Mewgenics-iOS-Recomp-unsigned.ipa"
ls -lh "$DIST/Mewgenics-iOS-Recomp-unsigned.ipa"
