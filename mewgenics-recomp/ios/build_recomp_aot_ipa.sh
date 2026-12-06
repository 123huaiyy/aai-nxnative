#!/bin/bash
#
# Mewgenics iOS 16+ TRUE NATIVE ARM64 Static Recompilation (AOT) IPA Builder
# ZERO JIT — compiles Mewgenics.exe's ~57,174 functions directly into native
# Apple Silicon ARM64 machine code (Mach-O) linked inside MewgenicsRecomp.app!
#
# Copyright / Clean-Room Notice:
#   Run this script locally on macOS (Xcode CLT) or in your own PRIVATE CI repo,
#   pointing MEW_EXE at your legally owned Mewgenics.exe. Never commit generated
#   aot_gen/*.c files or the compiled AOT IPA to any public repository.
#
# Usage:
#   ./ios/build_recomp_aot_ipa.sh /path/to/Mewgenics.exe
#
set -euo pipefail

MEW_EXE="${1:-${MEW_EXE:-}}"
if [[ -z "$MEW_EXE" || ! -f "$MEW_EXE" ]]; then
  echo "Usage: $0 /path/to/Mewgenics.exe" >&2
  echo "   or: MEW_EXE=/path/to/Mewgenics.exe $0" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/build_ios_aot"
AOT_GEN="$BUILD/aot_gen"
OBJ="$BUILD/obj"
AOT_OBJ="$BUILD/aot_obj"
APP="$BUILD/Payload/MewgenicsRecomp.app"
DIST="$ROOT/dist"
NCPU="$(sysctl -n hw.ncpu 2>/dev/null || echo 8)"
SHARDS="${SHARDS:-64}"

rm -rf "$BUILD" "$DIST/Mewgenics-iOS-Recomp-NativeAOT-unsigned.ipa"
mkdir -p "$AOT_GEN" "$OBJ" "$AOT_OBJ" "$APP" "$DIST"

echo "=== 1. Build Native Host Offline AOT Static Recompiler (mew_aot_recomp) + ASan Selftest ==="
clang -std=c11 -O2 -Wall -Wextra \
  -I"$ROOT/runtime/include" -I"$ROOT/runtime/src" \
  "$ROOT/recomp_tool/mew_aot_recomp.c" \
  "$ROOT/runtime/src/mew_x64_decode.c" \
  -o "$BUILD/mew_aot_recomp"

clang -std=c11 -D_DARWIN_C_SOURCE -O2 -Wall -Wextra -fsanitize=address -DMEW_SELFTEST_MAIN \
  -I"$ROOT/runtime/include" -I"$ROOT/runtime/generated" -I"$ROOT/runtime/src" \
  "$ROOT/runtime/src/mew_guest_mem.c" \
  "$ROOT/runtime/src/mew_x64_interp.c" \
  "$ROOT/runtime/src/mew_hook_bridge.c" \
  "$ROOT/runtime/src/mew_autofix.c" \
  "$ROOT/runtime/src/mew_recomp_selftest.c" \
  "$ROOT/runtime/src/mew_vm_mem.c" \
  "$ROOT/runtime/src/mew_x64_decode.c" \
  "$ROOT/runtime/src/mew_x64_exec.c" \
  "$ROOT/runtime/src/mew_win32_hle.c" \
  "$ROOT/runtime/src/mew_sdl_gl_hle.c" \
  "$ROOT/runtime/generated/mew_vtable_table.c" \
  "$ROOT/runtime/generated/mew_fh4_table.c" \
  "$ROOT/runtime/generated/mew_recomp_core.c" \
  -lpthread -lm \
  -o "$BUILD/mew_recomp_selftest_asan"
ASAN_OPTIONS=detect_leaks=0 "$BUILD/mew_recomp_selftest_asan"

echo "=== 2. Lift Mewgenics.exe into $SHARDS Pure-C11 AOT Shards (with Switch Jump Tables) ==="
"$BUILD/mew_aot_recomp" --exe "$MEW_EXE" --out "$AOT_GEN" --shards "$SHARDS" --max-fn-sz 65536

echo "=== 3. Parallel-Compile All $SHARDS AOT Shards + Dispatch to Native iOS ARM64 (-Os, $NCPU cores) ==="
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
export SDK ROOT AOT_GEN AOT_OBJ

find "$AOT_GEN" -maxdepth 1 -name 'aot_*.c' | sort | xargs -P "$NCPU" -I{} bash -c '
  set -e
  src="$1"
  base="$(basename "$src" .c)"
  xcrun --sdk iphoneos clang -target arm64-apple-ios16.0 -isysroot "$SDK" \
    -std=c11 -D_DARWIN_C_SOURCE -Os -w \
    -I"$ROOT/runtime/include" -I"$ROOT/runtime/src" -I"$AOT_GEN" \
    -c "$src" -o "$AOT_OBJ/${base}.o"
  echo "[aot-arm64] compiled ${base}.o"
' _ {}

echo "=== 4. Archive Native ARM64 AOT Static Library (libmew_aot_arm64.a) ==="
find "$AOT_OBJ" -name '*.o' | sort > "$BUILD/aot_objs.filelist"
xcrun --sdk iphoneos libtool -static -filelist "$BUILD/aot_objs.filelist" -o "$BUILD/libmew_aot_arm64.a"
ls -lh "$BUILD/libmew_aot_arm64.a"

echo "=== 5. Compile Runtime + MewAutoFix + ObjC GLES3 Host (-DMEW_WITH_AOT_LIB) ==="
IOS_CFLAGS=(-target arm64-apple-ios16.0 -isysroot "$SDK" -std=c11 -D_DARWIN_C_SOURCE -O2 -Wall -Wextra -I"$ROOT/runtime/include" -I"$ROOT/runtime/generated" -I"$ROOT/runtime/src")

C_SRCS=(
  "$ROOT/runtime/src/mew_guest_mem.c"
  "$ROOT/runtime/src/mew_x64_interp.c"
  "$ROOT/runtime/src/mew_hook_bridge.c"
  "$ROOT/runtime/src/mew_autofix.c"
  "$ROOT/runtime/src/mew_recomp_selftest.c"
  "$ROOT/runtime/src/mew_vm_mem.c"
  "$ROOT/runtime/src/mew_x64_decode.c"
  "$ROOT/runtime/src/mew_x64_exec.c"
  "$ROOT/runtime/src/mew_win32_hle.c"
  "$ROOT/runtime/src/mew_sdl_gl_hle.c"
  "$ROOT/runtime/generated/mew_vtable_table.c"
  "$ROOT/runtime/generated/mew_fh4_table.c"
  "$ROOT/runtime/generated/mew_recomp_core.c"
)
OBJS=()
for src in "${C_SRCS[@]}"; do
  base="$(basename "$src" .c)"
  obj="$OBJ/${base}.o"
  xcrun --sdk iphoneos clang "${IOS_CFLAGS[@]}" -c "$src" -o "$obj"
  OBJS+=("$obj")
done

xcrun --sdk iphoneos clang -target arm64-apple-ios16.0 -isysroot "$SDK" \
  -fobjc-arc -O2 -Wall -Wextra -DMEW_WITH_AOT_LIB \
  -I"$ROOT/runtime/include" -I"$ROOT/ios/MewgenicsRecompApp" \
  -c "$ROOT/ios/MewgenicsRecompApp/MewGLHost.m" \
  -o "$OBJ/MewGLHost.o"
OBJS+=("$OBJ/MewGLHost.o")

xcrun --sdk iphoneos libtool -static -o "$BUILD/libmewrecomp.a" "${OBJS[@]}"

echo "=== 6. Compile Assets & Link Native ARM64 Mach-O Binary (ZERO JIT!) ==="
xcrun actool "$ROOT/ios/MewgenicsRecompApp/Assets.xcassets" \
  --compile "$APP" \
  --platform iphoneos \
  --minimum-deployment-target 16.0 \
  --app-icon AppIcon \
  --output-partial-info-plist "$BUILD/assetcatalog_generated_info.plist"

xcrun --sdk iphoneos swiftc \
  -target arm64-apple-ios16.0 \
  -sdk "$SDK" \
  -O \
  -parse-as-library \
  -import-objc-header "$ROOT/ios/MewgenicsRecompApp/MewRecompBridging.h" \
  -I"$ROOT/runtime/include" -I"$ROOT/runtime/generated" -I"$ROOT/ios/MewgenicsRecompApp" \
  "$ROOT/ios/MewgenicsRecompApp/MewgenicsRecompApp.swift" \
  "$BUILD/libmewrecomp.a" \
  "$BUILD/libmew_aot_arm64.a" \
  -framework SwiftUI -framework UIKit -framework Foundation -framework QuartzCore -framework OpenGLES \
  -o "$APP/MewgenicsRecomp"

echo "=== 7. Package Unsigned Native AOT ARM64 IPA ==="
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
ls -lh "$APP/MewgenicsRecomp"

OUT_IPA="$DIST/Mewgenics-iOS-Recomp-NativeAOT-unsigned.ipa"
(cd "$BUILD" && zip -qr "$OUT_IPA" Payload)
unzip -tq "$OUT_IPA"
echo "=== DONE! TRUE NATIVE ARM64 ZERO-JIT IPA READY: $OUT_IPA ==="
ls -lh "$OUT_IPA"
