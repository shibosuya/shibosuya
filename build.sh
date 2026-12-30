#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_SDK_ROOT:-/root/build/sdk}"
BT="$SDK/build-tools/36.0.0"
AJ="$SDK/platforms/android-34/android.jar"
AAPT2="${AAPT2:-$(command -v aapt2 || true)}"
[ -n "$AAPT2" ] || AAPT2="$BT/aapt2"
ZIPALIGN="${ZIPALIGN:-$(command -v zipalign || true)}"
[ -n "$ZIPALIGN" ] || ZIPALIGN="$BT/zipalign"
B="$ROOT/build"
rm -rf "$B"; mkdir -p "$B/gen" "$B/stubs" "$B/classes" "$B/dex"

# 1. resources
"$AAPT2" compile --dir "$ROOT/res" -o "$B/res.zip"
"$AAPT2" link -o "$B/base.apk" -I "$AJ" --manifest "$ROOT/AndroidManifest.xml" -A "$ROOT/assets" "$B/res.zip" --java "$B/gen"

# 2. legacy Xposed API stubs (compile only, never packaged)
javac -source 8 -target 8 -nowarn -bootclasspath "$AJ" -d "$B/stubs" $(find "$ROOT/stubs" -name '*.java')

# 3. module classes
javac -source 8 -target 8 -nowarn -bootclasspath "$AJ" -classpath "$B/stubs" -d "$B/classes" $(find "$ROOT/src" -name '*.java')

# 4. dex (module classes only)
java -cp "$BT/lib/d8.jar" com.android.tools.r8.D8 --lib "$AJ" --min-api 29 --output "$B/dex" $(find "$B/classes" -name '*.class')

# 5. package
cp "$B/base.apk" "$B/unsigned.apk"
(cd "$B/dex" && zip -q -j "$B/unsigned.apk" classes.dex)
"$ZIPALIGN" -f -p 4 "$B/unsigned.apk" "$B/aligned.apk"

# 6. sign
KS="$ROOT/debug.keystore"
if [ ! -f "$KS" ]; then
  keytool -genkeypair -keystore "$KS" -storepass android -keypass android -alias syscfg \
    -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=syscfg" >/dev/null 2>&1
fi
java -cp "$BT/lib/apksigner.jar" com.android.apksigner.ApkSignerTool sign --ks "$KS" --ks-pass pass:android --key-pass pass:android \
  --v1-signing-enabled true --v2-signing-enabled true \
  --out "$ROOT/SysCfgCompat-1.2.apk" "$B/aligned.apk"
java -cp "$BT/lib/apksigner.jar" com.android.apksigner.ApkSignerTool verify --print-certs "$ROOT/SysCfgCompat-1.2.apk" | head -6
ls -la "$ROOT/SysCfgCompat-1.2.apk"
