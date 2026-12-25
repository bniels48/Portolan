#!/bin/zsh
# Builds dist/Portolan.app for x86-64 Macs. Needs only the Command Line Tools.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=1.0.0
swift build -c release --arch x86_64 --product Portolan
swift build -c release --arch x86_64 --product portolan-cli
BIN=$(swift build -c release --arch x86_64 --show-bin-path)
if [[ ! -f .build/AppIcon.icns ]]; then
  SET=.build/AppIcon.iconset; mkdir -p $SET
  swift scripts/icon.swift .build/icon.png
  for s in 16 32 128 256 512; do
    sips -z $s $s .build/icon.png --out $SET/icon_${s}x${s}.png >/dev/null
    sips -z $((s*2)) $((s*2)) .build/icon.png --out $SET/icon_${s}x${s}@2x.png >/dev/null
  done
  iconutil -c icns $SET -o .build/AppIcon.icns
fi
# Finder and iCloud tag files in Documents, which breaks signing, so assemble elsewhere.
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
APP=$STAGE/Portolan.app
mkdir -p $APP/Contents/{MacOS,Resources,Helpers}
cp "$BIN/Portolan" $APP/Contents/MacOS/
cp "$BIN/portolan-cli" $APP/Contents/Helpers/
cp .build/AppIcon.icns $APP/Contents/Resources/
cat > $APP/Contents/Info.plist <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>Portolan</string>
<key>CFBundleIdentifier</key><string>local.portolan.scanner</string>
<key>CFBundleName</key><string>Portolan</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>CFBundleShortVersionString</key><string>$VERSION</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
<key>NSHighResolutionCapable</key><true/>
<key>NSLocalNetworkUsageDescription</key><string>Portolan looks for devices and open ports on the networks you choose to scan.</string>
<key>NSBonjourServices</key><array><string>_services._dns-sd._udp</string><string>_airplay._tcp</string><string>_googlecast._tcp</string><string>_ipp._tcp</string><string>_hap._tcp</string><string>_companion-link._tcp</string><string>_smb._tcp</string><string>_raop._tcp</string></array>
</dict></plist>
P
xattr -cr $APP
# Drop debug symbols, which contain this Mac's folder names.
strip -S -x $APP/Contents/MacOS/Portolan $APP/Contents/Helpers/portolan-cli
# SIGN_ID: a "Developer ID Application: …" certificate. Without it the app is signed for local use only.
SIGN=(--force --sign "${SIGN_ID:--}")
[[ -n "${SIGN_ID:-}" ]] && SIGN+=(--options runtime --timestamp)
codesign $SIGN $APP/Contents/Helpers/portolan-cli
codesign $SIGN $APP
codesign --verify --strict $APP
# NOTARY_PROFILE: credentials saved earlier with `xcrun notarytool store-credentials`.
if [[ -n "${NOTARY_PROFILE:-}" ]]; then
  ditto -c -k --keepParent $APP $STAGE/submit.zip
  xcrun notarytool submit $STAGE/submit.zip --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple $APP
fi
mkdir -p dist; rm -rf dist/Portolan.app; ditto $APP dist/Portolan.app
ditto -c -k --norsrc --keepParent $APP dist/Portolan-$VERSION.zip
echo "Built dist/Portolan.app ($(lipo -archs $APP/Contents/MacOS/Portolan))"
