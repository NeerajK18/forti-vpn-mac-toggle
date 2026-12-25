#!/bin/zsh
set -euo pipefail
cd "$(dirname "$0")"
APP=build/FortiVPN.app
rm -rf build && mkdir -p $APP/Contents/MacOS
swiftc -O -parse-as-library Sources/*.swift -o $APP/Contents/MacOS/FortiVPN
cp Info.plist $APP/Contents/Info.plist
codesign --force --sign - $APP
echo "Built $APP"
[[ "${1:-}" == "install" ]] && { rm -rf /Applications/FortiVPN.app; cp -R $APP /Applications/; echo "Installed to /Applications"; }
