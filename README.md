# forti-vpn-mac-toggle

A tiny macOS menu bar app that connects and disconnects a FortiGate SSL VPN using
[`openfortivpn`](https://github.com/adrienverge/openfortivpn). Left-click the icon to toggle; right-click for the menu.

- Password is stored in the macOS Keychain (this device only, readable while unlocked).
- On connect, a temporary `0600` config file is written and deleted within seconds; the password is never put on a command line.
- Starts at login, always **disconnected**. Reconnects after wake only if you were connected before sleep.
- Native Swift/AppKit, no Xcode project needed.

## Requirements
- macOS 13+, Command Line Tools (`xcode-select --install`)
- `brew install openfortivpn`

## Build & install
```sh
./build.sh install     # builds, ad-hoc signs, copies to /Applications
open /Applications/FortiVPN.app
```

## First run
1. Settings opens automatically: enter gateway host, port, username, password, and the gateway's trusted-cert SHA-256
   (printed by `openfortivpn` the first time you connect without `--trusted-cert`).
2. Click the icon. The first connect or disconnect asks once for your admin password to install
   `/etc/sudoers.d/fortivpn-app`.

## Security tradeoff
That rule lets your user run `openfortivpn` (any arguments) and `pkill -INT/-TERM -x openfortivpn` as root without a
password. `openfortivpn` can load pppd plugins, so any process running as you could use it to gain root. Remove the rule
from the app menu ("Remove admin access") if you don't accept that.

## License
MIT
