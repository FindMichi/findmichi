FindMichi for macOS (unsigned preview)

Install
  1. Double-click FindMichi.pkg. macOS may say it cannot verify the developer:
     right-click the file, choose Open, then Open again. (Or: System Settings ->
     Privacy & Security -> Open Anyway. Or in Terminal:
     xattr -d com.apple.quarantine FindMichi.pkg)
  2. Follow the installer. The menu-bar icon appears; choose "Open FindMichi" and
     enter your server address and the pairing code from the panel
     (Native devices -> New pairing code).

Uninstall
  Double-click "Uninstall FindMichi.command" (right-click -> Open the first time), or run
  sudo /usr/local/share/findmichi/uninstall.sh
  This removes the app, the background service, routes, DNS and firewall rules and the
  device key. Then revoke the device in the panel.
