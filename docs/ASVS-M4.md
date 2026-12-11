# ASVS 4.0.3 notes for M4 (desktop clients)

| Area | Control | How |
|---|---|---|
| V1.4 / V4.1 | Least privilege, enforced on the trusted side | Privileged work only in the service/daemon. Tray and CLI run unprivileged and send a fixed command set (`internal/ctl.Allowed`); the daemon re-validates every command. |
| V4.1.3 | Access control on the local channel | Windows pipe SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`; `down` refused over the pipe. Unix socket 0660 root:findmichi (Linux) / root:admin (macOS), `down` only for peer uid 0 (SO_PEERCRED / LOCAL_PEERCRED). |
| V5.1 / V5.3 | Input validation | Plans validated (`netcfg.Plan.Validate`: interface name regexp, addresses, endpoints); external commands run with argument vectors, never a shell. |
| V6.4 | Secret storage | Device key in a directory readable only by SYSTEM+Administrators (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`) or root 0700/0600; keys never logged or sent to the tray. |
| V3 / V13 / V14.4 | Local UI | Bound to 127.0.0.1:random, 256-bit token in the path, exact Host match (DNS rebinding), POST requires same Origin, strict CSP `default-src 'none'; script-src 'self'`, no inline script, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`. |
| V9.1 | Transport | Unchanged: Noise IK over UDP or TLS WebSocket; plain HTTP only with explicit `FINDMICHI_ALLOW_HTTP=1` (test). |
| V10.3 / V14.2 | Integrity of shipped components | Wintun downloaded in CI and checked against a pinned SHA-256; unmodified DLL with its licence; SHA-256 sums published for every package; Go modules pinned by go.sum. |
| V7.1 | Logging | Service logs state changes, never keys or pairing codes. |
| V1.14 | Fail closed | Kill switch applied before the first packet; macOS pf rules survive a crash; Windows WFP filters are tied to the service (restarted by the service manager). |
| V14.1 | Build | Reproducible flags (`-trimpath`), gosec, vet, unit tests and real connect tests in CI on windows-latest and macos-latest. |
| V4.1 / V13 | Pairing from the tray | The service accepts `pair` over the local channel only while the device is unpaired (a paired device must be re-paired by an administrator on the command line); server must be `https://` origin, arguments are validated (no whitespace or control characters, bounded length), one pairing at a time, the server's answer is checked (key, address, tunnel URL host) before anything is stored. The tray page needs the random token, the exact Host and a same-origin `Origin` for the pairing POST. |
| V10 / V14.2 | Installers | MSI built with a pinned WiX release; the service and the full teardown (`teardown --purge` = stop tray, remove service and adapter, `cleanup --all`, delete key) are run by the installer with SYSTEM rights from the installed binary; the macOS uninstall script is root-owned and re-executes itself with `sudo`. CI installs and uninstalls both packages and checks nothing is left behind. |

Known gaps: packages are unsigned (SmartScreen / Gatekeeper warnings); Windows
kill switch does not persist across a service crash; LAN is blocked by the
Windows kill switch.
