# Changelog

## 18.0-alpha25.12 — packaging 0.2.1

- AppImage update information for AppManager, with a release `.zsync` index.
- Bounded wait for NetworkManager to release the TUN interface during shutdown.
- Active tunnel readiness now reports correctly; panel warns that there is no
  kill switch. Arti, Psiphon and Firefox VPN were retested locally.
- Linux preview built locally; requires glibc 2.44 or newer. No macOS DMG was
  built or validated for this release.

## 18.0-alpha25.11 — packaging 0.2.0

- Browser-first background launcher, with no visible terminal.
- Reopening reuses the authenticated session; `--status`, `--serve`, `--stop`
  and the original foreground mode are available.
- Private 0700/0600 session state, authenticated health and PID/start validation
  before graceful shutdown. No forced kill of networking operations.
- Removed Developer ID/notarization requirements; macOS build now targets an
  unsigned DMG without Apple credentials (Gatekeeper may block it).
- No claim of a built/validated DMG until a macOS build actually succeeds.

## 18.0-alpha25.10 — packaging 0.1.0

- Initial publication under the repository name `priv-manager`.
- Preserved the supplied application and embedded local web interface.
- Added Python/FastAPI/Uvicorn/PyYAML runtime bundling for Linux AppImage.
- Adapted recovery workers to invoke the frozen executable without Python flags.
- Disabled shell/venv bootstrapping inside packaged executables.
- Added persistent, build-specific AppImage runtime for recovery workers.
- Added local API boundary tests using a fake manager and inert CLI smoke tests.
- Prepared a macOS Developer ID signing/notarization/stapling workflow.
  No macOS DMG has yet been built or validated; Apple credentials are required.
- GitHub Actions template remains inactive until workflow permissions are granted.
