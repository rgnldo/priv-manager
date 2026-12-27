# Changelog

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
