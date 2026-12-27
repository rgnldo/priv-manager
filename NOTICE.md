# Provenance and distribution

The application source was supplied by the repository owner, rgnldo, as an
existing privacy manager (application version 18.0-alpha25.10).
The original source remains outside this repository and was not modified.
This repository uses only the name **priv-manager**.

Source snapshot SHA-256:
`b685629c74e668ca774fda25dd055632fb3ecacf6560d77c8ed8b5b947e14fd6`.

Packaging changes add frozen-runtime startup, worker self-invocation and
Linux/macOS build tooling. They do not claim to audit or certify the original
network/VPN functionality.

No project-wide open-source license has been selected by the owner. Public
availability is not a grant of additional reuse rights. Third-party dependencies
retain their respective licenses, independent of this project's licensing.

Python uses the PSF license; FastAPI and Uvicorn use MIT; PyYAML uses MIT;
PyInstaller uses GPL with its bootloader exception. Dependency metadata and
notices are collected into the packaged runtime. Container images, Podman,
tun2proxy, curl and other host tools are separate projects and are not bundled.

No private configuration, credentials, account exports or container state is
included in the repository or release.
