# Changelog

## 0.18-rc9 — packaging 0.2.9

- Corrige bandeira e país no Arti e nos demais perfis: o download do banco
  DB-IP pelo túnel agora tem tempo suficiente (~90 s; pelo Arti levou ~31 s,
  antes o limite era 27 s) e novas tentativas ocorrem a cada 5 min ou
  imediatamente ao clicar em Testar conexão. O país continua vinculado ao IP
  efetivamente testado; `T1` ou outra saída do Tor não é atribuída.
- Workflow movido para `.github/workflows/release.yml`: releases agora incluem
  AppImage Linux e DMG macOS (sem assinatura Developer ID) com checksums.

## 0.18-rc8 — packaging 0.2.8

- Nova prévia Linux com AppImage, `.sha256` e `.zsync` para atualização pelo
  AppManager. O fluxo de atualização da rc7 foi confirmado no AppManager.
- Nenhuma mudança no modelo de privilégios ou nas operações de rede.
- Build local Linux; não foi gerado nem validado um DMG macOS.

## 0.18-rc7 — packaging 0.2.7

- UX review pass: theme choice now persists (localStorage) and respects the
  system light/dark preference on first load; the toggle exposes aria-pressed.
- Diagnóstico promoted to primary navigation; "Sistema" renamed to
  "Visão geral" to match the page title.
- Removed the misleading "Todos/DNS" filter on the apps page (both options
  listed the same resolvers); the Psiphon stack card is now always shown and
  the page is titled "Aplicativos DNS" with an honest subtitle.
- No macOS DMG was built or validated for this release.

## 0.18-rc6 — packaging 0.2.6

- New generated app icon (shield with keyhole on dark navy) used for the
  AppImage, desktop entry and launcher; the panel header now shows an inline
  SVG mark instead of the placeholder letter.
- Includes the rc5 fix: a bounded private tun2proxy diagnostic is preserved
  before the watchdog removes its temporary work directory.
- No macOS DMG was built or validated for this release.

## 0.18-rc5 — packaging 0.2.5

- Preserve a bounded private tun2proxy diagnostic before the watchdog removes
  its temporary work directory after an unexpected tunnel failure.
- Recovery still restores the network first; no kill switch is added.
- No macOS DMG was built or validated for this release.

## 0.18-rc4 — packaging 0.2.4

- Show operation failures as persistent inline notices rather than the
  redundant “Operação interrompida” modal.
- Show the existing Blocky consultation, blocking and cache metrics on the
  Overview dashboard, with the same refresh path as the connection page.
- Clarify that Blocky metrics are collected only while its profile runs and
  that in-memory history does not survive a panel restart. Parsing and
  per-session history were checked against the original Firefox VPN script.
- No macOS DMG was built or validated for this release.

## 0.18-rc3 — packaging 0.2.3

- Generate `.zsync` with both SHA-256 and the legacy `SHA-1` header required
  by AppManager 4.0.2. The AppImage bytes remain verified by `.sha256`.
- Publish with a fresh asset URL to avoid stale CDN copies of the rc2 index.

## 0.18-rc2 — packaging 0.2.2

- Tie country estimates to the probed IP across Arti, Psiphon and Firefox VPN.
  Tor destinations can use different exits; the panel now explains that and
  does not attribute a country.is result from another exit to the HTTPS test.
- Add a macOS DMG smoke test to the prepared build workflow. No macOS DMG was
  built or validated for this release.
- On first launch after an AppManager replacement, gracefully stop the verified
  old server and start the new version only after TUN/DNS recovery. Preserve
  read-only and country-query restrictions. No pre-update AppManager hook.
- Linux AppImage built locally; requires glibc 2.44 or newer. No kill switch.

## 0.18-rc1 — packaging 0.2.1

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
