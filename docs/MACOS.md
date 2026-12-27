# macOS: DMG sem assinatura Developer ID

O build não requer Apple Developer Program, certificados, senhas ou notarização.
Não é um aplicativo reconhecido/aprovado pela Apple. O Gatekeeper pode bloquear
um download sem assinatura de distribuição.

O PyInstaller pode aplicar uma assinatura técnica **ad-hoc**, necessária para
carregar código em certas arquiteturas (especialmente Apple Silicon).
Isso não é assinatura Developer ID, não identifica um desenvolvedor confiável
e não transforma o aplicativo em notarizado.

## Build

Em um Mac com Xcode Command Line Tools e Python 3.11+:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r packaging/requirements.txt
python -m unittest discover -s tests -v
bash packaging/build-dmg.sh
python tests/smoke_dmg.py dist/*.dmg
```

O script gera `priv-manager-VERSÃO-ARQUITETURA-unsigned.dmg` e SHA-256. A
arquitetura acompanha o Mac que executa o build; não é um binário Universal 2.
Não há chamadas a certificados, serviços notariais ou stapling.
O smoke test monta o DMG, verifica `--version` e `--catalog` sem iniciar o
painel e desmonta a imagem. Mudanças no painel compartilhado são empacotadas
no `.app` pelo `packaging/freeze.sh`; ainda exigem um novo build no Mac.

## Execução

1. Confira a origem e o checksum antes de executar.
2. Monte o DMG e copie `priv-manager.app` para `/Applications`.
3. Abra o aplicativo. Ele inicia/reutiliza uma sessão em segundo plano e abre
   o navegador com um redirecionamento local privado, sem terminal.
4. Se o macOS bloquear o app, avalie a exceção individual nas opções oficiais
   de Privacidade e Segurança, somente se confiar no código e na origem.
   Não desabilite globalmente o Gatekeeper.

Fechar a aba não encerra o gerenciador. Para encerrar normalmente:

```bash
/Applications/priv-manager.app/Contents/MacOS/priv-manager --status
/Applications/priv-manager.app/Contents/MacOS/priv-manager --stop
```

O encerramento aguarda a recuperação de TUN/DNS pertencentes à sessão; não usa
SIGKILL nem remove contêineres instalados.

Logs, token e redirecionamento ficam no diretório privado de estado XDG
(`~/.local/state/priv-manager`, padrão). Não publique `session.json`, `open.html`
nem `server.log`: eles podem conter o token de sessão.

O suporte original macOS permanece experimental, via Podman Machine, sem
integrações Linux de TUN/DNS global, GNOME ou Quadlet. Não é uma Apple Network
Extension nem um cliente VPN nativo.

## Automação

O workflow `packaging/github-actions-release.yml` inclui um runner macOS sem
secrets Apple. Continua necessário ativá-lo em `.github/workflows/release.yml`
com uma credencial GitHub autorizada para workflows.
O DMG só deve ser anunciado como disponível quando esse build realmente passar.
