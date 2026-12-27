# priv-manager

Gerenciador local de serviços de privacidade com Podman rootless.
**Aplicação: 0.18-rc7 · empacotamento: 0.2.7 · candidato a release.**
Origem e licenças: [NOTICE.md](NOTICE.md).

## Abrir como o Vesper

Abrir o aplicativo inicia/reutiliza o servidor em segundo plano e abre o
navegador, **sem manter um terminal visível**. Uma segunda abertura reutiliza a
sessão; não inicia outro painel. A interface e as funcionalidades do script
original foram mantidas.

Fechar a aba não encerra o gerenciador nem os serviços. Use `--stop` para
encerramento normal e recuperação de TUN/DNS pertencentes à sessão.
Contêineres e serviços instalados não são removidos.

## Linux: AppImage

Baixe o AppImage e `.sha256` em
[Releases](https://github.com/rgnldo/priv-manager/releases).

```bash
sha256sum -c priv-manager-0.18-rc7-x86_64.AppImage.sha256
chmod +x priv-manager-0.18-rc7-x86_64.AppImage
./priv-manager-0.18-rc7-x86_64.AppImage
```

```bash
./priv-manager-0.18-rc7-x86_64.AppImage --status
./priv-manager-0.18-rc7-x86_64.AppImage --stop
./priv-manager-0.18-rc7-x86_64.AppImage --serve
./priv-manager-0.18-rc7-x86_64.AppImage --read-only --no-country
./priv-manager-0.18-rc7-x86_64.AppImage --foreground
```

`--serve`/`--url`/`--no-browser` imprimem o endereço do arquivo local privado
que abre o painel autenticado. `--foreground` mantém o modo terminal anterior.
Diagnósticos (`--version`, `--catalog`, `--compatibility`, comandos de recuperação)
não iniciam o painel em segundo plano.
Uma sessão já ativa não muda de permissões silenciosamente: use `--stop` antes
de trocar o modo somente leitura ou a política de consulta de país.

**A prévia local exige Linux x86_64 e glibc 2.44 ou superior.** O workflow
preparado usa Ubuntu 22.04 para futuros builds mais portáveis. Sem FUSE, use
`APPIMAGE_EXTRACT_AND_RUN=1 ./priv-manager-...AppImage`.

Python, FastAPI, Uvicorn e PyYAML são empacotados. Podman rootless, curl,
ferramentas de rede e suporte do kernel/cgroups continuam no host.
Não execute com sudo. Não há instalação silenciosa de dependências.

## macOS: DMG sem assinatura de distribuição

O fluxo agora cria um `.app` e DMG **sem Developer ID, notarização ou secrets
Apple**. O Gatekeeper pode bloquear a execução; não é apresentado como
reconhecido/aprovado pela Apple. Uma assinatura técnica ad-hoc gerada pelo
PyInstaller pode ser necessária em Apple Silicon; ela não equivale a identidade
de desenvolvedor ou notarização.

O DMG ainda depende de executar o build em um Mac/runner macOS. Instruções:
[docs/MACOS.md](docs/MACOS.md). O aplicativo abre o navegador em segundo plano,
da mesma forma que no Linux.

O suporte original macOS é experimental, via Podman Machine, sem TUN/DNS global
Linux, GNOME ou Quadlet. Não é um cliente VPN nativo nem Apple Network Extension.

## Estado privado e atualizações

Logs e estado da sessão ficam em `~/.local/state/priv-manager`
(respeita `XDG_STATE_HOME`). Diretório privado 0700 e arquivos sensíveis 0600.
Não publique `server.log`, `session.json` ou `open.html`: podem conter tokens.
O launcher não imprime o token em seu output normal nem o passa nos argumentos
do navegador. O endpoint de health também exige autenticação.

Se o monitor restaurar a rede após uma falha do TUN, um trecho limitado do
último log do tun2proxy fica em
`$XDG_DATA_HOME/priv-manager/oci/tunnel-incident.json` (padrão
`~/.local/share/priv-manager/oci/tunnel-incident.json`, 0600), antes da
limpeza dos contêineres temporários. Trate-o como privado: pode conter
informações de diagnóstico da conexão.

O inventário original permanece em `$XDG_DATA_HOME/priv-manager/oci`
(padrão `~/.local/share/priv-manager/oci`). Como o ID é o mesmo do script
original, não abra os dois simultaneamente para o mesmo inventário.

Não há updater silencioso. Use `--stop`, aguarde a recuperação da sessão,
mantenha backup do inventário, confira o checksum e substitua o executável.
Não mate o processo à força durante operações de rede.
O encerramento normal não força SIGKILL se uma operação estiver demorando.

Os novos AppImages contêm informações de atualização `gh-releases-zsync` para
o AppManager. Cada release deve publicar **o AppImage e seu `.zsync`**, além do
`.sha256`, na tag `v` seguida exatamente da versão do aplicativo. O AppManager
pode localizar e baixar atualizações. Na primeira abertura da nova versão,
o launcher encerra a sessão antiga com validação de identidade, aguarda a
recuperação TUN/DNS e só então inicia a nova; se a recuperação ficar pendente,
não inicia. O AppManager pode substituir o arquivo enquanto o servidor antigo
continua ativo: ele não fornece ao app um hook de pré-atualização, portanto
use `--stop` antes de atualizar se precisar que a sessão cesse **antes** da
substituição. Builds anteriores
sem essas informações não passam a receber atualizações retroativamente.
Sem release publicado com os três arquivos, não há atualização a detectar.

Uma cópia do runtime do AppImage fica em
`$XDG_DATA_HOME/priv-manager/appimage-runtime`. Não a remova enquanto houver
sessões ou guards ativos. No macOS, não substitua o `.app` antes do encerramento.

## Desenvolvimento e releases

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r packaging/requirements.txt
python -m unittest discover -s tests -v
PYTHON=python bash packaging/build-appimage.sh
python tests/smoke_appimage.py dist/*.AppImage
```

O build Linux requer `zsyncmake` (pacote `zsync`); o workflow publica o índice
`.zsync` junto aos demais artefatos no release de uma tag.

Use checkout limpo para repetir builds. Nunca versionar inventários, tokens,
certificados, chaves, dumps de contas ou arquivos `.env`.

**GitHub Actions ainda inativo:** a credencial disponível não tem escopo
`workflow`. O modelo está em `packaging/github-actions-release.yml`.
Após autorizar `gh auth refresh -h github.com -s workflow`, mova-o para
`.github/workflows/release.yml` e envie o commit.

Commits/PRs geram artefatos Linux e macOS. Tags devem coincidir com `VERSION` em
`app/priv_manager.py` e publicam prévias após os dois builds.
O pipeline não usa certificados Apple.

Os testes não iniciam túneis, não instalam contêineres e não alteram DNS/rotas.
Testes do launcher usam um painel fixture, não o backend de rede real.
Não demonstram segurança nem funcionamento completo de todos os serviços.
