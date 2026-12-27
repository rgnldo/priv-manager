# priv-manager

Gerenciador local de serviços de privacidade com Podman rootless.
Mantém o código fornecido pelo proprietário, incluindo a interface web local,
catálogo, diagnóstico e recuperação de configurações de rede.

**Aplicação: 18.0-alpha25.10 · empacotamento: 0.1.0 · prévia experimental.**
Veja [NOTICE.md](NOTICE.md) para origem e licenças das dependências.

## Linux: AppImage

Baixe o AppImage e `.sha256` em
[Releases](https://github.com/rgnldo/priv-manager/releases).

```bash
sha256sum -c priv-manager-18.0-alpha25.10-x86_64.AppImage.sha256
chmod +x priv-manager-18.0-alpha25.10-x86_64.AppImage
./priv-manager-18.0-alpha25.10-x86_64.AppImage --version
./priv-manager-18.0-alpha25.10-x86_64.AppImage --read-only --no-country
```

**A prévia local exige Linux x86_64 e glibc 2.44 ou superior.** O workflow
preparado usa Ubuntu 22.04 para futuros builds mais portáveis. Sem FUSE, use
`APPIMAGE_EXTRACT_AND_RUN=1 ./priv-manager-...AppImage`.

Python, FastAPI, Uvicorn e PyYAML são empacotados. Podman rootless, curl,
ferramentas de rede e suporte do kernel/cgroups continuam no host.
Não execute com sudo. Não há instalação silenciosa de dependências.

O painel roda em loopback, abre o navegador e exige o token de sessão.
O token não deve ser compartilhado nem incluído em issues. Fechar a aba não
encerra o programa; use Ctrl+C no terminal. Não encerre à força enquanto
operações de rede estiverem em andamento.

Os workers de recuperação usam o executável empacotado. Uma cópia versionada
do runtime permanece em `$XDG_DATA_HOME/priv-manager/appimage-runtime`, evitando
dependência da montagem temporária do AppImage.
Não remova esse runtime enquanto houver sessões ou guards ativos.

## macOS: DMG assinado e notarizado

**O DMG ainda não foi produzido/validado.** O repositório inclui o fluxo de
build, assinatura Developer ID, notarização, stapling e avaliação Gatekeeper.
Ele exige macOS, Xcode Command Line Tools e credenciais legítimas da Apple.
Não é possível criar um DMG reconhecido pelo Gatekeeper apenas renomeando um
arquivo Linux, usando assinatura ad-hoc ou desabilitando proteções do macOS.

O suporte macOS do aplicativo original é experimental, via Podman Machine;
integrações TUN, DNS global Linux, GNOME e Quadlet não são oferecidas no macOS.
A assinatura não altera esses limites. O `.app` abre uma interface web local;
não se trata de um cliente VPN nativo nem de uma Network Extension da Apple.

Instruções e secrets necessários: [docs/MACOS.md](docs/MACOS.md).
O pipeline só poderá publicar um DMG assinado após a configuração e sucesso
das verificações Apple. Não há DMG unsigned disfarçado de release aprovado.

## Atualizações e backup

O AppImage não possui updater silencioso. Encerre o painel normalmente, confirme
que as operações/guards terminaram, mantenha backup do inventário e substitua
o AppImage pelo novo release, verificando o checksum.

O inventário original fica em `$XDG_DATA_HOME/priv-manager/oci`
(padrão `~/.local/share/priv-manager/oci`). O empacotamento não migra, apaga ou
recria esse inventário. Como o ID é o mesmo do script original, não abra os dois
simultaneamente para o mesmo inventário.

Antes de atualizar o macOS `.app`, encerre a sessão e os workers; preservar a
pasta `oci` não garante rollback de alterações incompatíveis de schema futuras.

## Desenvolvimento

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r packaging/requirements.txt
python -m unittest discover -s tests -v
PYTHON=python bash packaging/build-appimage.sh
python tests/smoke_appimage.py dist/*.AppImage
```

Builds modificam apenas `build/`, `dist/` e o cache da ferramenta. Use checkout
limpo para repetir. Nunca versionar inventários, tokens, certificados `.p12`,
chaves `.p8`, dumps de contas ou arquivos `.env`.

**GitHub Actions ainda inativo:** a credencial disponível não tem escopo
`workflow`. O modelo está em `packaging/github-actions-release.yml`.
Após autorização `gh auth refresh -h github.com -s workflow`, mova-o para
`.github/workflows/release.yml` e envie o commit.

Commits/PRs geram artefatos Linux. Tags `v18.0-alpha25.10` etc. devem coincidir
com `VERSION` em `app/priv_manager.py` e publicam prévias Linux. A etapa macOS
é habilitada explicitamente por variável do repositório e credenciais Apple.
Antes de publicar qualquer atualização, revisar código, testes de empacotamento,
compatibilidade do inventário, assinatura quando aplicável e rollback.

Os testes aqui não iniciam túneis, não instalam contêineres, não alteram DNS
e não demonstram segurança ou funcionamento completo de todos os serviços.
