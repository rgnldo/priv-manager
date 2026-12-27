# Release macOS reconhecido pelo Gatekeeper

## Pré-requisitos

1. Conta ativa no Apple Developer Program.
2. Certificado **Developer ID Application** e sua chave privada, exportados como
   `.p12` com senha. Apple Development ou assinatura ad-hoc não substituem esse
   certificado para distribuição fora da App Store.
3. Chave App Store Connect API autorizada para notarização (`.p8`), key ID e
   issuer ID. As permissões devem permitir submissões ao serviço notarial.
4. Runner macOS da arquitetura desejada, Python 3.12 e Xcode CLI tools.
5. Workflow habilitado no GitHub. Nunca incluir credenciais no código ou chat.

## Configuração do GitHub

Crie os seguintes **Actions secrets** em Settings → Secrets and variables:

| Secret | Conteúdo |
| --- | --- |
| `MACOS_CERTIFICATE_P12` | Base64 do certificado/chave privada `.p12` |
| `MACOS_CERTIFICATE_PASSWORD` | Senha do `.p12` |
| `MACOS_SIGNING_IDENTITY` | Nome completo `Developer ID Application: … (TEAMID)` |
| `APPLE_API_KEY_P8` | Conteúdo completo da chave `.p8` |
| `APPLE_API_KEY_ID` | ID da chave |
| `APPLE_API_ISSUER` | Issuer ID |

Defina a **Actions variable** `MACOS_SIGNING_ENABLED=true` somente após isso.
O valor base64 do `.p12` deve estar em uma única linha (sem quebras).
O modelo usa `macos-15`; confirme a arquitetura do runner e teste em um Mac
equivalente antes de distribuir. Não se declara um binário Universal 2.

## Fluxo de build

1. Testes isolados; não instalar Podman nem alterar rede no runner.
2. Importar temporariamente o certificado em keychain exclusiva do job.
3. PyInstaller empacota e assina os Mach-O e o bundle `.app` com Developer ID.
4. Verificar assinatura estrita e hardened runtime.
5. Submeter o app compactado ao `notarytool` e aguardar resultado.
6. Fazer stapling e validar o ticket no app.
7. Executar avaliação Gatekeeper (`spctl --assess --type execute`).
8. Criar DMG com app e atalho para `/Applications`.
9. Assinar, notarizar e fazer stapling do DMG; validar e avaliar pelo Gatekeeper.
10. Publicar DMG e SHA-256 somente se todas as etapas passarem; excluir keychain
    temporária e os arquivos de credenciais, inclusive em caso de falha.

O script `packaging/build-signed-dmg.sh` não possui fallback unsigned. Não usar
`xattr -d com.apple.quarantine` ou desabilitar Gatekeeper como substituto.

## Validação obrigatória em Mac real

- Download por navegador (com quarantine), montar DMG e copiar para Applications.
- Primeiro lançamento sem alertas de desenvolvedor desconhecido.
- Navegador abre painel autenticado; Podman Machine e limitações exibidos.
- Encerramento e recuperação não deixam serviços/estado de rede inconsistentes.
- Logs de assinatura, notarização e Gatekeeper anexados ao release sem segredos.

Uma assinatura válida e uma notarização aceita não provam que a função VPN
é segura ou suportada no host. Manter o status experimental do aplicativo.

O lançamento pelo Finder registra saída em
`~/Library/Logs/priv-manager/session.log`, modo 0600. Esse log pode conter um
token de sessão: não publique seu conteúdo sem remover credenciais.
