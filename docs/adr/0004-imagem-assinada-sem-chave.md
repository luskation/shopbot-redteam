# ADR 0004: Imagem publicada e assinada sem chave (cosign keyless)

- **Status:** aceita
- **Data:** 2026-12-07
- **Risco:** OWASP LLM04 (Supply Chain), MITRE ATLAS AML.T0010

## Contexto

Até a v1, a cadeia de suprimentos tinha `uv.lock`, pip-audit, Dependabot e gitleaks. Faltavam três respostas:

1. **O que vai na imagem?** Não havia inventário dos pacotes do sistema e do Python.
2. **A imagem tem CVE conhecida?** O pip-audit olha só as dependências Python, não o Debian da imagem base.
3. **Esta imagem é a que o CI construiu?** Nada ligava uma imagem a um commit e a um workflow.

Além disso, imagens base e GitHub Actions eram referenciadas por tag. Uma tag pode ser reescrita para apontar para outro código. Foi o que aconteceu com `tj-actions/changed-files` (2025) e com `aquasecurity/trivy-action` (2026).

## Decisão

1. **Pinos imutáveis:** imagens base, OPA e Jaeger por digest; GitHub Actions por SHA de commit (com a versão em comentário); o Dependabot (`docker`, `github-actions`, `uv`) propõe as atualizações.
2. **Menos actions de terceiros:** syft e trivy rodam de imagens fixadas por digest, e o build e o push usam a CLI do Docker. As únicas actions de terceiros são `setup-uv`, `setup-opa`, `gitleaks` e `cosign-installer`, todas por SHA.
3. **SBOM (syft, CycloneDX)** em todo PR, como artifact, e do digest publicado, como atestação assinada.
4. **Trivy** reprova CVE `HIGH`/`CRITICAL` **com correção disponível** e má configuração `MEDIUM`+ do `Dockerfile`/compose. Exceções ficam em `.trivyignore`, com motivo e data de revisão. No `release.yml`, o scan roda **antes** do push: uma imagem reprovada nunca chega ao registry.
5. **Publicação no GHCR** só em tag de versão `v*` (`:<tag>` e `:sha-<commit>`), e **assinatura keyless** do **digest** com cosign. O OIDC do GitHub emite um certificado de curta duração para a identidade do workflow, e a assinatura fica no log público de transparência do Sigstore (Rekor). O próprio job verifica a assinatura e a atestação, com o mesmo comando que um consumidor usaria.
6. **`apt-get upgrade` no build:** a imagem base fixada atrasa em relação às correções do Debian. Na primeira varredura, o trivy achou 7 CVEs `HIGH` corrigíveis (openssl, zstd), e o upgrade zerou a lista.

## Alternativas consideradas

- **Par de chaves do cosign:** nada vai para o log público, mas surge uma chave privada para guardar, rotacionar e que pode vazar. Keyless troca isso pela identidade do workflow, verificável por qualquer um.
- **Assinar a tag:** a tag pode ser movida depois da assinatura. Por isso só o digest é assinado.
- **SBOM do BuildKit (`--sbom=true`):** funciona, mas o syft gera o mesmo formato localmente (`make sbom`) e no CI, e o SBOM assinado é o mesmo arquivo do artifact.
- **Ignorar CVEs sem correção também:** o build quebraria por algo que ninguém consegue corrigir. Elas aparecem no relatório do trivy, e a revisão semanal as pega quando a correção sair.

## Consequências

- A assinatura prova **origem** (este workflow, este repositório, este commit), não que o código foi bem revisado. Quem consegue mudar a `main` e criar uma tag `v*` produz uma imagem assinada válida: por isso a `main` é protegida (ruleset: PR com `ci` e `security` obrigatórios) e tudo entra via PR.
- **Atualização (2026-12):** a publicação passou de "todo push na `main`" para "só tag `v*`". Antes, a imagem do merge era publicada e assinada em paralelo com o gate de ataques do mesmo merge, sem esperar por ele. A identidade verificada passou a ser `release.yml@refs/tags/v…` (`--certificate-identity-regexp`).
- O compose local constrói a própria imagem e não verifica assinatura. A verificação vale para quem baixa a imagem publicada.
- Com o `apt-get upgrade`, o build deixa de ser bit a bit reprodutível. O SBOM assinado registra o que de fato foi para cada digest.
- Ninguém precisa guardar segredo novo: o job usa só o `GITHUB_TOKEN` e o token OIDC, com permissões `packages: write` e `id-token: write` restritas a ele.
