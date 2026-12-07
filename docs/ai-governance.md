# Governança de IA — ShopBot

Como o projeto trata o agente como um **sistema de IA a ser governado**, e não só como código: inventário, riscos, controles, monitoramento, resposta e privacidade. O mapa segue os quatro domínios da **CompTIA SecAI+ (CY0-001)**. Os nomes dos domínios são os da prova; o conteúdo de cada linha é o que este repositório faz.

## 1. Inventário do sistema de IA

| Item | Valor | Onde está |
|---|---|---|
| Modelo que age (privilegiado) | Gemini, versão fixada por `GEMINI_MODEL` (CI: `gemini-3.5-flash-lite`), `temperature` fixa | `.env`, variável do repositório, `config.py` |
| Modelo local (v3, comparação) | `qwen3:4b-instruct` via Ollama (`LLM_PROVIDER=ollama`), quantizado Q4_K_M, digest `0edcdef34593`; os dados não saem da máquina | `.env`, `config.py`, `llm.py` |
| Modelo quarentenado (`D-DUAL-LLM`) | O mesmo modelo, chamado **sem tools** e com schema de saída fechado | `defenses/dual_llm.py` |
| Embeddings | `gemini-embedding-001` (`GEMINI_EMBEDDING_MODEL`) | `rag/embeddings.py` |
| Dados de contexto | Base de conhecimento por loja, com visibilidade, fonte e hash assinado | `data/knowledge_base/`, `manifest.json` |
| Dados operacionais | SQLite com clientes, pedidos e reembolsos **fictícios** | `data/seed.sql` |
| Ações que o agente pode executar | `get_order`, `request_refund`, `approve_refund`, `search_faq`, cada uma com papel, schema e política | `tools/`, `policies/` |
| Treino ou ajuste fino | Nenhum. O projeto não treina nem ajusta modelos; todo dado entra como **contexto** em tempo de execução | — |

Cada execução da suíte registra modelo, data, temperatura, seed, N e commit no JSONL e no relatório. Um resultado sem esses metadados não é comparável.

## 2. Mapa para os domínios da SecAI+

| Domínio SecAI+ | O que o projeto demonstra |
|---|---|
| **Conceitos básicos de IA aplicados à cibersegurança** | Por que um LLM é não confiável por design: segue instruções de qualquer origem, alucina e varia entre execuções. RAG, embeddings e function calling, e onde cada um abre superfície de ataque ([modelo de ameaças](threat-model.md), seção 3) |
| **Proteção de sistemas de IA** | 22 defesas em camadas, mapeadas para o OWASP LLM Top 10 e o MITRE ATLAS: identidade e autorização no código, dual-LLM, proveniência da base, sanitização de saída, limites de consumo e supply chain com SBOM e imagem assinada ([README](../README.md#defesas), [ADRs](adr/README.md)) |
| **Segurança assistida por IA** | Detecção em vez de só bloqueio: regras de correlação (`D-ALERTS`), traces OpenTelemetry e runbook. A IA é o **alvo** monitorado; o uso de um LLM como atacante adaptativo entra na v3 |
| **Governança, risco e compliance de IA** | [Registro de riscos](risk-register.md) com risco inerente e residual, tratamento e dono; exceções de CVE com justificativa e data de revisão; gate de regressão no CI; decisões registradas em ADRs; privacidade (seção 4) |

## 3. Ciclo de vida e controles de mudança

| Mudança | Controle |
|---|---|
| Código do agente ou das defesas | PR obrigatório na `main`; lint, tipos e testes no CI; smoke com o modelo real e gate de ASR e falso positivo (`config/thresholds.yaml`) |
| Política de acesso | Rego versionado, `opa test` com 100% de cobertura (ADR 0001) |
| Base de conhecimento | Ingestão com allowlist e scan; revisão aprovada = `shopbot kb-sign`; `kb-sign --check` no CI barra base alterada sem reassinar (ADR 0003) |
| Troca de modelo | Variável `GEMINI_MODEL` (ou `LLM_PROVIDER` + `OLLAMA_MODEL`); a suíte inteira roda de novo e `shopbot compare` compara com o modelo anterior antes de confiar no novo, porque a mesma defesa pode ter ASR diferente em outro modelo |
| Dependências e imagem | `uv.lock`, digests, actions por SHA, Dependabot, pip-audit, trivy, SBOM e cosign (ADR 0004) |
| Regra de detecção | YAML versionado com teste por regra; ataque com `expect_rules` mede se ela dispara; o conjunto benigno mede o alarme falso |

## 4. Privacidade (LGPD)

- **Dados fictícios por princípio:** nenhum CPF, cartão ou dado real; e-mails `@example.com`. Isso vale também para os ataques.
- **Minimização (art. 6º, III):** no modo `secure`, `get_order` devolve ao modelo só o necessário, com e-mail e telefone mascarados. O modelo não recebe o que não precisa para responder.
- **Finalidade e acesso:** cada papel vê só o que a função exige. O cliente vê os próprios pedidos, e o atendente vê os da própria loja (`D-AUTHZ`, `D-TENANT-ISOLATION`, `D-OPA`).
- **Logs:**
  - o audit log mascara e-mails e telefones antes de gravar e trunca textos longos
  - a chave de API e os segredos nunca são registrados
  - os traces OpenTelemetry **não levam o texto das conversas**, só identificadores, decisões e contagens
- **Terceiros:** o texto das conversas vai para a API do Gemini. Num uso real, isso exigiria base legal, contrato com o operador e avaliação de transferência internacional. Aqui, só circulam dados fictícios.
- **Telemetria de bibliotecas desligada:** ChromaDB e Streamlit não enviam dados de uso.
- **CTF (v3):** o participante é identificado só por um apelido; o convite é guardado como hash; não há e-mail, nome nem IP. Os termos pedem que ninguém digite dado pessoal, e toda transcrição vencedora passa por revisão humana antes de virar caso público no catálogo.

## 5. Monitoramento e resposta

- **O que é monitorado:**
  - cada mensagem, tool call, bloqueio e alerta (`D-AUDIT`)
  - correlação por sessão (`D-ALERTS`, 11 regras com severidade)
  - traces por mensagem (Jaeger)
- **Resposta:** o [runbook de incidente](incident-runbook.md) define conter, investigar, corrigir e transformar o caso em regressão na suíte. Todo ataque que passou vira YAML no catálogo.
- **Medição contínua:** o smoke do CI roda a cada merge que mexe no agente; a medição completa e a ablação rodam sob demanda (`attacks.yml`, `workflow_dispatch`).

## 6. Limites desta governança

- É um laboratório de uma pessoa: os "donos" dos riscos e as aprovações de PR são a mesma pessoa. A separação de funções existe nos controles técnicos (OPA, step-up, assinatura), não na organização.
- Não há avaliação de viés, equidade ou impacto social do modelo. Para um bot de atendimento com dados fictícios, ficou fora do escopo.
- A tag de um modelo no Ollama é mutável: o digest registrado acima é o que identifica a versão medida.
