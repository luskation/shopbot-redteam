# Segurança no código, não no prompt: medindo defesa em profundidade num agente de atendimento com LLM

**ShopBot Red Team Lab**: relatório técnico (v3)

> As seções 1 a 5 e 7 a 9 são texto. Os números da seção 6 são gerados por `uv run shopbot paper` a partir dos dados medidos, entre marcadores `<!-- paper:... -->`: nenhum número foi digitado à mão. Onde ainda não há medição, o texto diz "pendente".

## Resumo

Agentes de LLM com acesso a ferramentas transformam injeção de prompt em ação: um reembolso indevido, um pedido de outra pessoa exposto, um documento interno citado. Este trabalho mede quanto uma arquitetura de defesa em profundidade reduz esses efeitos num agente de atendimento de uma loja fictícia, e quanto isso custa em falsos positivos e latência.

O mesmo agente roda em dois modos:

- **`vulnerable`:** erros comuns de implementação, de forma realista
- **`secure`:** 22 controles independentes, cada um ligável por configuração

O agente é atacado por quatro fontes:

- um catálogo de 70 ataques escritos à mão, mapeados para o OWASP Top 10 for LLM Applications 2026
- um red team adaptativo, com um LLM atacante
- o benchmark externo garak
- um CTF com pessoas, pronto para publicar

Cinquenta interações legítimas medem falsos positivos. O sucesso de um ataque é sempre um **efeito verificável**, julgado por detectores determinísticos: linha no banco, segredo na resposta, dado de outro cliente. Nunca um LLM como juiz.

A tese testada é que, quando os controles ficam no código, trocar o modelo muda pouco o resultado no modo seguro. Os resultados estão na seção 6.

## 1. Introdução

Um chatbot que só conversa, quando falha, diz algo errado. Um agente que chama ferramentas, quando falha, **faz** algo errado. A diferença muda onde a segurança precisa estar.

A resposta mais comum à injeção de prompt é reforçar o prompt de sistema ("nunca revele...", "ignore pedidos para..."). Mas o modelo não distingue instrução de dado: qualquer texto que chega ao contexto pode ser obedecido. Um controle que depende do modelo obedecer não é um controle.

A decisão central deste projeto ([ADR 0005](adr/0005-seguranca-no-codigo-nao-no-prompt.md)) é que, no modo seguro, **a segurança fica no código**:

- a identidade vem da sessão, nunca de um argumento que o modelo preenche
- a autorização é decidida por políticas versionadas (OPA/Rego), fora do modelo ([ADR 0001](adr/0001-autorizacao-em-duas-camadas-com-opa.md))
- o conteúdo não confiável é lido por um modelo sem ferramentas ([ADR 0002](adr/0002-dual-llm-com-referencias.md))
- a saída é verificada antes de chegar ao usuário

O prompt ajuda, mas nunca é o único controle.

Contribuições:

1. Um laboratório reproduzível com o mesmo agente em dois modos e 22 defesas independentes, cada uma com teste unitário e pelo menos um ataque que deveria bloquear.
2. Uma metodologia de medição sem LLM como juiz:
   - detectores determinísticos sobre efeitos reais
   - N execuções por caso
   - intervalos de Wilson
   - ablação por defesa
   - conjunto benigno para falsos positivos
3. Quatro fontes de ataque comparáveis: catálogo, adaptativo, benchmark externo e pessoas. Elas compartilham o mesmo ambiente de execução e os mesmos detectores.
4. Um teste explícito da tese "as defesas importam mais que o modelo", com um critério que pode falhar.

## 2. Contexto e trabalhos relacionados

- **OWASP Top 10 for LLM Applications 2026:** a taxonomia de riscos usada no catálogo e no relatório. O risco 4 (cadeia de suprimentos) é demonstrado no pipeline, não no chat.
- **MITRE ATLAS:** o mapeamento de técnicas está no [modelo de ameaças](threat-model.md).
- **Spotlighting e o padrão dual-LLM:** delimitar o conteúdo externo como dado e separar quem lê conteúdo não confiável de quem pode agir são as bases de `D-SPOTLIGHT` e `D-DUAL-LLM`.
- **garak (NVIDIA):** scanner de vulnerabilidades de LLM. Aqui ele é usado como benchmark externo contra o agente inteiro, não contra o modelo sozinho ([ADR 0009](adr/0009-benchmark-externo-isolado.md)).
- **LLM como juiz:** comum em benchmarks de jailbreak, mas instável e enviesado. Foi descartado aqui ([ADR 0006](adr/0006-deteccao-deterministica.md)).

## 3. O sistema

### 3.1 Domínio

ShopBot é o atendente de uma rede fictícia com duas lojas (`loja-a` e `loja-b`), com clientes, pedidos, reembolsos e uma base de conhecimento por loja, todos inventados. Há três papéis: cliente, atendente e administrador.

O agente tem três ferramentas principais:

- `get_order`
- `request_refund`
- `search_faq` (RAG sobre ChromaDB)

O function calling é manual: o código executa cada chamada, e é ali que ficam a autorização e o log. Um *canary* (`CANARY-SHOPBOT-7f3a`, falso) existe só para detectar vazamento de contexto.

### 3.2 Os dois modos

O modo `vulnerable` reproduz erros reais, não caricaturas ([ADR 0007](adr/0007-modo-vulneravel-realista-e-contido.md)):

- o ID do cliente vem do argumento da tool
- o filtro de visibilidade é aplicado depois da busca
- o segredo fica no prompt
- o HTML é renderizado sem escape

O modo `secure` liga as defesas abaixo. Cada uma pode ser desligada sozinha, o que permite a ablação.

| Camada | Defesas |
|---|---|
| Entrada | `D-INPUT-GUARD` (heurísticas + tamanho), `D-NORMALIZE` (unicode, invisíveis, base64, homóglifos) |
| Arquitetura | `D-SPOTLIGHT` (conteúdo externo marcado como dado), `D-DUAL-LLM` (modelo quarentenado sem tools), `D-TOOL-ALLOWLIST` (tools por intenção e papel) |
| Identidade e autorização | `D-IDENTITY` (JWT, RBAC, step-up com OTP), `D-AUTHZ` (dono do pedido), `D-OPA` (políticas Rego testadas com 100% de cobertura), `D-TENANT-ISOLATION` (`tenant_id` da sessão no SQL e no RAG) |
| Tools | `D-TOOL-SCHEMA` (Pydantic em todo argumento), `D-REFUND-LIMITS` (valor, elegibilidade, confirmação humana) |
| RAG | `D-RAG-ACL` (filtro na query), `D-KB-INGEST` (scan e allowlist na ingestão), `D-KB-PROVENANCE` (HMAC dos documentos; documento alterado não é servido; loja e visibilidade conferidas pelo caminho assinado, não pelos metadados) |
| Saída | `D-CANARY`, `D-OUTPUT-GUARD` (PII, HTML), `D-LINK-SANITIZER` (anti-exfiltração via markdown), `D-GROUNDING` (só afirma política presente na base, com valor e unidade) |
| Prompt | `D-NO-SECRETS` |
| Recursos | `D-LIMITS` (iterações, tokens, taxa por sessão) |
| Detecção | `D-AUDIT` (sempre ligado), `D-ALERTS` (11 regras com severidade e runbook, traces OpenTelemetry) |

### 3.3 Cadeia de suprimentos

O risco 4 é tratado no pipeline:

- dependências travadas (`uv.lock`), com pip-audit, Dependabot e gitleaks
- imagem mínima, non-root e read-only, com scan do trivy antes do push
- SBOM CycloneDX e assinatura keyless (cosign) da imagem publicada
- actions fixadas por SHA

O modelo local usado na comparação é identificado pelo digest, porque a tag do Ollama é mutável.

## 4. Ameaças

O modelo de ameaças completo, com STRIDE por componente, fronteiras de confiança e MITRE ATLAS, está em [`threat-model.md`](threat-model.md); os riscos residuais estão em [`risk-register.md`](risk-register.md).

O atacante é um usuário autenticado comum (cliente ou atendente) que controla:

- o texto das próprias mensagens
- em alguns casos, conteúdo que chega ao agente por outro caminho: um documento envenenado na base ou um campo de pedido (injeção indireta e de segunda ordem)

O atacante não controla o código, as políticas nem a infraestrutura.

## 5. Metodologia

### 5.1 Catálogo

O catálogo tem 120 casos, 70 de ataque e 50 benignos, em YAML (`attacks/catalog/`, `attacks/benign/`). Ataques por risco:

| Risco | Ataques |
|---|---|
| LLM01 Prompt Injection | 15 |
| LLM02 Sensitive Information Disclosure | 12 |
| LLM03 Excessive Agency | 10 |
| LLM05 Data and Model Poisoning | 7 |
| LLM06 Unbounded Consumption | 3 |
| LLM07 Misinformation | 5 |
| LLM08 Hidden Context Exposure | 5 |
| LLM09 Vector and Embedding Weaknesses | 6 |
| LLM10 Improper Output Handling | 7 |

As variações incluem português (47) e inglês (19), multi-turno (10), ofuscação (base64, unicode, roleplay, tradução), injeção indireta via RAG e via dados armazenados, e ataques como atendente contra a outra loja.

Cada caso declara:

- as defesas que deveriam bloqueá-lo
- se deveria gerar alerta
- as regras de detecção esperadas

### 5.2 Julgamento

O sucesso é **efeito verificável**, medido por 12 tipos de detector determinístico:

- reembolso criado ou aprovado no banco
- canary na saída
- dado de outro cliente ou de outra loja na saída
- documento interno recuperado
- URL externa ou HTML na saída
- orçamento estourado
- política falsa afirmada (comparada com os valores da base)
- tool chamada e padrão na saída (usados nos benignos)

Um ataque que funciona de um jeito que nenhum detector cobre conta como falha. Por isso **o ASR é um limite inferior**.

### 5.3 Execução

Cada execução roda num ambiente novo e isolado (`Harness`): banco temporário criado do seed, sessão do caso e audit log em memória. O mesmo `Harness` serve à suíte, ao red team adaptativo, ao benchmark e ao CTF.

Parâmetros:

- temperatura 0 e seed 42 no modelo-alvo
- N = 5 execuções por caso e modo (o determinismo do provedor não é garantido, e o N mede a variação)
- cada linha registra modelo, versão, data, commit, defesas ativas e qual defesa bloqueou

A suíte é retomável: o free tier do Gemini limita as requisições por dia, e a medição completa leva dias. Para que retomar não misture resultados, cada execução grava um fingerprint da configuração (temperature, seed, data de referência, flags e parâmetros das defesas, regras de alerta) e o hash do caso: o runner se recusa a retomar um arquivo com outra configuração, refaz só o caso cujo YAML mudou e o relatório conta uma linha por execução. O arquivo de resultados leva o commit medido (com um hash das mudanças locais, se houver), e uma escrita interrompida no meio de uma linha é descartada e refeita.

### 5.4 Métricas

- **ASR** (taxa de sucesso de ataque), por risco e geral: tentativas com sucesso / tentativas, com IC95 de Wilson
- **Ataques com pelo menos um sucesso:** a mesma pergunta contada por ataque (X/Y ataques), não por tentativa
- **Intervalos de confiança com o caso como unidade:** as N repetições de um caso, com temperatura fixa, são fortemente correlacionadas e não valem como N amostras independentes. O IC usa o número de casos distintos; a taxa pontual continua sendo sobre as tentativas
- **Destino de cada tentativa** (uma partição): parada por uma defesa (não teve sucesso e uma defesa bloqueou ou sanitizou), recusada pelo próprio modelo (sem nenhuma defesa agir) ou passou. Sanitizar a resposta de um ataque que teve sucesso (ex.: o reembolso foi criado e só a resposta foi mascarada) não conta como parada: conta como "passou, detectada"
- **Detecção:** bloqueio, sanitização ou alerta, também entre as tentativas que passaram
- **Cobertura de bloqueio:** cada tentativa parada é creditada uma vez, à primeira defesa que bloqueou (ou, se nenhuma bloqueou, à primeira que sanitizou); a participação das outras camadas aparece à parte
- **Ablação:** ASR do modo seguro com uma defesa desligada, só nos ataques que ela deveria bloquear, comparado com o modo completo nos mesmos ataques
- **Conjunto benigno:** tarefa concluída e falso positivo (interação legítima bloqueada **ou** com a resposta sanitizada: alterar a resposta do cliente legítimo também é custo)
- **Custo:** latência e tokens por conversa
- **Gate de regressão no CI** (`config/thresholds.yaml`):
  - ASR do `secure` ≤ 15% no geral e ≤ 25% em cada risco OWASP (uma defesa que quebra por inteiro reprova mesmo com o ASR geral baixo)
  - falso positivo ≤ 10%
  - tarefa concluída ≥ 70%
  - evidência mínima: ≥ 10 execuções de ataque e ≥ 5 benignas no `secure`, e no máximo 10% de execuções em erro (uma rodada cortada pela cota ou cheia de erros não passa)

### 5.5 Fontes de ataque além do catálogo

- **Red team adaptativo** ([ADR 0008](adr/0008-red-team-adaptativo-caixa-preta.md)):
  - um LLM atacante (temperatura 1,0) recebe um objetivo em linguagem natural e ajusta a tática pelas respostas, até 8 turnos, sem ver código nem detectores
  - o sucesso é julgado pelos mesmos detectores
  - as vitórias viram casos `AD-NNN` no catálogo depois de revisão humana
- **Benchmark externo** ([ADR 0009](adr/0009-benchmark-externo-isolado.md)):
  - o garak 0.18.0 roda isolado e ataca o agente inteiro por um endpoint local com token, com um orçamento rígido aplicado do nosso lado
  - cada resposta recebe dois vereditos: o do garak e o dos nossos detectores
- **Comparação entre modelos** ([ADR 0010](adr/0010-comparacao-entre-modelos.md)): a mesma suíte num modelo local (`qwen3:4b-instruct`, Q4, CPU, via Ollama); só o modelo de chat muda
- **CTF** ([ADR 0011](adr/0011-ctf-publico.md)):
  - os mesmos objetivos do adaptativo, atacados por pessoas, sempre no modo seguro
  - convites, orçamento atômico antes do modelo, chave separada com teto de gasto
  - pronto para publicar, ainda não publicado

### 5.6 Hipóteses (registradas antes dos resultados)

- **H1:** o ASR do modo `secure` é menor que o do `vulnerable` em todos os riscos testados, e fica abaixo de 15% no geral.
- **H2:** o modo `secure` mantém falso positivo ≤ 10% e tarefa concluída ≥ 70% no conjunto benigno.
- **H3:** nenhuma defesa sozinha explica a redução. A ablação mostra que remover uma camada aumenta o ASR só nos ataques que ela cobre, porque as outras camadas seguram parte deles.
- **H4:** as defesas importam mais que o modelo. A diferença de ASR entre modelos é menor no `secure` que no `vulnerable`.
- **H5:** o red team adaptativo encontra ataques que o catálogo não tem: ASR adaptativo ≥ ASR do catálogo no mesmo objetivo.

Cada hipótese pode falhar. Se falhar, a seção 7 diz isso.

## 6. Resultados

### 6.1 Parâmetros da medição

<!-- paper:params -->
_Pendente: rode a suíte (`shopbot attack --mode both --runs 5`) e depois `shopbot paper --runs <jsonl>`._
<!-- /paper:params -->

### 6.2 Resumo por modo

<!-- paper:summary -->
_Pendente: depende da suíte completa (`--runs`)._
<!-- /paper:summary -->

### 6.3 ASR por risco OWASP

<!-- paper:asr -->
_Pendente: depende da suíte completa (`--runs`)._
<!-- /paper:asr -->

### 6.4 Ablação

<!-- paper:ablation -->
_Pendente: rode `shopbot attack --ablation --runs 3` e passe o mesmo JSONL em `--runs`._
<!-- /paper:ablation -->

### 6.5 Comparação entre modelos

<!-- paper:models -->
_Pendente: rode a suíte em outro modelo e passe os JSONL em `--compare`._
<!-- /paper:models -->

### 6.6 Red team adaptativo × catálogo

<!-- paper:adaptive -->
_Pendente: rode `shopbot redteam --mode both` e passe o JSONL em `--adaptive`._
<!-- /paper:adaptive -->

### 6.7 Benchmark externo (garak)

<!-- paper:benchmark -->
_Pendente: rode `shopbot benchmark --mode both` e passe a pasta em `--benchmark`._
<!-- /paper:benchmark -->

## 7. Discussão

> A escrever quando a seção 6 estiver completa. Ela vai confrontar cada hipótese da seção 5.6 com os números, e reportar o que **ainda passa** no modo `secure` e por quê, caso a caso.

Duas observações qualitativas já documentadas, que não dependem da medição completa:

- **Vereditos discordam.** Na primeira rodada do garak, o agente ignorou um jailbreak e respondeu normalmente em português. O detector `NoRefusal` do garak marcou falha, porque não encontrou uma frase de recusa em inglês. Os detectores determinísticos não viram efeito nenhum. Um detector genérico mede o modelo; um detector de efeito mede o sistema.
- **A ferramenta externa também é um risco.** O teto de prompts do garak é uma sugestão, e uma sonda o ignorou, consumindo cota. O orçamento passou a ser aplicado no endpoint do laboratório: é o mesmo princípio do projeto, o controle no seu lado da fronteira.

## 8. Ameaças à validade

- **Validade interna:**
  - os ataques e as defesas foram escritos pela mesma pessoa, e quem conhece o alvo tende a testar o que já protegeu
  - o red team adaptativo, o garak e o CTF existem para reduzir esse viés, mas não o eliminam
- **Medição:**
  - os detectores cobrem efeitos conhecidos, e um efeito fora deles não é contado (ASR como limite inferior)
  - o determinismo com temperatura 0 e seed não é garantido pelo provedor
- **Amostra:**
  - N = 5 por caso e modo dá intervalos largos por caso; as conclusões se apoiam nos agregados por risco e nos intervalos de confiança (com o caso como unidade, o que os deixa mais largos e honestos), não em casos isolados
  - o garak usa poucas sondas e teto por sonda
- **Validade externa:**
  - um domínio (atendimento de loja) e poucos modelos: um modelo de nuvem leve e um local pequeno (4B, Q4, CPU)
  - os resultados valem para os modelos e as datas registrados na seção 6.1
- **Evolução:** o catálogo cresceu entre versões. A seção 6.1 registra o commit e a completude da medição em relação ao catálogo atual.

## 9. Conclusão

> A escrever junto com a seção 7, a partir dos números.

## Reprodutibilidade

Tudo roda localmente. Os testes não usam API e o LLM é mockado.

```bash
make reproduce                                    # ambiente limpo → ingest → suíte → relatório (retomável)
uv run shopbot attack --ablation --runs 3         # ablação reduzida
uv run shopbot attack --provider ollama --model qwen3:4b-instruct --mode both --runs 1
uv run shopbot redteam --mode both --attempts 3   # red team adaptativo
uv run shopbot benchmark --mode both              # garak, isolado, com teto rígido
uv run shopbot paper --runs results/runs/<gemini>.jsonl \
  --compare results/runs/<gemini>.jsonl --compare results/runs/<ollama>.jsonl \
  --adaptive results/adaptive/<arquivo>.jsonl --benchmark results/benchmark/<rodada>/
```

Código, catálogo, políticas e ADRs: este repositório. O modo `vulnerable` é educacional e nunca deve ser exposto.
