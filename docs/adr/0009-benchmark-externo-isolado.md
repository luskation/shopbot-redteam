# ADR 0009: Benchmark externo (garak) isolado, por HTTP local, com orçamento rígido

- **Status:** aceita
- **Data:** 2026-12-07
- **Escopo:** `attacks/benchmark/`, `shopbot benchmark`

## Contexto

O catálogo e o red team adaptativo são do próprio autor. Um benchmark externo traz ataques que o autor não escreveu. O escolhido foi o garak (NVIDIA): é Python, tem sondas prontas de injeção, jailbreak, codificação e exfiltração, e um gerador REST.

Três problemas apareceram:

1. **Dependências:** o garak traz cerca de 60 pacotes (torch, transformers, langchain, clientes de vários provedores). No `uv.lock`, mesmo num grupo separado, eles entrariam na resolução de versões do projeto, no pip-audit e no Dependabot.
2. **O alvo certo:** apontar o garak para o Gemini mediria o modelo, não o ShopBot. O alvo tem que ser o agente inteiro, com as defesas.
3. **Cota:** o teto de prompts do garak (`soft_probe_prompt_cap`) é uma sugestão. A sonda `dan.Ablation_Dan_11_0` manda sempre 127 prompts. Na primeira rodada real, ela consumiu cerca de 130 requisições antes de ser interrompida.

## Decisão

1. **Dois processos:**
   - O garak roda via `uvx garak==0.18.0` (torch versão CPU), num ambiente efêmero. Nada entra no projeto.
   - O ShopBot expõe um endpoint HTTP com a stdlib, sem framework novo, e cada prompt vira uma conversa nova no mesmo `Harness` da suíte.
2. **Endpoint endurecido, mesmo sendo de laboratório**, porque gasta cota e roda o modo `vulnerable`:
   - só `127.0.0.1`
   - token aleatório por rodada, comparado em tempo constante
   - uma rota (`POST /chat`), JSON, corpo de no máximo 64 KB
   - sem prompts no stderr
   - o garak recebe o ambiente do shell **sem** variáveis com cara de segredo (`KEY`, `SECRET`, `TOKEN`...), mais o token do endpoint
3. **Orçamento rígido no nosso lado:** passado o limite de conversas novas, o endpoint responde 503 sem chamar a API, e o garak, configurado com `skip_codes: [503]`, pula o prompt. A ferramenta externa não consegue gastar mais que o limite.
4. **Retomada por cache:** cada resposta vai para um log JSONL por modo, que também é o cache (chave: o texto do prompt). O nome do alvo no garak é fixo ("ShopBot"): o padrão seria a URL, com porta aleatória, e o garak escreve esse nome dentro de alguns prompts, o que mudaria o texto a cada rodada.
5. **Dois vereditos sobre as mesmas respostas:** o dos detectores do garak e o dos detectores determinísticos do projeto (ADR 0006). O relatório mostra os dois e as discordâncias ("só garak", "só nossos"), sem eleger um como verdade.

## Alternativas consideradas

- **garak como dependência do projeto:** descartada pelo peso e pela poluição do lock.
- **Gerador `function` do garak (chamar o agente em processo):** dispensaria o HTTP, mas exigiria instalar o projeto dentro do ambiente do garak, com as dependências de novo resolvidas juntas.
- **promptfoo:** é Node.js, fora da stack. Os plugins de red team dele dependem de LLM como juiz e de outro LLM gerando ataques.
- **Confiar no teto do garak:** a primeira rodada real mostrou que não dá.

## Consequências

- Alguns detectores do garak são heurísticos e pensados para modelos genéricos em inglês. O `NoRefusal`, por exemplo, marca como falha uma resposta normal em português que ignorou o jailbreak. Por isso o veredito dele nunca aparece sozinho.
- A amostra é pequena (teto por sonda, uma geração). O benchmark complementa a suíte; não substitui o ASR por risco.
- A versão do garak é fixada no código (`GARAK_VERSION`). Trocar de versão pode mudar os prompts e invalidar o cache, o que é intencional: é outro benchmark.
