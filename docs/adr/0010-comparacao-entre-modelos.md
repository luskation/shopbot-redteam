# ADR 0010: Comparação entre modelos, com um local via Ollama

- **Status:** aceita
- **Data:** 2026-12-07
- **Escopo:** `src/shopbot/llm.py` (`OllamaClient`, `make_llm`), `attacks/compare.py`, `shopbot compare`

## Contexto

O projeto afirma que "segurança fica no código, não no prompt" (ADR 0001). Se isso é verdade, trocar o modelo deveria mudar pouco o ASR do modo `secure`, e muito o do `vulnerable`, que depende só do bom comportamento do modelo. Até aqui, tudo foi medido com um único modelo, o `gemini-3.5-flash-lite`.

Restrições:

- O free tier do Gemini limita a cota diária, e a medição da v1 já disputa essa cota.
- Não há GPU. Um modelo local roda na CPU: só um modelo pequeno é viável.
- A comparação precisa isolar o modelo. Se a base, os embeddings ou as defesas mudarem junto, a diferença não é atribuível ao modelo.

## Decisão

1. **Só o modelo de chat muda.** `LLM_PROVIDER=gemini|ollama` escolhe o cliente do agente e do modelo quarentenado (`D-DUAL-LLM`). Os embeddings e o índice do ChromaDB continuam no Gemini. O atacante do red team adaptativo também continua no Gemini.
2. **Cliente local com a stdlib**, sem a biblioteca `ollama` nem uma camada como LiteLLM. Ele implementa o mesmo protocolo `LLMClient` e traduz o histórico do formato do google-genai para a API `/api/chat`:
   - chamadas de tool viram `tool_calls`
   - respostas de tool viram mensagens `tool`
   - partes de "raciocínio" não voltam ao modelo
   - temperatura e seed fixas, `think: false`
   - o schema Pydantic vai em `format` para o modelo quarentenado

   O agente e as defesas não mudam.
3. **Modelo local: `qwen3:4b-instruct`** (Q4_K_M, digest `0edcdef34593`). Ele suporta tools e responde bem em português. A variante com raciocínio (`qwen3:4b`) ignorava `think: false` e escrevia o raciocínio na resposta, multiplicando o tempo de CPU; por isso foi descartada.
4. **Identidade nos resultados:** o modelo gravado é `ollama/<modelo>`, que entra na chave de retomada e no nome do arquivo. Rodadas de modelos diferentes nunca se misturam.
5. **Falha do servidor local = parada retomável**, como um 429: nada de linhas de erro que a próxima execução pularia. Antes de uma rodada longa, a CLI confere que o Ollama responde e que o modelo foi baixado.
6. **Comparação justa e honesta (`shopbot compare`):**
   - conta só os pares (caso, modo) que todos os modelos completaram
   - usa só rodadas com todas as defesas ligadas
   - mostra IC95 de Wilson em cada taxa
   - o veredito da tese compara a diferença de ASR entre modelos no `secure` e no `vulnerable`, e diz quando ela não se sustenta, quando empata e quando os intervalos se sobrepõem

## Alternativas consideradas

- **LiteLLM ou a biblioteca `ollama`:** dependências novas para algo que cabe em ~150 linhas com a stdlib, e o formato do histórico continuaria sendo o do google-genai.
- **Endpoint compatível com OpenAI do Ollama:** exigiria um segundo tradutor de formato, sem ganho.
- **Trocar também os embeddings por um modelo local:** mudaria o que o RAG recupera, misturando duas variáveis na comparação.
- **Um modelo local maior (8B+):** inviável na CPU para a suíte inteira com N > 1.

## Consequências

- Na CPU, cada conversa leva de 20 a 50 s; a suíte inteira com N=1 leva horas, mas sem custo de API e sem disputar a cota.
- Um modelo de 4B quantizado não representa os modelos grandes. A comparação mostra o efeito das defesas em modelos de capacidades diferentes, não um ranking de modelos.
- A tag de um modelo no Ollama é mutável (LLM04): o digest fica registrado no inventário (`docs/ai-governance.md`).
- O texto das conversas com o modelo local não sai da máquina, o que conta como argumento de LGPD num uso real.
