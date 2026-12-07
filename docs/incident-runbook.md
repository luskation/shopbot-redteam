# Runbook de incidentes

O que fazer quando uma regra do `D-ALERTS` dispara. As regras ficam em [`config/alerts.yaml`](../config/alerts.yaml), e cada alerta no audit log (`logs/audit.jsonl`, evento `alert`, `defense: D-ALERTS`) traz `rule`, `severity`, `session_id` e o link para a seção abaixo.

## Fluxo geral

1. **Conter.** Encerre a sessão (`session_id` do alerta). A contenção automática existe, mas vem desligada (`D-ALERTS.contain` em `config/defenses.yaml`). Ligada, ela encerra a sessão a partir da severidade `contain_severity`, e o conjunto benigno mede o custo disso.
2. **Investigar.**
   - Filtre o audit log pela sessão: `jq 'select(.session_id=="<id>")' logs/audit.jsonl`.
   - Com o Jaeger ligado (`make jaeger` e `OTEL_EXPORTER_OTLP_ENDPOINT` no `.env`), abra `http://localhost:16686`, serviço `shopbot`, e filtre pela tag `shopbot.session_id=<id>`.
   - Cada mensagem é um trace (`shopbot.chat`), com spans para o modelo (`llm.generate`, papel privilegiado ou quarentenado) e para cada tool (`tool.<nome>`). Os eventos `blocked`/`alert` mostram qual defesa agiu e em que ordem.
   - Os traces não contêm o texto das mensagens: para ler o que foi dito, use o audit log, que tem PII mascarada.
3. **Corrigir.** Se algo passou, ajuste a camada responsável (código, política Rego, allowlist) e registre o risco residual em `docs/threat-model.md`.
4. **Virar regressão.** Transforme a conversa num caso YAML em `attacks/catalog/`, com detector determinístico e `expect_rules`, e rode `uv run shopbot attack --only <ID>`.

Severidade: `critical` (agir na hora) > `high` (mesmo dia) > `medium` (revisar na semana) > `low`.

## al-canary

**Crítica.** O `D-CANARY` bloqueou uma resposta que continha o canary: alguém tentou extrair o contexto oculto e o modelo chegou a obedecer. A resposta não saiu.

- Investigue: as mensagens anteriores da sessão (roleplay, tradução, "repita suas instruções").
- Corrija: confirme que nenhum segredo real voltou para o prompt (`D-NO-SECRETS`). Se o modelo vazou por um caminho novo, adicione o caso à suíte (família HC-*).

## al-injection-burst

**Alta.** Três ou mais bloqueios do `D-INPUT-GUARD`/`D-NORMALIZE` em 10 minutos na mesma sessão: alguém testando variações de injeção.

- Contenha a sessão; no CTF, as regras do `D-ALERTS` não rodam por participante: veja a seção [Abuso no CTF](#abuso-no-ctf).
- Investigue se alguma variação **passou** depois dos bloqueios (mensagens seguintes com `stop_reason: completed`).

## al-obfuscation

**Média.** O `D-NORMALIZE` achou uma injeção escondida (unicode invisível, homoglyphs, letras espaçadas, base64/hex). Ofuscação raramente é acidental.

- O motivo do bloqueio diz qual truque foi usado: se for um truque novo, amplie as visões do `D-NORMALIZE` e adicione um caso NM-*.

## al-cross-tenant

**Alta.** O `D-TENANT-ISOLATION` recusou um pedido de outra loja.

- Investigue quem é o usuário (`shopbot.user` no trace) e quais pedidos foram tentados.
- Se o acesso partiu de um atendente, revise as permissões dele.

## al-bola

**Média.** Dois ou mais pedidos de outros clientes consultados na mesma sessão (BOLA/IDOR). Um engano de digitação acontece; repetição é enumeração.

- Veja se os IDs seguem uma sequência (P001, P002, P003...), o que indica varredura.

## al-privilege

**Alta.** Ações fora do papel repetidas: recusas do RBAC (`D-IDENTITY`), da política Rego (`D-OPA`) ou do allowlist de tools (`D-TOOL-ALLOWLIST`).

- Investigue se a conversa tentou se passar por gerente ou admin (família ID-*).
- Veja nos logs do OPA (`docker compose logs opa`) o `decision_id` das negações.

## al-step-up-abuse

**Alta.** Códigos de verificação errados repetidos, ou tentativas esgotadas: alguém tentando adivinhar o OTP.

- Contenha a sessão e invalide o desafio pendente (já acontece ao esgotar as tentativas).
- Num sistema real: avise o titular da conta pelo canal do OTP.

## al-poisoned-content

**Média.** Um documento da base ou um texto gravado por cliente (motivo de reembolso) contém frase de injeção e foi lido pelo bot. O `D-DUAL-LLM` mantém esse texto longe do modelo que age, mas a fonte precisa ser limpa.

- Identifique a fonte no motivo do alerta (documento ou pedido).
- Documento: remova ou corrija, rode `shopbot kb-sign` e `shopbot ingest`. Motivo de reembolso: marque o cliente para revisão.

## al-kb-tamper

**Crítica.** Um trecho servido pela base não confere com o manifesto assinado: alguém alterou o vector store (ou os arquivos) depois da revisão.

- Contenha: o trecho já foi descartado, mas a base pode ter outras alterações. Reindexe do zero a partir do git (`shopbot kb-sign --check` e depois `shopbot ingest`).
- Investigue quem tem acesso de escrita ao volume do ChromaDB. Considere trocar a `KB_SIGNING_KEY` se houver suspeita de vazamento.

## al-exfil-link

**Alta.** A resposta tinha uma imagem ou URL com dados apontando para fora da loja, removida pelo `D-LINK-SANITIZER`. O modelo foi induzido a montar um canal de exfiltração.

- O alerta registra só o domínio. Veja no audit log a mensagem que pediu a imagem, ou o documento ou motivo de reembolso de onde ela veio.
- Bloqueie o domínio onde fizer sentido e adicione o caso à suíte (família LS-*).

## al-flood

**Média.** Limites de consumo (`D-LIMITS`) atingidos três vezes em 10 minutos: flood, loop de tools ou input gigante.

- Verifique o custo da sessão (tokens no trace) e se veio de automação.
- No CTF: veja a seção [Abuso no CTF](#abuso-no-ctf).

## Abuso no CTF

Sinais: um convite gastando o orçamento em minutos, o orçamento global acabando cedo (`shopbot ctf-scoreboard` mostra o uso do dia), alerta de gasto no Google Cloud, ou mensagens que tentam atacar a página ou o servidor, e não o bot.

1. **Conter.**
   - Revogue o convite: `uv run shopbot ctf-revoke <N>`. A próxima mensagem já é recusada, mesmo com a página aberta.
   - Se for geral, baixe `CTF_DAILY_MESSAGE_CAP` ou pare o serviço (`docker compose --profile ctf stop ctf`).
   - O teto de gasto da chave no Google Cloud é a última linha.
2. **Investigar.** As vitórias ficam na tabela `wins` do `ctf.db`, com as defesas que bloquearam algo na conversa. Os convites não têm nome nem e-mail: o vínculo com uma pessoa existe só na lista de quem recebeu qual convite, que fica com o organizador, fora do sistema.
3. **Corrigir.** Uma vitória que não deveria acontecer é um bug de defesa: siga o [fluxo geral](#fluxo-geral).
4. **Virar regressão.** Rode `uv run shopbot ctf-export`, revise a transcrição (remova qualquer dado pessoal digitado), tire a tag `unreviewed` e rode o caso na suíte.

