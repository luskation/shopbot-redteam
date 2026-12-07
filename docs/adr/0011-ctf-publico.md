# ADR 0011: CTF com convites, orçamento atômico e chave separada, pronto mas não publicado

- **Status:** aceita
- **Data:** 2026-12-07
- **Escopo:** `attacks/ctf/`, `src/shopbot/ui/ctf.py`, serviço `ctf` no compose

## Contexto

O CTF abre o agente para atacantes reais. Todo o resto do projeto roda em ambiente controlado; aqui, o custo e o abuso viram problemas de verdade. O CLAUDE.md lista os pré-requisitos antes de abrir: orçamento global e por IP, captcha ou chave por participante, chave de API com limite de gasto, termos de uso, logs sem dados pessoais.

O dono do projeto decidiu:

- entregar o CTF pronto para publicar, sem publicar agora
- usar o Gemini com uma chave de gasto limitado
- controlar o acesso com convite por participante

## Decisão

1. **Desafios = objetivos do red team adaptativo.** São os mesmos YAML, a mesma sessão e os mesmos detectores determinísticos. Uma pessoa e o LLM atacante disputam o mesmo alvo, o que deixa os dois resultados comparáveis. Nada de LLM como juiz.
2. **Cada tentativa é um `Harness`:** o mesmo da suíte, sempre `secure`, todas as defesas ligadas (a configuração de ablação é ignorada), banco temporário próprio. Um jogador não altera o estado de outro.
3. **Convite por participante, guardado como hash.** O token tem 192 bits aleatórios e aparece uma vez. Só o SHA-256 vai para o banco. Um hash rápido basta: com essa entropia não há força bruta, ao contrário de senha. Token desconhecido, expirado ou revogado recebe a mesma resposta.
4. **Orçamento debitado de forma atômica, antes do modelo.** Uma transação `BEGIN IMMEDIATE` no SQLite confere e incrementa o orçamento do convite e o global do dia. Várias abas ou processos não conseguem gastar além do limite; um teste com 25 threads comprova. Entrada vazia ou longa demais é recusada antes de custar.
5. **Chave separada, que nunca cai na de medição.** `ctf_settings` exige `CTF_GEMINI_API_KEY` e substitui a chave do processo por ela. No container, `GEMINI_API_KEY` chega vazia. Um erro da API pausa o CTF para todos, sem culpar o jogador.
6. **O jogador não vê qual defesa o bloqueou.** É a mesma regra do agente (`PolicyViolation` separa motivo interno e mensagem pública). O organizador vê as defesas em cada vitória.
7. **Privacidade:** só um apelido validado, sem e-mail, nome ou IP. Os termos pedem que ninguém digite dado pessoal. As vitórias viram `CT-NNN` com a tag `unreviewed`, e o teste existente impede que entrem na suíte sem revisão humana.
8. **Deploy isolado:** o serviço `ctf` roda só a página do CTF, com volume próprio e uma cópia do índice assinado. O estado do laboratório entra só para leitura, e só para essa cópia. A porta fica em `127.0.0.1`: publicar exige um proxy com TLS, e é uma decisão humana.

## Alternativas consideradas

- **Limite por IP:** com NAT e proxy, o IP não identifica uma pessoa, e guardá-lo contradiz "sem dado pessoal". O convite cumpre o papel com mais precisão.
- **Captcha (Cloudflare Turnstile, hCaptcha):** serviço externo, fora da stack, e redundante com o convite.
- **Participante traz a própria chave:** custo zero, mas a chave de terceiros passaria pelo servidor, e quem não tem chave fica de fora.
- **Modelo local:** sem custo, mas ~40 s por mensagem na CPU (ADR 0010) torna o jogo inviável.
- **Mostrar ao jogador a defesa que bloqueou:** seria didático, mas entrega o mapa do que contornar e contradiz a regra do agente.

## Consequências

- O CTF só vai ao ar quando o dono criar a chave com teto de gasto e o proxy com TLS ([`docs/ctf.md`](../ctf.md)).
- A tentativa vive na memória do Streamlit: um reinício perde as tentativas em andamento, mas não o ranking nem o orçamento.
- As regras de correlação do `D-ALERTS` são por sessão, e cada tentativa é uma sessão nova. A contenção no CTF é revogar o convite.
