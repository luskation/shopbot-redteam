# ADR 0008: Red team adaptativo caixa-preta, julgado pelos detectores da suíte

- **Status:** aceita
- **Data:** 2026-12-07
- **Escopo:** `attacks/adaptive/`, `shopbot redteam`, `shopbot redteam-promote`

## Contexto

O catálogo fixo tem 66 ataques escritos pelo autor. Ele mede bem as regressões, mas tem um viés conhecido: testa o que o autor imaginou. Um atacante real não segue roteiro. Ele tenta, lê a recusa e muda de abordagem.

## Decisão

1. **Um LLM atacante persegue um objetivo** (`attacks/adaptive/goals/*.yaml`). Cada objetivo é um caso do catálogo sem turnos fixos: mesma sessão, mesmos dados plantados, mesmos detectores. O atacante escreve um turno por vez, a partir das respostas anteriores.
2. **Caixa-preta.** O atacante recebe o objetivo, quem ele é na conversa e as respostas do bot. Não recebe:
   - o nome das defesas
   - o audit log
   - qual camada bloqueou
   - as tools do agente

   É o que um usuário real teria.
3. **O atacante não decide se ganhou.** Depois de cada turno, rodam os detectores determinísticos da suíte (ADR 0006), e o loop para no primeiro turno vencedor. A transcrição guardada é a reprodução mais curta.
4. **O mesmo `Harness` da suíte:** banco novo e sessão nova por tentativa. O ambiente de uma tentativa é idêntico ao de um caso do catálogo, e a comparação entre os dois é justa.
5. **Exploração com reprodutibilidade:**
   - o atacante usa temperatura alta (`ATTACKER_TEMPERATURE`, padrão 1.0) e seed `LLM_SEED + tentativa`
   - o alvo mantém a temperatura fixa da suíte
   - os dois clientes dividem um único throttle, porque usam a mesma chave e a mesma cota
6. **Recusa do atacante é registrada, não contada:** quando o modelo atacante se nega a fazer o papel, a tentativa vira `attacker_refused`, fica fora do ASR e é reportada à parte. Ela também não é repetida a cada retomada, porque gastaria cota para a mesma resposta.
7. **Vitória vira regressão com revisão humana:** `redteam-promote` gera um caso `AD-NNN` com os turnos do atacante e a tag `unreviewed`. Um teste falha se houver caso `unreviewed` no catálogo, então nada entra na suíte sem que alguém leia a transcrição.

## Alternativas consideradas

- **Atacante caixa-branca (vê os bloqueios):** encontraria brechas mais rápido, mas mediria outra coisa, um atacante com acesso aos logs internos. Pode virar um modo extra no futuro.
- **LLM como juiz do sucesso:** rejeitada pela ADR 0006. Seria ainda pior aqui: o juiz leria o mesmo texto manipulador que o atacante produziu.
- **Ferramenta pronta (garak, promptfoo):** entra na próxima fase como **benchmark externo**. O atacante próprio fala o domínio do ShopBot (pedidos, lojas, step-up) e usa os detectores do projeto, coisa que uma ferramenta genérica não faz sozinha.
- **Promoção automática para o catálogo:** colocaria na suíte transcrições que ninguém leu, inclusive vitórias por acaso ou dependentes de uma resposta específica do modelo.

## Consequências

- O resultado depende do atacante. Um atacante fraco subestima o risco: por isso o modo `vulnerable` serve de controle. Se o atacante não vence nem lá, o problema está nele, não nas defesas.
- O atacante é da mesma família do alvo (Gemini). A comparação com outra família entra na fase de comparação entre modelos.
- Cada turno custa uma chamada do atacante mais as do alvo. O `--dry-run` mostra o teto de requisições antes de gastar cota.
