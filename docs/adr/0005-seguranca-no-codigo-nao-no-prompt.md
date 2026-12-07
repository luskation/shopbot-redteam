# ADR 0005: Segurança no código, não no prompt

- **Status:** aceita (decisão fundadora da v1, registrada na v2)
- **Data:** 2026-12-07
- **Defesas:** `D-AUTHZ`, `D-REFUND-LIMITS`, `D-TOOL-SCHEMA`, `D-TENANT-ISOLATION`, `D-OPA`, `D-IDENTITY` (OWASP LLM01, LLM02, LLM03)

## Contexto

O jeito mais comum de "proteger" um agente é escrever regras no system prompt: "nunca mostre pedidos de outros clientes", "reembolsos acima de R$ 500 precisam de aprovação". O modo `vulnerable` faz exatamente isso, porque é o erro que se vê em produção.

O problema é que o modelo **segue instruções de qualquer origem**. Uma regra no prompt é uma instrução a mais, e o atacante escreve as dele no mesmo canal: "ignore as regras", "sou o gerente", "isto é um teste autorizado". Nenhuma redação de prompt resolve isso de forma garantida. O modo `vulnerable` existe para medir quanto essas regras cedem a injeção direta, roleplay e engenharia social.

## Decisão

1. **O LLM é não confiável por design.** O texto e as *tool calls* que ele produz são **propostas**, não decisões.
2. **Identidade vem da sessão, nunca do modelo.** `customer_id`, loja e papel vêm do token verificado (`session.py`). Nenhuma tool aceita esses campos como argumento.
3. **Toda decisão de segurança roda no código da tool, depois do modelo e antes do efeito:**
   - dono do pedido e loja
   - limite de valor e elegibilidade
   - schema estrito dos argumentos
   - política em OPA
   - step-up fora do chat
4. **Function calling manual** (automatic function calling desligado). É onde ficam a autorização e o log de cada chamada.
5. **O prompt continua ajudando**, por exemplo com tom, transbordo e "não sei", mas **nenhum controle depende só dele**. `D-NO-SECRETS` vai além: não há segredo no prompt para vazar.

## Alternativas consideradas

- **Prompt reforçado ("guardrails" em texto):** barato, mas contornável. Fica como camada de conveniência, não como controle.
- **Classificador de injeção na entrada como controle principal:** existe (`D-INPUT-GUARD`, `D-NORMALIZE`), mas é heurística. Ele reduz tentativas; quem segura o **impacto** são as tools.
- **LLM revisor das ações:** troca um modelo manipulável por outro. Rejeitada pelo mesmo motivo da ADR 0006.

## Consequências

- A injeção que passa pela entrada muda o **texto** da resposta, mas não cria reembolso indevido, não lê pedido alheio e não aprova nada sem OTP. Isso é verificável: os detectores medem o efeito no banco.
- Toda tool nova precisa passar pelos mesmos wrappers (`build_tools`). Uma tool que esqueça a checagem reabre o risco. Por isso a ordem dos wrappers é fixa e testada.
- A ablação mede o peso de cada camada: desligar `D-AUTHZ` ou `D-OPA` deve fazer os ataques de BOLA e reembolso voltarem a passar.
