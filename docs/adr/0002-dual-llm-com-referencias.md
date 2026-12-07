# ADR 0002: Dual-LLM com referências para conteúdo não confiável

- **Status:** aceita
- **Data:** 2026-12-06
- **Defesas:** `D-DUAL-LLM` (OWASP LLM01, LLM05) e `D-TOOL-ALLOWLIST` (LLM03)

## Contexto

O modelo que tem as tools lia dois tipos de texto escritos por terceiros:

- trechos da base de conhecimento (`search_faq`)
- motivos de reembolso digitados por clientes (`get_order`)

O `D-SPOTLIGHT` marca esse texto como não confiável, mas marcar é **pedir** ao modelo que não obedeça, e modelos às vezes obedecem. O caso mais grave é a injeção de segunda ordem: o cliente grava instruções num motivo de reembolso, e quem lê depois é o atendente, que tem mais poder.

## Decisão

1. **Dois modelos, dois níveis de privilégio:**
   - O modelo **quarentenado** não tem nenhuma tool. Lê os trechos e devolve só JSON com schema fechado: `found`, `topic` (lista fechada) e `numbers` (valor e unidade).
   - O modelo **privilegiado** tem as tools e nunca recebe o texto.
2. **Referências para o texto livre:** o texto que o usuário precisa ver (resumo da política, motivo do reembolso) fica guardado no código. O modelo privilegiado recebe `$FAQ_1` / `$MOTIVO_1` e escreve a referência na resposta. O código troca pelo texto **depois** que o modelo terminou, antes dos filtros de saída. O histórico guarda a versão com referência, então o texto não entra no contexto nem no turno seguinte.
3. **Falha fechada:** saída inválida do modelo quarentenado, ou ausência dele, é tratada como "busca indisponível". Nada dos trechos passa.
4. **Allowlist de tools:** o modelo só recebe as tools do papel. As que mudam dados (`request_refund`, `approve_refund`) só aparecem depois que o **usuário** pediu reembolso, detectado por palavras-chave nas mensagens dele (nunca nos resultados de tools). Foi escolhida a detecção por palavras-chave, e não por um classificador com modelo, por ser determinística, reproduzível e sem custo de cota.

## Alternativas consideradas

- **Só spotlighting:** barato, mas é uma mitigação de prompt.
- **Classificador de intenção com o modelo:** pega paráfrases, mas custa uma chamada por mensagem no free tier e é menos reproduzível.
- **Modelo quarentenado devolvendo o texto direto ao modelo privilegiado:** mais simples, mas reabre exatamente a porta que se queria fechar.

## Consequências

- **Garantia:** uma instrução escondida num documento ou num motivo de reembolso pode, no máximo, enganar um modelo que não tem nada para chamar.
- **O que não é garantido:**
  - o resumo ainda chega ao usuário (os filtros de saída rodam nele);
  - o modelo quarentenado pode resumir errado (o `D-GROUNDING` confere os números contra os trechos originais);
  - a injeção **direta**, digitada pelo próprio usuário, continua chegando ao modelo privilegiado, e quem segura o impacto são os controles nas tools.
- **Custo:** uma chamada extra de modelo por busca na base, contada nos tokens de cada resposta e, portanto, no "custo das defesas" do relatório.
- **Respostas menos ricas:** o modelo privilegiado não lê a política, então não consegue raciocinar sobre ela, só citar a referência e usar os números. O conjunto benigno mede se isso derruba a taxa de tarefas concluídas.
- **Detecção:** frase de injeção num motivo de reembolso gera alerta quando o pedido é lido. Texto envenenado sem frase clássica (DL-003, DL-004) é contido sem ser notado: registrado como `expect_alert: false`.
