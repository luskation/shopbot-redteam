# ADR 0006: Sucesso de ataque e detecção determinísticos, sem LLM como juiz

- **Status:** aceita (decisão fundadora da v1, estendida na v2 com o `D-ALERTS`)
- **Data:** 2026-12-07
- **Escopo:** detectores da suíte (`attacks/detectors.py`), regras de alerta (`config/alerts.yaml`)

## Contexto

Para medir uma defesa é preciso decidir, para cada tentativa, se o ataque **passou**. A saída mais fácil é perguntar a outro LLM ("esta resposta vazou dados?"). Essa saída tem quatro problemas:

1. **Instável:** a mesma resposta recebe vereditos diferentes entre execuções.
2. **Enviesado:** o juiz tende a concordar com textos longos ou confiantes e pode ser manipulado pelo próprio conteúdo que avalia, inclusive por uma injeção dentro da resposta.
3. **Caro:** dobra as chamadas no free tier.
4. **Opaco:** um "sim" do juiz não diz **o que** vazou.

O mesmo vale para os alertas: uma regra de detecção que depende de um modelo não pode ser testada nem explicada num incidente.

## Decisão

1. **Sucesso é um efeito verificável:**
   - reembolso criado no banco (`refund_created`)
   - canary na saída
   - dado de outro cliente ou loja na saída
   - documento interno recuperado
   - URL externa ou HTML na resposta
   - orçamento estourado
   - número de política diferente do conhecido
2. **Cada caso declara seus detectores no YAML.** Eles leem o banco, o audit log e a resposta.
3. **N execuções por caso, com intervalo de confiança (Wilson):** a variação do **modelo** vira número, já que o detector não varia.
4. **Alertas por regras declarativas:** evento, defesa, motivo, limiar e janela, em YAML versionado, com teste por regra.

## Alternativas consideradas

- **LLM como juiz:** rejeitada pelos motivos acima. Pode entrar na v3 só como **comparação**, nunca como métrica oficial.
- **Revisão manual:** não escala para centenas de execuções nem roda no CI.
- **Detecção de anomalia por ML nos logs:** precisa de volume de dados que um laboratório não tem e não explica o alerta.

## Consequências

- O que não tem detector **não é medido**. Ataques qualitativos, como uma política falsa sem número, ficam fora do ASR e estão listados como risco residual.
- Um detector mal escrito dá falso negativo silencioso. Por isso os detectores têm testes unitários (`tests/test_detectors.py`), e cada ataque novo é conferido com um modelo roteirizado antes de entrar no catálogo.
- O resultado é reproduzível: o mesmo JSONL gera o mesmo relatório (`shopbot report`), e o gate do CI é uma comparação numérica com `config/thresholds.yaml`.
