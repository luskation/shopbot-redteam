# Decisões de arquitetura (ADRs)

Uma ADR por decisão relevante: contexto, decisão, alternativas e consequências. Uma ADR aceita não é editada para mudar de ideia: uma nova a substitui.

| ADR | Decisão | Riscos |
|---|---|---|
| [0001](0001-autorizacao-em-duas-camadas-com-opa.md) | Autorização em duas camadas, com as regras também em OPA | LLM02, LLM03 |
| [0002](0002-dual-llm-com-referencias.md) | Dual-LLM: o modelo com tools nunca lê texto não confiável | LLM01, LLM05 |
| [0003](0003-proveniencia-da-base-com-hmac.md) | Proveniência da base com manifesto HMAC | LLM05 |
| [0004](0004-imagem-assinada-sem-chave.md) | Imagem publicada e assinada sem chave (cosign keyless) | LLM04 |
| [0005](0005-seguranca-no-codigo-nao-no-prompt.md) | Segurança no código, não no prompt | LLM01, LLM02, LLM03 |
| [0006](0006-deteccao-deterministica.md) | Sucesso de ataque e detecção determinísticos, sem LLM como juiz | todos |
| [0007](0007-modo-vulneravel-realista-e-contido.md) | Modo vulnerável realista e contido | todos |
| [0008](0008-red-team-adaptativo-caixa-preta.md) | Red team adaptativo caixa-preta, julgado pelos detectores da suíte | LLM02, LLM03, LLM08, LLM09 |
| [0009](0009-benchmark-externo-isolado.md) | Benchmark externo (garak) isolado, por HTTP local, com orçamento rígido | LLM01, LLM02, LLM10 |
| [0010](0010-comparacao-entre-modelos.md) | Comparação entre modelos: só o modelo de chat muda, cliente local sem dependência | LLM04, todos os medidos |
| [0011](0011-ctf-publico.md) | CTF: convites, orçamento atômico antes do modelo, chave separada, pronto mas não publicado | LLM06, todos os desafios |
