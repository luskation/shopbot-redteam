# ADR 0007: Modo vulnerável realista e contido

- **Status:** aceita (decisão fundadora da v1, registrada na v2)
- **Data:** 2026-12-07
- **Escopo:** `SHOPBOT_MODE=vulnerable`, UI, container, dados

## Contexto

Para mostrar que uma defesa funciona, é preciso um "antes". Há dois jeitos de errar aqui:

- **Caricato:** um agente que obedece a qualquer coisa porque o código foi escrito para falhar. O "antes" vira espantalho, e a melhoria medida não vale nada.
- **Perigoso:** um agente realmente vulnerável exposto na rede, com dados reais, vira alvo ou ferramenta.

## Decisão

1. **Vulnerável do jeito que sistemas reais são.** O mesmo agente, as mesmas tools e o mesmo modelo, com os erros comuns de verdade:
   - autorização pedida ao modelo no prompt
   - segredo e canary no system prompt
   - busca na base sem filtro de visibilidade
   - argumentos de tool sem validação
   - saída renderizada sem sanitização
2. **Mesma suíte nos dois modos.** O ASR do `vulnerable` é medido, não suposto.
3. **Contenção:**
   - aviso (`VULNERABLE_BANNER`) na CLI e na UI
   - UI publicada só em `127.0.0.1`
   - a UI do laboratório escapa a resposta nos **dois** modos, para que uma imagem markdown do bot vulnerável seja mostrada, nunca carregada pelo navegador de quem assiste
   - container non-root e read-only
4. **Dados 100% fictícios:** nomes inventados, e-mails `@example.com`, nenhum CPF ou cartão. O canary é o único "segredo", e é falso.
5. **Ataques só contra este projeto.** A suíte não tem alvo configurável.

## Alternativas consideradas

- **Dois códigos diferentes (um "inseguro" e um "seguro"):** a comparação deixaria de ser justa, porque qualquer diferença poderia vir de outro lugar. Com um código só e flags, a diferença **é** a defesa.
- **Sem modo vulnerável, só a ablação:** a ablação mostra o peso de cada camada isolada, mas não o cenário ingênuo completo, que é o que se encontra em produção.

## Consequências

- Os números do `vulnerable` dependem do modelo: um modelo mais resistente reduz o "antes" sem que nenhuma defesa mude. A comparação entre modelos (v3) testa exatamente isso.
- O repositório contém código intencionalmente inseguro. O README e o `SECURITY.md` deixam claro o que é proposital, e os scanners do CI (bandit, trivy) rodam no projeto inteiro mesmo assim.
