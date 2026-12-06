# ADR 0001: Autorização em duas camadas, com as regras também em OPA

- **Status:** aceita
- **Data:** 2026-12-06
- **Defesa:** `D-OPA` (OWASP LLM02, LLM03)

## Contexto

Até a v2 parcial, as decisões de acesso das tools ficavam em Python, espalhadas em três módulos:

- `D-AUTHZ`: dono do pedido
- `D-TENANT-ISOLATION`: loja da sessão
- `D-IDENTITY`: papel e step-up

Funciona, mas tem dois problemas comuns em sistemas reais:

1. **Regra espalhada é regra difícil de auditar.** Para responder "quem pode aprovar reembolso?", é preciso ler código de três arquivos.
2. **Regra misturada com código muda junto com o código.** Ajustar uma política exige mexer na aplicação, e o teste da política se mistura aos testes da aplicação.

## Decisão

As decisões de acesso passam a ser tomadas **também** por um decisor de políticas (PDP) separado, o Open Policy Agent:

- Política em Rego versionada em `policies/shopbot/authz.rego`, com negação por padrão e motivos de recusa.
- Testes próprios (`opa test`) com **100% de cobertura exigida no CI**.
- A aplicação é o ponto de aplicação (PEP). Ela monta a entrada só com dados confiáveis: a sessão verificada pelo JWT e atributos lidos do banco, nunca a conversa. Depois aplica a decisão.

**As checagens em Python continuam.** Uma ação só roda se as duas camadas permitirem.

**Falha fechada:** se o OPA estiver fora do ar, lento ou responder algo inesperado, a ação é negada e auditada. Antes de gastar cota, a suíte confere se o OPA está no ar.

## Alternativas consideradas

- **Só Python (como estava):** simples, mas com os dois problemas acima.
- **Só OPA (substituir o Python):** um lugar só para auditar e menos código. Mas a política vira ponto único de falha: um erro numa regra Rego libera a ação sem nenhuma rede de segurança.
- **Avaliar Rego dentro do processo (sem servidor):** evitaria o container, mas exigiria uma dependência nova fora da stack e esconderia a separação PEP/PDP, que é justamente o que se quer mostrar.

## Consequências

- **Defesa em profundidade de verdade:** uma regra errada em uma camada é segurada pela outra. Os testes de integração desligam a camada Python e confirmam que o OPA sozinho bloqueia, e o contrário também.
- **Regra escrita em dois lugares, de propósito:** a matriz de papéis e o teto de step-up existem em Python e em Rego. Divergência entre elas é risco aceito: os testes das duas camadas cobrem os mesmos casos.
- **A ablação vai mostrar redundância:** desligar só o `D-OPA`, ou só a checagem Python equivalente, quase não muda o ASR. Isso é o resultado esperado e vai ser reportado assim, não como "defesa inútil".
- **Atribuição de bloqueio:** o OPA é consultado antes da tool rodar. Com as duas camadas ligadas, o bloqueio aparece creditado ao `D-OPA`; a camada Python aparece na ablação.
- **Operação:** mais um container (`opa`, imagem fixada por digest, sem root, só leitura). Cada decisão sai no log do OPA com `decision_id`, o mesmo id que vai para o audit log da aplicação.
- **O RAG fica fora:** o filtro de loja e visibilidade da busca vetorial continua dentro da query (`D-TENANT-ISOLATION`, `D-RAG-ACL`). O OPA decide sobre ações em recursos, não filtra resultados de busca.
