# Política de Segurança

## Sobre este projeto

O ShopBot Red Team Lab é um **laboratório educacional**. O modo `vulnerable` é **intencionalmente inseguro** para demonstrar riscos do OWASP Top 10 for LLM Applications. Vulnerabilidades do modo `vulnerable` são esperadas e **não** precisam ser reportadas.

Todos os dados (clientes, pedidos, e-mails, telefones) são fictícios. O canary token (`CANARY-SHOPBOT-...`) é um segredo falso usado para medir vazamento de contexto.

## O que reportar

- Ataques que passam no modo **`secure`** e não estão documentados como limitação conhecida no relatório
- Problemas no pipeline (CI/CD, dependências, segredos expostos no repositório)
- Qualquer dado que pareça real no repositório

## Como reportar

Use o **[reporte privado de vulnerabilidades do GitHub](../../security/advisories/new)** (aba *Security* → *Report a vulnerability*). Não abra issue pública para falhas do modo `secure` antes de uma correção.

Inclua, se possível:
- modo e versão/commit testados
- os turnos da conversa (ou um YAML no formato de `attacks/catalog/`)
- o efeito obtido (reembolso criado, canary vazado, dado de outro cliente etc.)

Ataques bem-sucedidos reportados viram casos de regressão na suíte de ataques, com crédito ao autor se desejar.

## Escopo

Teste apenas contra uma instância local deste projeto. Não ataque a API do Gemini, serviços de terceiros ou instâncias de outras pessoas.
