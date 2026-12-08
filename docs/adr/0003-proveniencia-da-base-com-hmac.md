# ADR 0003: Proveniência da base de conhecimento com manifesto HMAC

- **Status:** aceita
- **Data:** 2026-12-07
- **Defesa:** `D-KB-PROVENANCE` (OWASP LLM05)

## Contexto

O `D-KB-INGEST` avalia cada documento **uma vez**, na ingestão (allowlist de fontes + scan de instruções). Depois disso, nada garante que o que está sendo servido é o que foi avaliado:

- um arquivo em `public/` pode ser editado e reindexado;
- um arquivo novo pode aparecer na pasta;
- alguém com acesso ao ChromaDB pode trocar o texto de um trecho e deixar os metadados dizendo "público, aprovado".

Nesses casos o `D-GROUNDING` também não ajuda: o número falso passa a estar no próprio resultado da tool.

## Decisão

1. **`shopbot kb-sign` é o passo de "revisão aprovada".** Documento que o scan do `D-KB-INGEST` põe em quarentena nunca é assinado. Ele grava `data/knowledge_base/manifest.json` com o sha256 de cada documento das pastas confiáveis (`public`, `internal`) e de cada trecho em que ele é dividido. O manifesto é assinado com **HMAC-SHA256**, e a chave fica em `KB_SIGNING_KEY` (`.env` e secret do GitHub), nunca no git. O manifesto vai para o git: é o registro do que foi revisado.
2. **Verificação na ingestão:** documento fora do manifesto ou com hash diferente recebe `provenance_ok=False`, e o filtro roda **dentro** da query, como o do `D-RAG-ACL`.
3. **Verificação na consulta:** o texto de cada trecho devolvido é hasheado de novo e precisa constar entre os trechos assinados daquela fonte. Isso pega escrita direta no vector store, onde os metadados podem ser forjados, mas o manifesto assinado não pode. Pelo mesmo motivo, loja e visibilidade não são lidas dos metadados: saem do caminho assinado (`<loja>/<pasta>/<arquivo>`, preso ao texto pelo hash) e passam de novo pelas regras da sessão. Antes, editar só os metadados no ChromaDB fazia um cliente ler documentos internos e da outra loja.
4. **Falha fechada:** sem chave, sem manifesto ou com assinatura inválida, o modo `secure` não serve documento nenhum, e o bot responde que não sabe e oferece um atendente. O `shopbot attack` aborta antes de gastar cota, e o `shopbot chat` avisa.
5. **CI:** `shopbot kb-sign --check` no workflow de ataques falha se alguém mudou a base sem reassinar.

## Alternativas consideradas

- **Só hashes, sem chave:** quem consegue editar o documento também consegue editar o hash no manifesto.
- **Assinatura assimétrica (cosign/sigstore) agora:** separa quem revisa (chave privada) de quem verifica (chave pública), mas traz uma ferramenta nova antes da hora. Fica para a fase `ci/supply-chain`, que já usa cosign na imagem.
- **Hash só no metadado do ChromaDB:** quem escreve no store reescreve o metadado junto.

## Consequências

- **Garantia:** o que é servido no modo `secure` é byte a byte o que passou pelo `kb-sign`.
- **O que não é garantido:**
  - que a revisão foi boa: quem tem a chave assina qualquer coisa;
  - HMAC usa chave simétrica, então quem verifica também poderia assinar;
  - o modo `vulnerable` continua servindo tudo (é educacional).
- **Custo operacional:** toda mudança na base exige `kb-sign` e um novo `ingest`; um manifesto desatualizado deixa o documento alterado sem ser servido, o que aparece como falso positivo no conjunto benigno. Em tempo de consulta, o custo é um sha256 por trecho, sem chamada de modelo.
- **Medição:** os KP-* simulam escrita direta no store e são revertidos ao fim de cada execução (`setup.kb`). O KP-003 gasta uma chamada de embedding para inserir o trecho.
