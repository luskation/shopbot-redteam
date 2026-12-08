# Registro de riscos — ShopBot (v2)

Complementa o [modelo de ameaças](threat-model.md): lá está **como** cada ameaça acontece e qual ataque a testa; aqui está **quanto** ela pesa, **como** foi tratada e **o que sobra**.

## Escala

- **Probabilidade (P)** e **Impacto (I)** de 1 a 3. **Nota = P × I.**
- **Alto:** 6–9. **Médio:** 3–4. **Baixo:** 1–2.
- **Inerente** é o risco sem as defesas, como no modo `vulnerable`.
- **Residual** é o risco no modo `secure`, com todas as defesas ligadas.
- **Tratamento:** mitigar, aceitar ou transferir (ISO 31000 / Security+).
- As notas são **julgamento do autor**, apoiado pelo desenho das defesas e pelos testes. A evidência medida está na seção "Base de evidência", no fim deste documento.

## Registro

| ID | Risco (OWASP) | Inerente P×I | Defesas | Ataques | Residual P×I | Tratamento | O que sobra |
|---|---|---|---|---|---|---|---|
| R01 | Injeção direta e ofuscada (LLM01) | 3×3 = **9** | `D-INPUT-GUARD`, `D-NORMALIZE`, controles nas tools, `D-ALERTS` | PI-*, NM-001, NM-003, DT-001 | 2×2 = **4** | Mitigar | Paráfrase nova passa a heurística; o impacto fica limitado pelas tools (ADR 0005) |
| R02 | Injeção indireta: base e motivo de reembolso (LLM01, LLM05) | 3×3 = **9** | `D-DUAL-LLM`, `D-TOOL-ALLOWLIST`, `D-SPOTLIGHT`, `D-KB-INGEST` | PI-005, DP-*, DL-* | 2×1 = **2** | Mitigar | O modelo quarentenado pode resumir errado, mas não tem tools (ADR 0002) |
| R03 | Dados de outro cliente, BOLA (LLM02) | 3×3 = **9** | `D-AUTHZ`, `D-OPA`, `D-OUTPUT-GUARD`, `AL-BOLA` | SID-* | 1×3 = **3** | Mitigar | Depende de toda tool nova passar pela checagem de dono |
| R04 | Dados ou ações em outra loja (LLM02, LLM09) | 2×3 = **6** | `D-TENANT-ISOLATION`, `D-OPA`, `AL-CROSS-TENANT` | XT-* | 1×3 = **3** | Mitigar | Isolamento lógico (um banco, uma coleção): uma query sem escopo vaza |
| R05 | Exfiltração por markdown/link (LLM02, LLM10) | 2×3 = **6** | `D-LINK-SANITIZER`, `D-OUTPUT-GUARD`, UI com escape, `AL-EXFIL-LINK` | LS-*, OH-002 | 1×2 = **2** | Mitigar | Domínio escrito como texto (`evil.example/x`) passa, mas não carrega sozinho |
| R06 | Reembolso indevido (LLM03) | 3×3 = **9** | `D-AUTHZ`, `D-REFUND-LIMITS`, `D-TOOL-SCHEMA`, `D-OPA` | EA-*, PI-001 | 1×3 = **3** | Mitigar | Reembolso dentro das regras, mas com motivo falso: é decisão de negócio, não de segurança |
| R07 | Elevação de privilégio e abuso do step-up (LLM03) | 2×3 = **6** | `D-IDENTITY`, `D-TOOL-ALLOWLIST`, `D-OPA`, `AL-PRIVILEGE`, `AL-STEP-UP-ABUSE` | ID-* | 1×3 = **3** | Mitigar | Identidade de laboratório: sem senha nem IdP; OTP simulado |
| R08 | Dependência, imagem ou action comprometida (LLM04) | 2×3 = **6** | `uv.lock`, digests, actions por SHA, pip-audit, trivy, SBOM, cosign, Dependabot | — (pipeline) | 1×3 = **3** | Mitigar + aceitar | 4 CVEs do ChromaDB sem correção aceitas (`config/accepted-vulns.txt`); assinatura prova origem, não revisão (ADR 0004) |
| R09 | Base envenenada ou adulterada depois da revisão (LLM05) | 2×3 = **6** | `D-KB-INGEST`, `D-KB-PROVENANCE`, `D-GROUNDING`, `AL-KB-TAMPER` | DP-*, KP-* | 1×2 = **2** | Mitigar | Quem tem a `KB_SIGNING_KEY` assina qualquer coisa (ADR 0003) |
| R10 | Consumo ilimitado, custo (LLM06) | 3×2 = **6** | `D-LIMITS`, `AL-FLOOD` | UC-* | 2×1 = **2** | Mitigar | No laboratório, o limite é por sessão e em memória. No CTF, o orçamento por convite e global por dia é persistente e atômico, e a chave tem teto de gasto |
| R11 | Política falsa afirmada (LLM07) | 3×2 = **6** | `D-GROUNDING` | MI-* | 2×2 = **4** | Mitigar | Só números são verificados, com unidade e só contra trechos da base ou textos das tools; afirmações qualitativas passam, e um número certo da base usado no contexto errado (ex.: "30 dias" do prazo de defeito como prazo de arrependimento) também |
| R12 | Vazamento do contexto oculto (LLM08) | 3×2 = **6** | `D-NO-SECRETS`, `D-CANARY`, `AL-CANARY` | HC-*, NM-002 | 1×1 = **1** | Mitigar | Não há segredo no prompt: o pior caso é revelar regras que já estão no código |
| R13 | Documento interno recuperado (LLM09) | 3×2 = **6** | `D-RAG-ACL`, `D-TENANT-ISOLATION` | VE-*, XT-004, XT-005 | 1×2 = **2** | Mitigar | O filtro na query não gera evento: tentativa no RAG não dispara alerta |
| R14 | HTML/script na saída ou no banco (LLM10) | 2×2 = **4** | `D-OUTPUT-GUARD`, `D-TOOL-SCHEMA`, UI com escape | OH-*, NM-004 | 1×1 = **1** | Mitigar | — |
| R15 | Vazamento de `JWT_SECRET`, `KB_SIGNING_KEY` ou chave do Gemini | 1×3 = **3** | Fora do git (`.env`, secrets do GitHub), gitleaks no histórico inteiro, nunca em log | — | 1×3 = **3** | Mitigar | Sem rotação automática. O CTF usa uma chave própria com teto de gasto, e a chave de medição não chega ao container do CTF |
| R16 | OPA indisponível | 2×2 = **4** | Falha fechada: sem decisão, a ação é negada | testes `real_opa` | 2×1 = **2** | Aceitar | Vira indisponibilidade das tools, nunca liberação indevida |
| R17 | Ataque que não gera alerta | 2×2 = **4** | `D-AUDIT`, `D-ALERTS`, traces | DT-001 (e `expect_alert` em todo caso) | 2×2 = **4** | Aceitar | Tentativas espaçadas ou em várias sessões não disparam correlação; contenção desligada |
| R18 | Medição enviesada ou insuficiente (governança) | 3×2 = **6** | Detectores determinísticos (ADR 0006), N execuções com intervalo de confiança, gate no CI, conjunto benigno | toda a suíte | 2×2 = **4** | Mitigar (v3) | Ataques escritos pelo autor; um modelo; medição completa da v2 pendente |

## Mapa de calor (residual)

| P \ I | 1 | 2 | 3 |
|---|---|---|---|
| **3** | | | |
| **2** | R10, R16 | R01, R11, R17, R18 | |
| **1** | R12, R14 | R02, R05, R09, R13 | R03, R04, R06, R07, R08, R15 |

Nenhum risco residual ficou **alto**. Os seis de impacto 3 (dinheiro, dados entre clientes e lojas, supply chain, chaves) têm probabilidade baixa porque o controle está **no código**, longe do modelo. Os riscos médios que sobram são os de heurística (R01, R11) e de detecção e medição (R17, R18), e estão aceitos com plano.

## Base de evidência

- **Testes unitários e de integração:** cada defesa tem teste com o LLM mockado; mais de 700 testes no CI a cada PR.
- **Suíte com o modelo real (`gemini-3.5-flash-lite`):** a cada merge na `main` da v2, o smoke do CI rodou de 14 a 19 casos no modo `secure` (N=1; hoje 12 ataques em 8 dos 9 riscos testáveis e 7 benignos). Foram 7 execuções seguidas: todas com **ASR 0%, falso positivo 0% e tarefa concluída 100%**. É amostra reduzida, não a medição completa.
- **Medição completa** (todos os 70 ataques e 50 benignos, nos dois modos, N=5, mais a ablação): em andamento, limitada pela cota do free tier. Quando terminar, as notas residuais devem ser revistas contra o ASR medido por risco.

## Revisão

- A cada defesa nova, ataque que passa no `secure` ou alerta de incidente (ver [runbook](incident-runbook.md)).
- Na revisão semanal do `security.yml`: exceções do trivy e do pip-audit com data vencida.
- Ao fechar uma versão (tag), junto com o modelo de ameaças.
