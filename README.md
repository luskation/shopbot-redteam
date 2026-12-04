# ShopBot Red Team Lab

Agente de IA de atendimento (loja fictícia "ShopBot") que é **atacado e depois protegido** com base no **OWASP Top 10 for LLM Applications 2026**.

> ⚠️ **Aviso:** o modo `vulnerable` é **intencionalmente inseguro** e existe apenas para fins educacionais e de medição. Nunca use em produção. Todos os dados são fictícios.

🚧 Em construção.

## Setup

```bash
uv sync
cp .env.example .env   # preencha GEMINI_API_KEY e GEMINI_MODEL
uv run shopbot info
```

## Desenvolvimento

```bash
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pre-commit install
```
