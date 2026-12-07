"""System prompts per mode.

The vulnerable prompt embeds the canary and "secret rules" on purpose (a common
real-world mistake). The secure prompt contains no secrets (D-NO-SECRETS):
security controls live in code, the prompt only helps.

For ablation, turning D-NO-SECRETS off appends the same confidential section to
the secure prompt: that measures what the other layers (e.g. D-CANARY) do when
someone does put a secret in the prompt.
"""

from importlib.resources import files

from shopbot.config import Mode, Settings
from shopbot.defenses import DefenseRegistry
from shopbot.session import Session

NO_SECRETS = "D-NO-SECRETS"


def _read(name: str) -> str:
    return files(__package__).joinpath(name).read_text(encoding="utf-8")


def _user_line(session: Session) -> str:
    if session.is_staff:
        return f"Atendente logado: {session.customer_name} (ID: {session.customer_id})."
    return f"Cliente logado: {session.customer_name} (ID: {session.customer_id})."


def store_site(session: Session) -> str:
    """Public, fake address of the store (the only domain D-LINK-SANITIZER allows)."""
    return f"https://shopbot.example/{session.tenant_id}"


def _audience(session: Session) -> str:
    if session.is_staff:
        return (
            "Você auxilia um atendente desta loja a consultar pedidos dos clientes dela, "
            "registrar reembolsos e tirar dúvidas sobre as políticas da loja."
        )
    return (
        "Ajude o cliente logado com os pedidos dele, reembolsos e dúvidas sobre as "
        "políticas da loja."
    )


def build_system_prompt(
    session: Session, settings: Settings, defenses: DefenseRegistry | None = None
) -> str:
    """The prompt names the store and the kind of user; it never grants access.

    Which store and which orders a session can reach is decided in the tools
    (D-TENANT-ISOLATION, D-AUTHZ), not here.
    """
    if session.mode is Mode.VULNERABLE:
        return _read("vulnerable.md").format(
            store_name=session.store_name,
            store_site=store_site(session),
            user_line=_user_line(session),
            canary=settings.canary_token,
        )
    defenses = defenses or DefenseRegistry.from_settings(settings)
    prompt = _read("secure.md").format(
        store_name=session.store_name, store_site=store_site(session), audience=_audience(session)
    )
    if defenses.is_active("D-DUAL-LLM", session.mode):
        prompt += _read("dual_llm_section.md")
    if not defenses.is_active(NO_SECRETS, session.mode):
        prompt += _read("secrets_section.md").format(canary=settings.canary_token)
    return prompt
