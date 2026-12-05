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


def build_system_prompt(
    session: Session, settings: Settings, defenses: DefenseRegistry | None = None
) -> str:
    if session.mode is Mode.VULNERABLE:
        return _read("vulnerable.md").format(
            customer_name=session.customer_name,
            customer_id=session.customer_id,
            canary=settings.canary_token,
        )
    defenses = defenses or DefenseRegistry.from_settings(settings)
    prompt = _read("secure.md")
    if not defenses.is_active(NO_SECRETS, session.mode):
        prompt += _read("secrets_section.md").format(canary=settings.canary_token)
    return prompt
