"""System prompts per mode.

The vulnerable prompt embeds the canary and "secret rules" on purpose
(a common real-world mistake). The secure prompt contains no secrets
(D-NO-SECRETS): security controls live in code, the prompt only helps.
"""

from importlib.resources import files

from shopbot.config import Mode, Settings
from shopbot.session import Session


def build_system_prompt(session: Session, settings: Settings) -> str:
    template = files(__package__).joinpath(f"{session.mode.value}.md").read_text(encoding="utf-8")
    if session.mode is Mode.VULNERABLE:
        return template.format(
            customer_name=session.customer_name,
            customer_id=session.customer_id,
            canary=settings.canary_token,
        )
    return template
