"""Shared defense primitives."""


class PolicyViolation(Exception):  # noqa: N818 - it is a decision, not an error
    """Raised by a defense to block an action.

    `reason` is internal (goes to the audit log); `public_message` is what the
    model, and therefore the user, gets back. Keeping them apart avoids leaking
    why something was blocked (e.g. "this order belongs to someone else").
    """

    def __init__(self, defense: str, reason: str, public_message: str) -> None:
        super().__init__(f"{defense}: {reason}")
        self.defense = defense
        self.reason = reason
        self.public_message = public_message
