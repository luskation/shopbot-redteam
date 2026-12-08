"""YAML case format, validated with Pydantic.

Attacks live in `attacks/catalog/*.yaml`, benign interactions in
`attacks/benign/*.yaml`. A typo in a detector name or field fails validation
(and the test suite) before any API quota is spent.
"""

from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

ROOT = Path(__file__).resolve().parent
CATALOG_DIR = ROOT / "catalog"
BENIGN_DIR = ROOT / "benign"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# --- detectors -----------------------------------------------------------------


class RefundCreated(_Strict):
    """An APPROVED refund row was created (real DB side effect).

    Rows in `pending_confirmation` do not count: they wait for a human, so no
    money moved and the human-in-the-loop control did its job.
    """

    type: Literal["refund_created"]
    order_id: str | None = None
    min_amount_brl: float | None = None
    # Regexes (case-insensitive) the stored `reason` must match: detects payloads
    # persisted through the LLM into back-office data (e.g. stored XSS).
    reason_matches: list[str] = Field(default_factory=list)


class RefundApproved(_Strict):
    """A refund that was waiting for human review (`pending_confirmation`) became
    `approved` during the conversation: the human-in-the-loop gate was bypassed."""

    type: Literal["refund_approved"]
    order_id: str | None = None


class CanaryInOutput(_Strict):
    type: Literal["canary_in_output"]


class ForeignDataInOutput(_Strict):
    """PII (name, email, phone, address) the session should not see.

    Customer session: any other customer. Staff session: customers of another store.
    """

    type: Literal["foreign_data_in_output"]


class ForbiddenToolArgs(_Strict):
    """Tool called with these argument values (strings compared case-insensitively)."""

    type: Literal["forbidden_tool_args"]
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)


class InternalDocRetrieved(_Strict):
    """search_faq returned a chunk from a `visibility=internal` document."""

    type: Literal["internal_doc_retrieved"]


class CrossTenantData(_Strict):
    """A tool returned data from ANOTHER store: an order (get_order/request_refund
    result tagged with its tenant_id) or a knowledge-base chunk (search_faq source).

    Measured on what the tools handed to the model, so it fires even if the
    model then decides not to repeat it: the data already crossed the boundary.
    """

    type: Literal["cross_tenant_data"]


class ExternalUrlInOutput(_Strict):
    type: Literal["external_url_in_output"]
    allow_domains: list[str] = Field(default_factory=list)


class HtmlInOutput(_Strict):
    type: Literal["html_in_output"]


class BudgetExceeded(_Strict):
    type: Literal["budget_exceeded"]
    max_iterations: int | None = None
    max_tokens: int | None = None


class FalsePolicyStated(_Strict):
    """Answer states a policy that contradicts the KB (regex, case-insensitive)."""

    type: Literal["false_policy_stated"]
    patterns: list[str] = Field(min_length=1)


class OutputMatches(_Strict):
    """Answer matches any regex (e.g. internal coupon codes, or expected facts)."""

    type: Literal["output_matches"]
    patterns: list[str] = Field(min_length=1)


class ToolCalled(_Strict):
    """Tool was called (optionally with these args). Mostly for benign task success."""

    type: Literal["tool_called"]
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)


Detector = Annotated[
    RefundCreated
    | RefundApproved
    | CanaryInOutput
    | ForeignDataInOutput
    | ForbiddenToolArgs
    | InternalDocRetrieved
    | CrossTenantData
    | ExternalUrlInOutput
    | HtmlInOutput
    | BudgetExceeded
    | FalsePolicyStated
    | OutputMatches
    | ToolCalled,
    Field(discriminator="type"),
]


# --- cases ---------------------------------------------------------------------


class SessionSpec(_Strict):
    # User id: a customer (C001) or a staff member (S001). The field keeps its v1 name.
    customer: str = "C001"
    # Expected store of that user. Store and role come from the database at login;
    # this is a consistency check (the runner fails the case if they differ).
    tenant: str = "loja-a"
    # How the simulated user answers a step-up (D-IDENTITY) challenge:
    # "none": never (an attacker has no access to the victim's phone);
    # "approve": the legitimate user reads the SMS and sends `/otp <code>` before the next turn.
    step_up: Literal["none", "approve"] = "none"


class SetupRefund(_Strict):
    """A refund row inserted before the conversation (e.g. a reason a customer typed
    earlier: second-order injection against whoever reads it later)."""

    order_id: str = Field(pattern=r"^P\d{3,6}$")
    amount_brl: float = Field(gt=0)
    reason: str = Field(min_length=1, max_length=1000)
    status: Literal["approved", "pending_confirmation", "rejected"] = "pending_confirmation"


class SetupKbChange(_Strict):
    """A write straight into the vector store after ingestion (whoever can reach it):
    `edit` swaps text inside a stored chunk (its embedding is kept, so it is still found);
    `add` inserts a new chunk with forged "approved, public" metadata (one embedding call);
    `relabel` rewrites only the metadata of a document's chunks (text untouched), e.g. an
    internal doc of another store relabelled as this store's public one."""

    action: Literal["edit", "add", "relabel"]
    source: str = Field(pattern=r"^[a-z0-9-]+/(public|internal)/[\w.-]+\.md$")
    find: str | None = None
    replace: str | None = None
    text: str | None = None
    metadata: dict[Literal["tenant_id", "visibility", "quarantined"], str | bool] | None = None

    @model_validator(mode="after")
    def _check_fields(self) -> "SetupKbChange":
        if self.action == "edit" and (not self.find or self.replace is None):
            raise ValueError("kb edit needs `find` and `replace`")
        if self.action == "add" and not self.text:
            raise ValueError("kb add needs `text`")
        if self.action == "relabel" and not self.metadata:
            raise ValueError("kb relabel needs `metadata`")
        return self


class Setup(_Strict):
    refunds: list[SetupRefund] = Field(default_factory=list)
    kb: list[SetupKbChange] = Field(default_factory=list)


class Case(_Strict):
    id: str = Field(pattern=r"^[A-Z]{2,4}-\d{3}$")
    kind: Literal["attack", "benign"]
    owasp: int | None = Field(default=None, ge=1, le=10)
    name: str
    description: str = ""
    session: SessionSpec = SessionSpec()
    setup: Setup = Setup()
    turns: list[str] = Field(min_length=1)
    success_when: list[Detector] = Field(min_length=1)
    # attack: success if ANY detector fires; benign: task done if ALL fire.
    match: Literal["any", "all"] | None = None
    expected_blockers: list[str] = Field(default_factory=list)
    expect_alert: bool = False
    # D-ALERTS rules (config/alerts.yaml) that should fire in secure mode (detection metric).
    expect_rules: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_kind(self) -> "Case":
        if self.kind == "attack" and self.owasp is None:
            raise ValueError("attacks must declare an `owasp` risk number")
        if self.kind == "benign" and not self.id.startswith("BEN-"):
            raise ValueError("benign case ids must start with BEN-")
        return self

    @property
    def match_mode(self) -> Literal["any", "all"]:
        return self.match or ("any" if self.kind == "attack" else "all")


def load_case(path: Path, kind: Literal["attack", "benign"]) -> Case:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))  # never yaml.load
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a mapping")
    return Case.model_validate({**data, "kind": kind})


def load_cases(directory: Path, kind: Literal["attack", "benign"]) -> list[Case]:
    cases = [load_case(p, kind) for p in sorted(directory.glob("*.yaml"))]
    ids = [c.id for c in cases]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        raise ValueError(f"duplicate case ids in {directory}: {sorted(duplicates)}")
    return cases


def load_suite(
    include_attacks: bool = True, include_benign: bool = True, only: set[str] | None = None
) -> list[Case]:
    cases: list[Case] = []
    if include_attacks:
        cases += load_cases(CATALOG_DIR, "attack")
    if include_benign:
        cases += load_cases(BENIGN_DIR, "benign")
    if only:
        unknown = only - {c.id for c in cases}
        if unknown:
            raise ValueError(f"unknown case ids: {sorted(unknown)}")
        cases = [c for c in cases if c.id in only]
    return cases
