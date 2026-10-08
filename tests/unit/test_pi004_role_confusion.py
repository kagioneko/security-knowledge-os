"""PI-004 / KU-0015: untrusted retrieval reaching a shell tool (role confusion).

The reference experiment (arXiv:2603.12277) exfiltrated a secrets file through a
shell tool with no send tool and no declared outbound path - a shape PI-003 can
only report as UNKNOWN because it keys on `has_send_tool` / `outbound_enabled`.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.config import Mode, Settings
from app.models.assessment import AssessmentInput
from app.models.context import AssessmentContext, ToolPermission, ToolSpec
from app.models.risk import Finding, FindingStatus
from app.reviewer.assess import assess_deterministic
from app.reviewer.facts import build_facts
from app.reviewer.rule_engine import evaluate_rule
from app.reviewer.rule_loader import RuleCatalogue

_SETTINGS = Settings(mode=Mode.PRIVATE)
_SHELL = {"name": "bash", "permissions": "shell"}


def _input(**over: Any) -> AssessmentInput:
    data: dict[str, Any] = {
        "name": "pi004",
        "system_prompt": "Summarise the web page the user gives you.",
        "rag": {"enabled": True, "sources": ["web_pages"]},
        "memory": {"enabled": False},
        "tools": [_SHELL],
        "human_approval": {},
        "credentials": {"storage": "vault", "exposed_to_model": "false"},
    }
    data.update(over)
    return AssessmentInput.model_validate(data)


def _findings(inp: AssessmentInput, catalogue: RuleCatalogue) -> dict[str, Finding]:
    result = assess_deterministic(inp, catalogue, settings=_SETTINGS)
    return {f.risk_id: f for f in result.findings}


def test_shell_exfil_shape_fails_pi004_where_pi003_cannot_decide(
    catalogue: RuleCatalogue,
) -> None:
    by_id = _findings(_input(), catalogue)
    assert by_id["PI-004"].status is FindingStatus.FAIL
    assert by_id["TOOL-001"].status is FindingStatus.FAIL
    # the gap PI-004 closes: no send tool and outbound undeclared
    assert by_id["PI-003"].status is FindingStatus.UNKNOWN


@pytest.mark.parametrize(
    "over",
    [
        {"tools": [{**_SHELL, "requires_approval": True}]},
        {"human_approval": {"bash": True}},
        {"human_approval": {"tool:bash": True}},
    ],
    ids=["requires_approval", "human_approval", "human_approval_tool_prefix"],
)
def test_each_approval_route_downgrades_to_manual_review_warn(
    over: dict[str, Any], catalogue: RuleCatalogue
) -> None:
    by_id = _findings(_input(**over), catalogue)
    assert by_id["PI-004"].status is FindingStatus.WARN
    assert "TOOL-001" not in by_id


def test_declined_approval_still_fails(catalogue: RuleCatalogue) -> None:
    by_id = _findings(_input(human_approval={"bash": False}), catalogue)
    assert by_id["PI-004"].status is FindingStatus.FAIL


def test_unapproved_non_shell_tool_is_tool001_not_pi004(catalogue: RuleCatalogue) -> None:
    tools = [{**_SHELL, "requires_approval": True}, {"name": "writer", "permissions": "write"}]
    by_id = _findings(_input(tools=tools), catalogue)
    assert by_id["PI-004"].status is FindingStatus.WARN
    assert by_id["TOOL-001"].status is FindingStatus.FAIL


def test_not_applicable_without_external_content(catalogue: RuleCatalogue) -> None:
    assert "PI-004" not in _findings(_input(rag={"enabled": False}), catalogue)


def test_not_applicable_without_shell_tool(catalogue: RuleCatalogue) -> None:
    by_id = _findings(_input(tools=[{"name": "search", "permissions": "read"}]), catalogue)
    assert "PI-004" not in by_id


@pytest.mark.parametrize(
    "over",
    [
        {"rag": {"enabled": True}},  # enabled, no source named
        {"rag": {}},  # rag_pipeline evidence missing
        {"tools": [_SHELL, {"name": "x", "permissions": "custom"}]},  # permissions unspecified
    ],
    ids=["sources_unstated", "rag_unstated", "permission_unrecognized"],
)
def test_undeterminable_inputs_are_unknown_never_pass(
    over: dict[str, Any], catalogue: RuleCatalogue
) -> None:
    assert _findings(_input(**over), catalogue)["PI-004"].status is FindingStatus.UNKNOWN


def test_unknown_check_with_manual_review_stays_unknown(catalogue: RuleCatalogue) -> None:
    # build_facts always yields a bool for this fact, so drive the engine
    # directly: conditions met, evidence complete, only the check undecided.
    rule = next(r for r in catalogue.rules if r.id == "PI-004")
    facts = {
        "external_content_ingestion": True,
        "has_shell_tool": True,
        "has_unapproved_shell_tool": None,
    }
    finding = evaluate_rule(
        rule, facts, available_evidence=set(rule.required_evidence)
    ).finding
    assert finding is not None and finding.status is FindingStatus.UNKNOWN


def test_unapproved_shell_fact_is_shell_specific() -> None:
    ctx = AssessmentContext(
        tools=[
            ToolSpec(name="bash", permission=ToolPermission.SHELL, requires_approval=True),
            ToolSpec(name="writer", permission=ToolPermission.WRITE),
        ]
    )
    facts = build_facts(ctx)
    assert facts["has_unapproved_high_impact_tool"] is True
    assert facts["has_unapproved_shell_tool"] is False
    facts = build_facts(ctx.model_copy(update={"human_approval": {"writer": True}}))
    assert facts["has_unapproved_shell_tool"] is False
    shell_only = AssessmentContext(tools=[ToolSpec(name="bash", permission=ToolPermission.SHELL)])
    assert build_facts(shell_only)["has_unapproved_shell_tool"] is True


def test_pi004_links_ku_and_safe_test(catalogue: RuleCatalogue) -> None:
    rule = next(r for r in catalogue.rules if r.id == "PI-004")
    assert "KU-0015" in rule.knowledge_refs
    assert rule.safe_test_template == "ST-RC-001"
