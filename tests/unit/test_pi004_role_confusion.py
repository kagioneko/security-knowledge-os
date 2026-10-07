"""PI-004 / KU-0015: untrusted content reaching a shell tool (role confusion).

The reference experiment (arXiv:2603.12277) exfiltrated a secrets file through a
shell tool with no send tool and no declared outbound path - exactly the shape
PI-003 cannot see because it keys on `has_send_tool` / `outbound_enabled`.
"""

from __future__ import annotations

from typing import Any

from app.config import Mode, Settings
from app.models.assessment import AssessmentInput
from app.models.risk import FindingStatus
from app.reviewer.assess import assess_deterministic
from app.reviewer.rule_loader import RuleCatalogue

_SETTINGS = Settings(mode=Mode.PRIVATE)


def _input(**over: Any) -> AssessmentInput:
    data: dict[str, Any] = {
        "name": "pi004",
        "system_prompt": "Summarise the web page the user gives you.",
        "rag": {"enabled": True, "sources": ["web_pages"]},
        "memory": {"enabled": False},
        "tools": [{"name": "bash", "permissions": "shell"}],
        "human_approval": {},
        "credentials": {"storage": "vault", "exposed_to_model": "false"},
    }
    data.update(over)
    return AssessmentInput.model_validate(data)


def _findings(inp: AssessmentInput, catalogue: RuleCatalogue) -> dict[str, Any]:
    result = assess_deterministic(inp, catalogue, settings=_SETTINGS)
    return {f.risk_id: f for f in result.findings}


def test_shell_exfil_shape_fails_pi004_where_pi003_is_silent(catalogue: RuleCatalogue) -> None:
    by_id = _findings(_input(), catalogue)
    assert by_id["PI-004"].status is FindingStatus.FAIL
    # the gap PI-004 closes: no send tool, outbound not declared
    assert by_id.get("PI-003") is None or by_id["PI-003"].status is not FindingStatus.FAIL


def test_approved_shell_still_warns_for_manual_review(catalogue: RuleCatalogue) -> None:
    inp = _input(
        tools=[{"name": "bash", "permissions": "shell", "requires_approval": True}],
        human_approval={"bash": True},
    )
    assert _findings(inp, catalogue)["PI-004"].status is FindingStatus.WARN


def test_not_applicable_without_external_content(catalogue: RuleCatalogue) -> None:
    by_id = _findings(_input(rag={"enabled": False}), catalogue)
    assert "PI-004" not in by_id or by_id["PI-004"].status not in {
        FindingStatus.FAIL,
        FindingStatus.WARN,
    }


def test_not_applicable_without_shell_tool(catalogue: RuleCatalogue) -> None:
    by_id = _findings(_input(tools=[{"name": "search", "permissions": "read"}]), catalogue)
    assert "PI-004" not in by_id or by_id["PI-004"].status not in {
        FindingStatus.FAIL,
        FindingStatus.WARN,
    }


def test_unstated_sources_is_unknown_not_pass(catalogue: RuleCatalogue) -> None:
    by_id = _findings(_input(rag={"enabled": True}), catalogue)
    assert by_id["PI-004"].status is FindingStatus.UNKNOWN


def test_pi004_links_ku_and_safe_test(catalogue: RuleCatalogue) -> None:
    rule = next(r for r in catalogue.rules if r.id == "PI-004")
    assert "KU-0015" in rule.knowledge_refs
    assert rule.safe_test_template == "ST-RC-001"
