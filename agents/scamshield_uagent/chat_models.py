import json
import re
from typing import Any


URL_PATTERN = re.compile(
    r"https?://[^\s<>()]+",
    flags=re.IGNORECASE,
)

BARE_DOMAIN_PATTERN = re.compile(
    r"(?<![@\w])"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}"
    r"(?:/[^\s<>()]*)?",
    flags=re.IGNORECASE,
)


def extract_suspicious_url(text: str) -> str | None:
    """Extract the first explicit or bare public-domain URL from chat text."""
    normalized = text.strip()
    if not normalized:
        return None

    explicit_match = URL_PATTERN.search(normalized)
    if explicit_match:
        return explicit_match.group(0).rstrip(".,;!?")

    bare_match = BARE_DOMAIN_PATTERN.search(normalized)
    if bare_match:
        return f"https://{bare_match.group(0).rstrip('.,;!?')}"

    return None


def format_investigation_report(report: dict[str, Any]) -> str:
    evidence = report.get("evidence")
    evidence_count = len(evidence) if isinstance(evidence, list) else 0
    indicators = report.get("indicators")
    indicator_count = len(indicators) if isinstance(indicators, list) else 0

    lines = [
        "## ScamShield investigation report",
        f"- Target: {report.get('target', 'Not provided')}",
        f"- Live research: {report.get('live_research', 'unknown')}",
        f"- Risk score: {report.get('risk_score', 'unknown')}/100",
        f"- Risk category: {report.get('risk_category', 'unknown')}",
        f"- Evidence records: {evidence_count}",
        f"- Matched indicators: {indicator_count}",
    ]

    scoring_explanation = report.get("scoring_explanation")
    if scoring_explanation:
        lines.append(f"- Explanation: {scoring_explanation}")

    missing = report.get("missing_information")
    if isinstance(missing, list) and missing:
        lines.append("- Missing or limited: " + "; ".join(str(item) for item in missing))

    disclaimer = report.get("disclaimer")
    if disclaimer:
        lines.append(f"- Disclaimer: {disclaimer}")

    lines.extend(
        [
            "",
            "### Structured report",
            "```json",
            json.dumps(report, ensure_ascii=False, indent=2),
            "```",
        ]
    )
    return "\n".join(lines)
