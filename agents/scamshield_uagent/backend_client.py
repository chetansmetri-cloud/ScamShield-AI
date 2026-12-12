import os
from pathlib import Path
from typing import Any

import httpx
from dotenv import dotenv_values, load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[2]
ENV_FILE = PROJECT_ROOT / ".env"
load_dotenv(ENV_FILE)


class BackendInvestigationError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class ScamShieldBackendClient:
    def __init__(
        self,
        *,
        base_url: str | None = None,
        agent_api_key: str | None = None,
        timeout: float = 90.0,
    ) -> None:
        configured_url = (
            base_url
            or os.getenv("SCAMSHIELD_API_URL")
            or str(dotenv_values(ENV_FILE).get("SCAMSHIELD_API_URL") or "")
            or "http://127.0.0.1:8000"
        )
        configured_key = (
            agent_api_key
            or os.getenv("SCAMSHIELD_AGENT_API_KEY")
            or str(dotenv_values(ENV_FILE).get("SCAMSHIELD_AGENT_API_KEY") or "")
        )

        self.base_url = configured_url.rstrip("/")
        self.agent_api_key = configured_key.strip()
        self.timeout = timeout

        if not self.agent_api_key:
            raise ValueError(
                "SCAMSHIELD_AGENT_API_KEY is required for the ScamShield agent."
            )

    async def investigate_website(self, url: str) -> dict[str, Any]:
        endpoint = (
            f"{self.base_url}/api/internal/agent/investigations/website"
        )
        headers = {
            "X-ScamShield-Agent-Key": self.agent_api_key,
            "Accept": "application/json",
        }

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.post(
                    endpoint,
                    headers=headers,
                    json={"url": url},
                )
        except httpx.TimeoutException as exc:
            raise BackendInvestigationError(
                504,
                "ScamShield did not complete the investigation before the timeout.",
            ) from exc
        except httpx.RequestError as exc:
            raise BackendInvestigationError(
                502,
                "ScamShield could not be reached.",
            ) from exc

        if not response.is_success:
            try:
                payload = response.json()
                detail = (
                    payload.get("detail")
                    if isinstance(payload, dict)
                    else None
                )
            except ValueError:
                detail = None
            raise BackendInvestigationError(
                response.status_code,
                str(detail or "ScamShield rejected the investigation request."),
            )

        try:
            report = response.json()
        except ValueError as exc:
            raise BackendInvestigationError(
                502,
                "ScamShield returned an unreadable investigation response.",
            ) from exc

        if not isinstance(report, dict):
            raise BackendInvestigationError(
                502,
                "ScamShield returned an invalid investigation response.",
            )
        return report
