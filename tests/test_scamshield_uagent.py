import asyncio
import os
import unittest
from unittest.mock import AsyncMock, patch

import httpx

from agents.scamshield_uagent.backend_client import (
    BackendInvestigationError,
    ScamShieldBackendClient,
)
from agents.scamshield_uagent.chat_models import (
    extract_suspicious_url,
    format_investigation_report,
)


class ChatModelTests(unittest.TestCase):
    def test_extract_explicit_https_url(self) -> None:
        self.assertEqual(
            extract_suspicious_url("Please investigate https://example.com/path."),
            "https://example.com/path",
        )

    def test_extract_bare_domain_as_https_url(self) -> None:
        self.assertEqual(
            extract_suspicious_url("Investigate example.com please"),
            "https://example.com",
        )

    def test_missing_url_returns_none(self) -> None:
        self.assertIsNone(extract_suspicious_url("Is this suspicious?"))

    def test_format_report_uses_only_supplied_values(self) -> None:
        report = {
            "target": "https://example.com",
            "live_research": "completed",
            "risk_score": 16,
            "risk_category": "Low risk indicators",
            "evidence": [{"url": "https://example.com"}],
            "indicators": [{"name": "Test indicator"}],
            "scoring_explanation": "Existing engine explanation.",
            "disclaimer": "Screening aid.",
        }
        text = format_investigation_report(report)
        self.assertIn("Risk score: 16/100", text)
        self.assertIn("Evidence records: 1", text)
        self.assertIn("Existing engine explanation.", text)
        self.assertIn('"target": "https://example.com"', text)


class AgentConstructionTests(unittest.TestCase):
    def test_build_agent_with_installed_chat_protocol(self) -> None:
        from agents.scamshield_uagent.agent import build_agent
        from uagents_core.contrib.protocols.chat import chat_protocol_spec

        with patch.dict(
            os.environ,
            {
                "AGENT_SEED_PHRASE": "test-scamshield-agent-seed",
                "SCAMSHIELD_AGENT_API_KEY": "test-agent-key",
                "AGENT_PORT": "8001",
            },
            clear=False,
        ):
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                with patch(
                    "agents.scamshield_uagent.agent.Agent.include",
                    autospec=True,
                ) as include:
                    agent = build_agent()
            finally:
                loop.close()
                asyncio.set_event_loop(None)

        self.assertEqual(agent.name, "ScamShield Investigation Agent")
        self.assertTrue(agent.address.startswith("agent1"))
        include.assert_called_once()
        included_protocol = include.call_args.args[1]
        self.assertEqual(included_protocol.spec.name, "AgentChatProtocol")
        self.assertEqual(included_protocol.spec.version, "0.3.0")
        self.assertEqual(chat_protocol_spec.name, "AgentChatProtocol")
        self.assertEqual(chat_protocol_spec.version, "0.3.0")

    def test_missing_seed_fails_closed(self) -> None:
        from agents.scamshield_uagent.agent import build_agent

        with patch.dict(
            os.environ,
            {
                "AGENT_SEED_PHRASE": "",
                "SCAMSHIELD_AGENT_API_KEY": "test-agent-key",
            },
            clear=False,
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "AGENT_SEED_PHRASE",
            ):
                build_agent()


class BackendClientTests(unittest.TestCase):
    def test_valid_report_is_returned(self) -> None:
        report = {
            "id": "test-report",
            "target": "https://example.com",
            "risk_score": 8,
            "risk_category": "Low risk indicators",
            "evidence": [],
            "indicators": [],
        }
        response = httpx.Response(
            200,
            json=report,
            request=httpx.Request(
                "POST",
                "http://127.0.0.1:8000/api/internal/agent/investigations/website",
            ),
        )

        mock_client = AsyncMock()
        mock_client.__aenter__.return_value.post = AsyncMock(
            return_value=response
        )

        with patch("httpx.AsyncClient", return_value=mock_client):
            client = ScamShieldBackendClient(
                base_url="http://127.0.0.1:8000",
                agent_api_key="test-agent-secret",
            )
            result = asyncio.run(
                client.investigate_website("https://example.com")
            )

        self.assertEqual(result, report)
        mock_client.__aenter__.return_value.post.assert_awaited_once_with(
            "http://127.0.0.1:8000/api/internal/agent/investigations/website",
            headers={
                "X-ScamShield-Agent-Key": "test-agent-secret",
                "Accept": "application/json",
            },
            json={"url": "https://example.com"},
        )

    def test_backend_http_error_is_preserved_without_secrets(self) -> None:
        response = httpx.Response(
            401,
            json={"detail": "The ScamShield agent API key is invalid."},
            request=httpx.Request(
                "POST",
                "http://127.0.0.1:8000/api/internal/agent/investigations/website",
            ),
        )
        mock_client = AsyncMock()
        mock_client.__aenter__.return_value.post = AsyncMock(
            return_value=response
        )

        with patch("httpx.AsyncClient", return_value=mock_client):
            client = ScamShieldBackendClient(
                base_url="http://127.0.0.1:8000",
                agent_api_key="test-agent-secret",
            )
            with self.assertRaises(BackendInvestigationError) as raised:
                asyncio.run(
                    client.investigate_website("https://example.com")
                )

        self.assertEqual(raised.exception.status_code, 401)
        self.assertNotIn("test-agent-secret", raised.exception.detail)

    def test_missing_agent_key_fails_closed(self) -> None:
        with patch.dict(os.environ, {"SCAMSHIELD_AGENT_API_KEY": ""}, clear=False):
            with patch(
                "agents.scamshield_uagent.backend_client.dotenv_values",
                return_value={"SCAMSHIELD_AGENT_API_KEY": ""},
            ):
                with self.assertRaisesRegex(
                    ValueError,
                    "SCAMSHIELD_AGENT_API_KEY",
                ):
                    ScamShieldBackendClient()

    def test_backend_timeout_returns_safe_error(self) -> None:
        mock_client = AsyncMock()
        mock_client.__aenter__.return_value.post = AsyncMock(
            side_effect=httpx.TimeoutException("timed out")
        )

        with patch("httpx.AsyncClient", return_value=mock_client):
            client = ScamShieldBackendClient(
                base_url="http://127.0.0.1:8000",
                agent_api_key="test-agent-secret",
            )
            with self.assertRaises(BackendInvestigationError) as raised:
                asyncio.run(
                    client.investigate_website("https://example.com")
                )

        self.assertEqual(raised.exception.status_code, 504)
        self.assertNotIn("test-agent-secret", raised.exception.detail)
