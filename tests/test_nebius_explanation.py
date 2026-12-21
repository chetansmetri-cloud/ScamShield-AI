import asyncio
import os
import unittest
from unittest.mock import AsyncMock, patch

import httpx
from fastapi.testclient import TestClient

from app.main import app, get_current_user
from app.nebius_explanation import generate_nebius_explanation


class NebiusExplanationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.report = {
            "id": "report-1",
            "investigation_type": "website",
            "target": "https://example.com",
            "risk_score": 8,
            "risk_category": "Low risk indicators",
            "scoring_explanation": "Existing rule-based explanation.",
            "indicators": [
                {
                    "name": "Public allegation",
                    "classification": "public_allegation",
                    "evidence": "A complaint",
                    "score_contribution": 8,
                }
            ],
            "evidence": [
                {
                    "title": "Example complaint",
                    "url": "https://forum.example.net/post/1",
                    "source_type": "search_result",
                    "provider": "TinyFish Search",
                    "relevance": "target_related",
                    "excerpt": "A public complaint.",
                }
            ],
            "missing_information": ["No page content was fetched."],
        }

    async def test_successful_mocked_response_preserves_score(self) -> None:
        output = {
            "assessment": "A public complaint is mentioned.",
            "interpretations": ["The complaint should be treated as an allegation."],
            "evidence_references": [0],
            "unknowns": ["Independent ownership verification is unavailable."],
        }
        response = httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": __import__("json").dumps(output)
                        }
                    }
                ]
            },
        )
        mock_client = AsyncMock()
        mock_client.__aenter__.return_value.post = AsyncMock(
            return_value=response
        )

        with patch.dict(
            os.environ,
            {
                "NEBIUS_API_KEY": "test-nebius-key",
                "NEBIUS_MODEL": "openai/gpt-oss-120b",
                "NEBIUS_BASE_URL": "https://api.tokenfactory.nebius.com/v1",
            },
        ):
            with patch("app.nebius_explanation.httpx.AsyncClient", return_value=mock_client):
                result = await generate_nebius_explanation(self.report)

        self.assertEqual(result["status"], "available")
        self.assertIsInstance(result["latency_ms"], int)
        self.assertGreaterEqual(result["latency_ms"], 0)
        self.assertEqual(result["original_risk_score"], 8)
        self.assertFalse(result["rule_based_score_changed"])
        self.assertEqual(result["cited_evidence"][0]["index"], 0)
        request_json = mock_client.__aenter__.return_value.post.await_args.kwargs["json"]
        self.assertEqual(request_json["model"], "openai/gpt-oss-120b")
        self.assertEqual(
            request_json["response_format"]["json_schema"]["name"],
            "scamshield_evidence_explanation",
        )

    async def test_missing_key_returns_graceful_unavailable_result(self) -> None:
        with patch.dict(os.environ, {"NEBIUS_API_KEY": ""}):
            result = await generate_nebius_explanation(self.report)

        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["reason"], "missing_api_key")
        self.assertEqual(result["model"], "openai/gpt-oss-120b")

    async def test_timeout_returns_graceful_unavailable_result(self) -> None:
        mock_client = AsyncMock()
        mock_client.__aenter__.return_value.post = AsyncMock(
            side_effect=httpx.TimeoutException("timed out")
        )

        with patch.dict(os.environ, {"NEBIUS_API_KEY": "test-nebius-key"}):
            with patch("app.nebius_explanation.httpx.AsyncClient", return_value=mock_client):
                result = await generate_nebius_explanation(self.report)

        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["reason"], "timeout")

    async def test_http_error_returns_graceful_unavailable_result(self) -> None:
        mock_client = AsyncMock()
        mock_client.__aenter__.return_value.post = AsyncMock(
            return_value=httpx.Response(429, json={"detail": "limited"})
        )

        with patch.dict(os.environ, {"NEBIUS_API_KEY": "test-nebius-key"}):
            with patch("app.nebius_explanation.httpx.AsyncClient", return_value=mock_client):
                result = await generate_nebius_explanation(self.report)

        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["reason"], "rate_limited")

    async def test_server_http_error_returns_graceful_unavailable_result(self) -> None:
        mock_client = AsyncMock()
        mock_client.__aenter__.return_value.post = AsyncMock(
            return_value=httpx.Response(503, json={"detail": "unavailable"})
        )

        with patch.dict(os.environ, {"NEBIUS_API_KEY": "test-nebius-key"}):
            with patch(
                "app.nebius_explanation.httpx.AsyncClient",
                return_value=mock_client,
            ):
                result = await generate_nebius_explanation(self.report)

        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["reason"], "http_503")

    async def test_malformed_response_is_rejected_gracefully(self) -> None:
        mock_client = AsyncMock()
        mock_client.__aenter__.return_value.post = AsyncMock(
            return_value=httpx.Response(
                200,
                json={"choices": [{"message": {"content": "{invalid"}}]},
            )
        )

        with patch.dict(os.environ, {"NEBIUS_API_KEY": "test-nebius-key"}):
            with patch("app.nebius_explanation.httpx.AsyncClient", return_value=mock_client):
                result = await generate_nebius_explanation(self.report)

        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["reason"], "invalid_response")

    async def test_invalid_evidence_reference_is_rejected(self) -> None:
        output = {
            "assessment": "An unsupported interpretation.",
            "interpretations": ["This references evidence that was not supplied."],
            "evidence_references": [99],
            "unknowns": [],
        }
        mock_client = AsyncMock()
        mock_client.__aenter__.return_value.post = AsyncMock(
            return_value=httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": __import__("json").dumps(output)
                            }
                        }
                    ]
                },
            )
        )

        with patch.dict(os.environ, {"NEBIUS_API_KEY": "test-nebius-key"}):
            with patch("app.nebius_explanation.httpx.AsyncClient", return_value=mock_client):
                result = await generate_nebius_explanation(self.report)

        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["reason"], "invalid_evidence_reference")


class NebiusWebsiteRouteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app)
        app.dependency_overrides[get_current_user] = lambda: {
            "id": "test-user",
            "email": "test@example.com",
            "display_name": "Test User",
            "role": "user",
        }
        self.addCleanup(app.dependency_overrides.pop, get_current_user, None)

    def test_public_route_attaches_optional_explanation_without_score_change(self) -> None:
        report = {
            "id": "website-report",
            "investigation_type": "website",
            "target": "https://example.com",
            "risk_score": 8,
            "risk_category": "Low risk indicators",
            "evidence": [],
            "indicators": [],
        }
        explanation = {
            "status": "available",
            "provider": "Nebius Token Factory",
            "rule_based_score_changed": False,
            "assessment": "No unsupported finding was added.",
        }

        with patch("app.main.validate_external_url", return_value="https://example.com"):
            with patch(
                "app.main.investigate_website",
                new=AsyncMock(return_value=report),
            ):
                with patch(
                    "app.main.generate_nebius_explanation",
                    new=AsyncMock(return_value=explanation),
                ):
                    with patch("app.main.store.save"):
                        response = self.client.post(
                            "/api/investigations/website",
                            json={
                                "url": "https://example.com",
                                "include_ai_explanation": True,
                            },
                        )

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["risk_score"], 8)
        self.assertEqual(
            body["nebius_explanation"]["rule_based_score_changed"],
            False,
        )

    def test_internal_route_attaches_optional_explanation(self) -> None:
        report = {
            "id": "agent-report",
            "investigation_type": "website",
            "target": "https://example.com",
            "risk_score": 0,
            "risk_category": "Low risk indicators",
            "evidence": [],
            "indicators": [],
        }

        with patch.dict(
            os.environ,
            {"SCAMSHIELD_AGENT_API_KEY": "test-agent-key"},
        ):
            with patch("app.main.validate_external_url", return_value="https://example.com"):
                with patch(
                    "app.main.investigate_website",
                    new=AsyncMock(return_value=report),
                ):
                    with patch(
                        "app.main.generate_nebius_explanation",
                        new=AsyncMock(
                            return_value={
                                "status": "available",
                                "rule_based_score_changed": False,
                            }
                        ),
                    ):
                        response = self.client.post(
                            "/api/internal/agent/investigations/website",
                            headers={
                                "X-ScamShield-Agent-Key": "test-agent-key"
                            },
                            json={
                                "url": "https://example.com",
                                "include_ai_explanation": True,
                            },
                        )

        self.assertEqual(response.status_code, 200)
        self.assertFalse(
            response.json()["nebius_explanation"][
                "rule_based_score_changed"
            ]
        )
