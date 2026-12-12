import os
from pathlib import Path

from dotenv import load_dotenv
from uagents import Agent, Context, Protocol
from uagents_core.contrib.protocols.chat import (
    ChatAcknowledgement,
    ChatMessage,
    EndSessionContent,
    TextContent,
    chat_protocol_spec,
)

from .backend_client import (
    BackendInvestigationError,
    ScamShieldBackendClient,
)
from .chat_models import extract_suspicious_url, format_investigation_report


PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


def _agent_port() -> int:
    value = os.getenv("AGENT_PORT", "8001").strip()
    try:
        port = int(value)
    except ValueError as exc:
        raise RuntimeError("AGENT_PORT must be a valid port number.") from exc
    if not 1 <= port <= 65535:
        raise RuntimeError("AGENT_PORT must be between 1 and 65535.")
    return port


def build_agent() -> Agent:
    seed = os.getenv("AGENT_SEED_PHRASE", "").strip()
    if not seed:
        raise RuntimeError(
            "AGENT_SEED_PHRASE is required. Add a unique agent seed to the "
            "environment before starting the uAgent."
        )

    backend_client = ScamShieldBackendClient()
    port = _agent_port()

    agent = Agent(
        name="ScamShield Investigation Agent",
        seed=seed,
        port=port,
        mailbox=True,
        publish_agent_details=True,
        description=(
            "Investigates suspicious public websites through ScamShield AI "
            "using TinyFish evidence and explainable rule-based analysis."
        ),
    )

    protocol = Protocol(spec=chat_protocol_spec)

    @protocol.on_message(ChatAcknowledgement)
    async def handle_ack(
        ctx: Context,
        sender: str,
        msg: ChatAcknowledgement,
    ) -> None:
        ctx.logger.debug(
            "Received chat acknowledgement from %s for %s",
            sender,
            msg.acknowledged_msg_id,
        )

    @protocol.on_message(ChatMessage)
    async def handle_message(
        ctx: Context,
        sender: str,
        msg: ChatMessage,
    ) -> None:
        await ctx.send(
            sender,
            ChatAcknowledgement(
                acknowledged_msg_id=msg.msg_id,
            ),
        )

        text = msg.text().strip()
        url = extract_suspicious_url(text)
        if not url:
            response = (
                "Please send an HTTP(S) website URL to investigate. "
                "For example: https://example.com"
            )
        else:
            try:
                report = await backend_client.investigate_website(url)
                response = format_investigation_report(report)
            except BackendInvestigationError as exc:
                ctx.logger.warning(
                    "ScamShield investigation failed with status %d",
                    exc.status_code,
                )
                response = (
                    "ScamShield could not complete the investigation. "
                    f"Status: {exc.status_code}. {exc.detail}"
                )

        await ctx.send(
            sender,
            ChatMessage(
                content=[
                    TextContent(type="text", text=response),
                    EndSessionContent(type="end-session"),
                ],
            ),
        )

    agent.include(protocol, publish_manifest=True)
    return agent


def main() -> None:
    agent = build_agent()
    agent.run()


if __name__ == "__main__":
    main()
