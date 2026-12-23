"""AgentMail (agentmail.to) platform + guardrails plugin for Hermes Agent."""

from __future__ import annotations

from . import adapter, guardrails


def register(ctx) -> None:
    adapter.register(ctx)
    guardrails.register(ctx)
