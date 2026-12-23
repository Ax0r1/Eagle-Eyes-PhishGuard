"""Environment-only configuration. Keys are never read from files in the repo."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(slots=True)
class ProviderConfig:
    name: str  # "openai" | "anthropic"
    api_key: str
    model: str
    base_url: str

    @property
    def configured(self) -> bool:
        return bool(self.api_key and self.model)


@dataclass(slots=True)
class Settings:
    llm_mode: str  # auto | openai | claude | parallel | fallback | off
    timeout_seconds: float
    openai: ProviderConfig
    anthropic: ProviderConfig

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            llm_mode=os.getenv("PHISHGUARD_LLM_MODE", "auto").strip().lower(),
            timeout_seconds=float(os.getenv("PHISHGUARD_LLM_TIMEOUT", "30")),
            openai=ProviderConfig(
                name="openai",
                api_key=os.getenv("OPENAI_API_KEY", ""),
                model=os.getenv("OPENAI_MODEL", ""),
                base_url=os.getenv(
                    "OPENAI_BASE_URL", "https://api.openai.com/v1"
                ).rstrip("/"),
            ),
            anthropic=ProviderConfig(
                name="anthropic",
                api_key=os.getenv("ANTHROPIC_API_KEY", ""),
                model=os.getenv("ANTHROPIC_MODEL", ""),
                base_url=os.getenv(
                    "ANTHROPIC_BASE_URL", "https://api.anthropic.com"
                ).rstrip("/"),
            ),
        )

    def public_status(self) -> dict:
        """Safe to expose: booleans and model names only, never keys."""
        return {
            "llm_mode": self.llm_mode,
            "openai": {
                "configured": self.openai.configured,
                "model": self.openai.model or None,
                "base_url": self.openai.base_url,
            },
            "anthropic": {
                "configured": self.anthropic.configured,
                "model": self.anthropic.model or None,
                "base_url": self.anthropic.base_url,
            },
        }
