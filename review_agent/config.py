"""Environment and model configuration helpers (stdlib only)."""
from __future__ import annotations

import os

DEFAULT_MODEL = "openai:gpt-4o-mini"

PROVIDER_KEY_ENVS = {
    "openai": ("OPENAI_API_KEY",),
    "azure_openai": ("AZURE_OPENAI_API_KEY",),
    "anthropic": ("ANTHROPIC_API_KEY",),
    "google_genai": ("GOOGLE_API_KEY", "GEMINI_API_KEY"),
    "google": ("GOOGLE_API_KEY", "GEMINI_API_KEY"),
    "groq": ("GROQ_API_KEY",),
    "mistralai": ("MISTRAL_API_KEY",),
    "cohere": ("COHERE_API_KEY",),
    "xai": ("XAI_API_KEY",),
    "deepseek": ("DEEPSEEK_API_KEY",),
    "fireworks": ("FIREWORKS_API_KEY",),
    "together": ("TOGETHER_API_KEY",),
    "openrouter": ("OPENROUTER_API_KEY",),
    "huggingface": ("HUGGINGFACEHUB_API_TOKEN",),
}
KEYLESS_PROVIDERS = {"ollama"}


def resolve_model_name(model_name: str | None = None) -> str:
    name = (model_name or os.environ.get("AI_REVIEW_MODEL") or DEFAULT_MODEL).strip()
    if not name:
        name = DEFAULT_MODEL
    if ":" not in name:
        name = f"openai:{name}"
    return name


def provider_from_model(model_name: str) -> str:
    return model_name.split(":", 1)[0].strip().lower() if ":" in model_name else "openai"


def has_llm_credentials(model_name: str | None = None, api_key: str | None = None) -> bool:
    if api_key and api_key.strip():
        return True
    if os.environ.get("AI_REVIEW_API_KEY", "").strip():
        return True
    provider = provider_from_model(resolve_model_name(model_name))
    if provider in KEYLESS_PROVIDERS:
        return True
    env_names = PROVIDER_KEY_ENVS.get(provider)
    if not env_names:
        return True
    return any(os.environ.get(name, "").strip() for name in env_names)


def env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")
