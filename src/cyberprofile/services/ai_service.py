"""AI assistant service.

Uses configured provider. Never fabricates scan results; it only summarizes provided data.
Sends data only when user enabled ai_allow_data.
"""

from __future__ import annotations

import json

import requests

from cyberprofile.core.models import ModuleResult
from cyberprofile.utils.errors import ValidationError

MODULE = "ai"


def _build_prompt(question: str, context: dict) -> str:
    return (
        "You are CyberProfile AI Assistant. Use ONLY the provided context. "
        "If data is missing, say what is missing. Do not invent vulnerabilities or scan results. "
        "Provide: explanation, risks, remediation, and next steps. Cite context sections you used.\n\n"
        f"QUESTION:\n{question}\n\nCONTEXT JSON:\n{json.dumps(context, ensure_ascii=False)[:120000]}"
    )


def ask_ai(settings, question: str, context: dict) -> ModuleResult:
    if not question or not question.strip():
        raise ValidationError("Question is required.")
    if not getattr(settings, "ai_allow_data", False):
        raise ValidationError("AI data sharing is disabled. Enable 'Allow sending selected report context to AI' in Settings after reviewing privacy.")
    provider = getattr(settings, "ai_provider", "none")
    if provider == "none":
        raise ValidationError("AI provider is set to none. Configure provider in Settings.")
    base = (getattr(settings, "ai_base_url", "") or "").rstrip("/")
    model = getattr(settings, "ai_model", "") or "gpt-4o-mini"
    key = settings.effective_ai_key()
    if provider == "openai_compatible":
        if not base:
            raise ValidationError("AI base URL is required for OpenAI-compatible provider.")
        if not key:
            raise ValidationError("AI API key is required (or set CYBERPROFILE_AI_API_KEY).")
        url = base + "/chat/completions"
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": "You are a careful cybersecurity assistant. Never invent evidence."},
                {"role": "user", "content": _build_prompt(question.strip(), context)},
            ],
            "temperature": 0.2,
        }
        resp = requests.post(url, headers=headers, json=payload, timeout=max(20, settings.http_timeout))
        data = resp.json() if "json" in resp.headers.get("content-type","" ) else {"raw": resp.text[:2000]}
        if resp.status_code >= 400:
            raise ValidationError(f"AI request failed: HTTP {resp.status_code}: {str(data)[:500]}")
        answer = (((data.get("choices") or [{}])[0].get("message") or {}).get("content")) or ""
        return ModuleResult(module=MODULE, target=model, summary="AI response generated from provided context.", data={"answer": answer, "raw": data, "model": model})
    if provider == "ollama":
        url = (base or "http://localhost:11434").rstrip("/") + "/api/generate"
        payload = {"model": model, "prompt": _build_prompt(question.strip(), context), "stream": False}
        resp = requests.post(url, json=payload, timeout=max(20, settings.http_timeout))
        data = resp.json() if "json" in resp.headers.get("content-type","" ) else {"raw": resp.text[:2000]}
        if resp.status_code >= 400:
            raise ValidationError(f"Ollama request failed: HTTP {resp.status_code}: {str(data)[:500]}")
        return ModuleResult(module=MODULE, target=model, summary="AI response generated from provided context.", data={"answer": data.get("response",""), "raw": data, "model": model})
    raise ValidationError("Unsupported AI provider.")
