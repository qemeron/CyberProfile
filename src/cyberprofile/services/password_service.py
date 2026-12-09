"""Local password strength assessment. Never stores or transmits passwords."""

from __future__ import annotations

import math
import re

from cyberprofile.core.models import Finding, ModuleResult
from cyberprofile.core.severity import Severity
from cyberprofile.services.common import Stopwatch
from cyberprofile.utils.errors import ValidationError

MODULE = "password"

COMMON = {"password","123456","123456789","qwerty","letmein","admin","welcome","iloveyou","monkey","dragon","haslo","zaq12wsx"}


def assess_password(password: str) -> ModuleResult:
    if password is None:
        raise ValidationError("Password is required.")
    if len(password) > 256:
        raise ValidationError("Password is too long for analysis.")
    watch = Stopwatch()
    result = ModuleResult(module=MODULE, target="local-password", profile="local")
    # Do not include password in summary/data/evidence.
    length = len(password)
    classes = {
        "lower": bool(re.search(r"[a-z]", password)),
        "upper": bool(re.search(r"[A-Z]", password)),
        "digit": bool(re.search(r"\d", password)),
        "symbol": bool(re.search(r"[^A-Za-z0-9]", password)),
        "space": " " in password,
    }
    pool = 0
    if classes["lower"]: pool += 26
    if classes["upper"]: pool += 26
    if classes["digit"]: pool += 10
    if classes["symbol"]: pool += 33
    if classes["space"]: pool += 1
    entropy = length * math.log2(pool) if pool else 0.0
    issues = []
    if length < 12: issues.append("Use at least 12 characters (longer is better).")
    if sum(1 for k in ("lower","upper","digit","symbol") if classes[k]) < 3:
        issues.append("Use a mix of character classes or a long passphrase.")
    low = password.lower()
    if low in COMMON or any(c in low for c in COMMON):
        issues.append("Avoid common passwords or predictable words.")
    if re.search(r"(.)\1{2,}", password): issues.append("Avoid repeated characters.")
    if re.search(r"(0123|1234|2345|abcd|qwer|asdf)", low): issues.append("Avoid sequences.")
    score = 0
    score += min(40, length * 2)
    score += sum(10 for k in ("lower","upper","digit","symbol") if classes[k])
    score += 10 if entropy >= 60 else 0
    score -= 25 if any(c in low for c in COMMON) else 0
    score -= 10 if length < 8 else 0
    score = max(0, min(100, score))
    label = "strong" if score >= 75 else "moderate" if score >= 45 else "weak"
    sev = Severity.INFO if label=="strong" else Severity.LOW if label=="moderate" else Severity.MEDIUM
    result.data = {"length": length, "classes": classes, "entropy_bits_estimate": round(entropy,1), "score": score, "label": label, "issues": issues}
    result.findings.append(Finding(
        MODULE, "local-password", f"Password strength: {label} ({score}/100, ~{entropy:.1f} bits)", sev,
        "Local-only estimate based on length/character variety/patterns. Real strength also depends on uniqueness and MFA.",
        f"length={length}; classes={','.join(k for k,v in classes.items() if v)}; issues={len(issues)}",
        "Use a unique long passphrase (14+ chars), password manager, and MFA. Do not reuse passwords.",
    ))
    result.summary = f"Password assessed locally: {label} ({score}/100)."
    result.duration = watch.elapsed
    return result
