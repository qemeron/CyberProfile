"""Email authentication posture: MX, SPF, DMARC and DKIM evaluation from DNS records."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Callable
from typing import Any

from cyberprofile.core.models import Finding
from cyberprofile.core.severity import Severity
from cyberprofile.utils.errors import NetworkError

MODULE = "email"
SPF_LOOKUP_LIMIT = 10
_LOOKUP_PREFIXES = ("include:", "a:", "a/", "mx:", "mx/", "ptr:", "exists:", "redirect=")
_PENALTY = {Severity.CRITICAL: 40, Severity.HIGH: 25, Severity.MEDIUM: 15, Severity.LOW: 5, Severity.INFO: 0}

TxtFetcher = Callable[[str], list[str]]


def _f(domain: str, title: str, sev: Severity, desc: str, evidence: str = "", fix: str = "") -> Finding:
    return Finding(MODULE, domain, title, sev, desc, evidence, fix)


def _tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        key, sep, value = part.strip().partition("=")
        if sep and key.strip():
            tags[key.strip().lower()] = value.strip()
    return tags


# --------------------------------------------------------------------- MX
def evaluate_mx(domain: str, mx: list[tuple[int, str]], fallback: list[str]) -> list[Finding]:
    if len(mx) == 1 and mx[0][1] in ("", "."):
        return [_f(domain, "Domain publishes a null MX (does not accept email)", Severity.INFO,
                   "A null MX (RFC 7505) explicitly states that the domain receives no email.", "0 .")]
    if not mx:
        if fallback:
            return [_f(domain, "No MX record; mail delivery uses implicit A/AAAA fallback", Severity.LOW,
                       "Senders fall back to the domain's address records, which is rarely intended.",
                       ", ".join(fallback), "Publish explicit MX records, or a null MX if the domain sends no mail.")]
        return [_f(domain, "Domain cannot receive email (no MX or address records)", Severity.INFO,
                   "No MX, A or AAAA records exist, so the domain cannot receive email.", "",
                   "Publish a null MX (\"0 .\") together with SPF '-all' to signal that no mail is sent.")]
    if len(mx) == 1:
        return [_f(domain, "Single mail exchanger (no redundancy)", Severity.LOW,
                   "Only one MX host is published; mail delivery depends on a single server.", f"{mx[0][0]} {mx[0][1]}",
                   "Consider a secondary MX.")]
    return []


# -------------------------------------------------------------------- SPF
def _count_lookups(record: str, fetch: TxtFetcher | None, seen: set[str], depth: int = 0) -> int:
    count = 0
    for term in record.split()[1:]:
        mech = term.lstrip("+-~?").lower()
        if not (mech in ("a", "mx", "ptr") or mech.startswith(_LOOKUP_PREFIXES)):
            continue
        count += 1
        if fetch is None or depth >= 10:
            continue
        if mech.startswith(("include:", "redirect=")):
            target = mech.split(":", 1)[1] if mech.startswith("include:") else mech.split("=", 1)[1]
            if target in seen:
                continue
            seen.add(target)
            try:
                nested = [r for r in fetch(target) if r.lower().startswith("v=spf1")]
            except NetworkError:
                continue
            if nested:
                count += _count_lookups(nested[0], fetch, seen, depth + 1)
    return count


def evaluate_spf(domain: str, txt_records: list[str], fetch: TxtFetcher | None = None) -> tuple[dict[str, Any], list[Finding]]:
    records = [r for r in txt_records if r.strip().lower().startswith("v=spf1")]
    info: dict[str, Any] = {"records": records}
    if not records:
        return info, [_f(domain, "No SPF record", Severity.MEDIUM, "Without SPF any server can claim to send mail for "
                         "this domain.", "", "Publish an SPF record ending in '-all' (or '~all' while testing).")]
    if len(records) > 1:
        return info, [_f(domain, "Multiple SPF records", Severity.HIGH, "RFC 7208 requires exactly one SPF record; "
                         "receivers treat multiple records as a permanent error.", "\n".join(records),
                         "Merge them into a single SPF record.")]
    record = records[0]
    terms = [t.lower() for t in record.split()[1:]]
    qualifier = next((t[:-3] or "+" for t in terms if t.endswith("all") and t.lstrip("+-~?") == "all"), None)
    info["all"] = qualifier
    findings: list[Finding] = []
    if qualifier == "+":
        findings.append(_f(domain, "SPF allows any sender (+all)", Severity.HIGH, "'+all' authorises every server on "
                           "the internet to send mail for the domain.", record, "Replace '+all' with '-all'."))
    elif qualifier == "?":
        findings.append(_f(domain, "SPF ends with neutral '?all'", Severity.MEDIUM, "A neutral result gives receivers "
                           "no guidance about unauthorised senders.", record, "Use '-all' (or '~all')."))
    elif qualifier == "~":
        findings.append(_f(domain, "SPF uses soft fail (~all)", Severity.LOW, "Unauthorised mail is only marked, not "
                           "rejected; DMARC enforcement is needed for protection.", record, "Move to '-all' once all senders are listed."))
    elif qualifier == "-":
        findings.append(_f(domain, "SPF record is strict (-all)", Severity.INFO, "Unauthorised senders fail SPF.", record))
    elif any(t.startswith("redirect=") for t in terms):
        findings.append(_f(domain, "SPF delegates its policy via redirect=", Severity.INFO,
                           "The final policy comes from the redirect target.", record))
    else:
        findings.append(_f(domain, "SPF record has no 'all' mechanism", Severity.MEDIUM, "Without a terminating 'all' "
                           "the default result is neutral.", record, "End the record with '-all'."))
    lookups = _count_lookups(record, fetch, {domain})
    info["dns_lookups"] = lookups
    if lookups > SPF_LOOKUP_LIMIT:
        findings.append(_f(domain, f"SPF exceeds the 10 DNS-lookup limit ({lookups})", Severity.MEDIUM,
                           "Receivers return a permanent error when evaluation needs more than 10 DNS lookups.", record,
                           "Flatten includes or remove unused senders."))
    return info, findings


# ------------------------------------------------------------------ DMARC
def evaluate_dmarc(domain: str, txt_records: list[str]) -> tuple[dict[str, Any], list[Finding]]:
    records = [r for r in txt_records if r.strip().lower().startswith("v=dmarc1")]
    info: dict[str, Any] = {"records": records}
    if not records:
        return info, [_f(domain, "No DMARC record", Severity.MEDIUM, "Without DMARC receivers have no policy for mail "
                         "failing SPF/DKIM, and spoofing of the exact domain is easier.", "",
                         "Publish '_dmarc' TXT 'v=DMARC1; p=none; rua=mailto:...' and move to quarantine/reject.")]
    if len(records) > 1:
        return info, [_f(domain, "Multiple DMARC records", Severity.HIGH, "Multiple DMARC records make the policy "
                         "invalid.", "\n".join(records), "Keep exactly one DMARC record.")]
    record = records[0]
    tags = _tags(record)
    info["tags"] = tags
    policy = tags.get("p", "").lower()
    info["policy"] = policy
    findings: list[Finding] = []
    if policy not in ("none", "quarantine", "reject"):
        findings.append(_f(domain, "DMARC policy (p=) is missing or invalid", Severity.MEDIUM,
                           "The record has no valid 'p' tag, so receivers ignore it.", record, "Add p=quarantine or p=reject."))
    elif policy == "none":
        findings.append(_f(domain, "DMARC policy is 'none' (monitoring only)", Severity.MEDIUM,
                           "Spoofed mail is still delivered.", record, "Move to p=quarantine and then p=reject."))
    elif policy == "quarantine":
        findings.append(_f(domain, "DMARC policy is 'quarantine'", Severity.LOW, "Failing mail goes to spam.", record,
                           "Consider p=reject once reports look clean."))
    else:
        findings.append(_f(domain, "DMARC policy is 'reject'", Severity.INFO, "Failing mail is rejected.", record))
    pct = tags.get("pct", "100")
    if pct.isdigit() and int(pct) < 100:
        findings.append(_f(domain, f"DMARC policy applies to only {int(pct)}% of mail", Severity.LOW,
                           "The rest of failing mail is treated with a weaker policy.", record, "Raise pct to 100."))
    if not tags.get("rua"):
        findings.append(_f(domain, "DMARC has no aggregate reporting address (rua)", Severity.LOW,
                           "Without reports you cannot see who sends mail as your domain.", record, "Add rua=mailto:..."))
    return info, findings


# ------------------------------------------------------------------- DKIM
def _rsa_bits(key_len: int) -> int:
    for threshold, bits in ((540, 4096), (420, 3072), (290, 2048), (160, 1024), (90, 512)):
        if key_len >= threshold:
            return bits
    return key_len * 8


def evaluate_dkim(domain: str, selector: str, txt_records: list[str]) -> tuple[dict[str, Any], list[Finding]]:
    records = [r for r in txt_records if "p=" in r.replace(" ", "").lower() or r.lower().startswith("v=dkim1")]
    info: dict[str, Any] = {"selector": selector, "records": records}
    if not records:
        return info, [_f(domain, f"No DKIM record for selector '{selector}'", Severity.LOW,
                         "No public key was found for this selector. Other selectors may exist.", f"{selector}._domainkey.{domain}",
                         "Check the selector used in your mail headers (DKIM-Signature s=).")]
    tags = _tags(records[0])
    info["tags"] = {k: v for k, v in tags.items() if k != "p"}
    key = tags.get("p", "").replace(" ", "")
    findings: list[Finding] = []
    if not key:
        findings.append(_f(domain, f"DKIM key for selector '{selector}' is revoked (empty p=)", Severity.INFO,
                           "An empty public key means the key was revoked.", records[0]))
    else:
        key_type = tags.get("k", "rsa").lower()
        info["key_type"] = key_type
        if key_type == "rsa":
            try:
                bits = _rsa_bits(len(base64.b64decode(key, validate=False)))
            except (binascii.Error, ValueError):
                bits = 0
            info["estimated_rsa_bits"] = bits
            if bits >= 2048:
                findings.append(_f(domain, f"DKIM key is RSA ~{bits} bits", Severity.INFO, "Key length is adequate.", selector))
            elif bits >= 1024:
                findings.append(_f(domain, f"DKIM key is RSA ~{bits} bits (below 2048)", Severity.LOW,
                                   "1024-bit RSA is considered weak for new deployments.", selector, "Rotate to a 2048-bit key."))
            else:
                findings.append(_f(domain, "DKIM key is too short or unreadable", Severity.MEDIUM,
                                   "Very short RSA keys can be factored.", selector, "Rotate to a 2048-bit key."))
        else:
            findings.append(_f(domain, f"DKIM key type is {key_type}", Severity.INFO, "Non-RSA key published.", selector))
    if "y" in tags.get("t", "").lower().split(":"):
        findings.append(_f(domain, "DKIM selector is in testing mode (t=y)", Severity.LOW,
                           "Receivers may ignore DKIM failures while t=y is set.", records[0], "Remove t=y after testing."))
    return info, findings


# ------------------------------------------------------------------ grade
def grade(findings: list[Finding]) -> tuple[str, int]:
    score = max(0, 100 - sum(_PENALTY[f.severity] for f in findings))
    for letter, minimum in (("A", 90), ("B", 80), ("C", 65), ("D", 50)):
        if score >= minimum:
            return letter, score
    return "F", score
