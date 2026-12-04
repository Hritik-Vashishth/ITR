"""Local, conservative screening. No network, no automatic redaction."""
import re
import unicodedata

RULES = {
    "private-key": r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
    "github-token": r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
    "aws-access-key": r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    "bearer-token": r"(?i)\bbearer[ \t]+[A-Za-z0-9._~+/-]{12,}",
    "credential-assignment": r"""(?im)\b(?:password|passwd|api[_-]?key|access[_-]?token|client[_-]?secret|secret[_-]?key|gh_token|github_token|authorization)\s*[:=]\s*["']?[^\s"']{4,}""",
    "credential-url": r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@",
}
def findings(data):
    """Return rule names only; never disclose matching text."""
    text = unicodedata.normalize("NFKC", data.decode("utf-8"))
    out = [name for name, pattern in RULES.items() if re.search(pattern, text)]
    if any(unicodedata.category(c) in ("Cc", "Cf") and c not in "\n\r\t" for c in text):
        out.append("unsafe-control-character")
    return out

def screen(data):
    hits = findings(data)
    if hits:
        raise ValueError("local security screening blocked report: " + ", ".join(hits))

def check_allowlist(repo, issue, allowed):
    if not allowed:
        raise ValueError("explicit destination allowlist required")
    if not any(item.lower() == f"{repo}#{issue}".lower() for item in allowed):
        raise ValueError("destination not in explicit allowlist")
