import re
from typing import List, Tuple, Dict

# Define rules as (name, regex, weight)
RULES = [
    ("SQL_INJECTION", re.compile(r"(?i)(union\s+select|select\s+.*from|or\s+1=1|--|;--|/\*|benchmark\(|sleep\(|information_schema)"), 5),
    ("XSS", re.compile(r"(?i)(<script>|</script>|javascript:|onerror=|onload=|document\.cookie)"), 4),
    ("DIR_TRAVERSAL", re.compile(r"(../|%2e%2e%2f|%2e%2e\/|%2e%2e)"), 3),
    ("FILE_INCLUDE", re.compile(r"(?i)(php://|data:/|file://|http://|https://)"), 3),
    ("SUSPICIOUS_UA", re.compile(r"(?i)(sqlmap|nmap|nikto|masscan|fscan|curl)"), 1),
]

THRESHOLD = 6

def normalize_value(v: str) -> str:
    try:
        v = v.strip()
    except Exception:
        v = str(v)
    return v

def score_payload(payload: str) -> Tuple[int, List[str]]:
    """Return total score and list of matched rule names"""
    score = 0
    matched = []
    if not payload:
        return score, matched
    for name, pattern, weight in RULES:
        if pattern.search(payload):
            score += weight
            matched.append(name)
    return score, matched

def is_malicious(inputs: Dict[str, str]) -> Dict[str, object]:
    """Inputs: dict of field_name -> value. Returns dict with score, matched, verdict."""
    total = 0
    matched_rules = []
    for k, v in inputs.items():
        v_norm = normalize_value(v)
        s, m = score_payload(v_norm)
        if s:
            matched_rules.extend(m)
        total += s
    verdict = total >= THRESHOLD
    return {"score": total, "matched": list(set(matched_rules)), "malicious": verdict}
