"""OCI IAM policy statement analyzer (dependency-free).

Reads a list of policy statements and reports the grants that make a policy
broader than it looks: any-user or any-group subjects, manage on
all-resources, tenancy-wide writes with no condition, duplicates, and
statements that do not parse.

It also expands each verb to the set of verbs it implies, because in OCI
"manage" silently includes read and use, and "use" includes read.

Offline string analysis only; it does not call the IAM API and cannot see what
else in a tenancy grants the same access.
"""

import json
import re
import sys

VERBS = ("inspect", "read", "use", "manage")
IMPLIED = {
    "inspect": {"inspect"},
    "read": {"inspect", "read"},
    "use": {"inspect", "read", "use"},
    "manage": {"inspect", "read", "use", "manage"},
}
WRITE_VERBS = ("use", "manage")

STATEMENT_RE = re.compile(
    r"^\s*allow\s+(?:"
    r"(?P<any_type>any-user|any-group)"
    r"|(?P<subject_type>group|dynamic-group|service|user)\s+(?P<subject>\S+)"
    r")\s+to\s+(?P<verb>inspect|read|use|manage)\s+"
    r"(?P<resource>\S+)\s+in\s+(?P<scope>tenancy|compartment\s+\S+|compartment\s+id\s+\S+)"
    r"(?:\s+where\s+(?P<condition>.+))?\s*$",
    re.I,
)


def parse_statement(statement):
    """Parse one statement into its parts, or return None if it does not parse."""
    if not isinstance(statement, str):
        return None
    match = STATEMENT_RE.match(statement)
    if not match:
        return None
    parts = match.groupdict()
    if parts.pop("any_type", None):
        parts["subject_type"] = (match.group("any_type") or "").lower()
        parts["subject"] = "everyone"
    else:
        parts["subject_type"] = (parts["subject_type"] or "").lower()
    parts["verb"] = parts["verb"].lower()
    parts["condition"] = (parts["condition"] or "").strip() or None
    parts["tenancy_scope"] = parts["scope"].strip().lower().startswith("tenancy")
    return parts


def effective_verbs(verb):
    """Every verb a grant of this verb actually includes."""
    return set(IMPLIED.get(verb.lower(), set()))


def analyze(statements):
    """Return findings for a list of statements."""
    if not isinstance(statements, list) or not statements:
        return ["statements must be a non-empty JSON array"]
    findings = []
    seen = set()
    for statement in statements:
        parts = parse_statement(statement)
        if parts is None:
            findings.append("does not parse: %r" % (str(statement)[:90],))
            continue
        key = statement.strip().lower()
        if key in seen:
            findings.append("duplicate statement: %r" % (statement[:90],))
        seen.add(key)

        subject_type = parts["subject_type"]
        if subject_type in ("any-user", "any-group"):
            findings.append("%s grants access to everyone: %r" % (subject_type, statement[:90]))

        if parts["verb"] == "manage" and parts["resource"] == "all-resources":
            findings.append("manage all-resources: %r" % (statement[:90],))

        if (parts["verb"] in WRITE_VERBS and parts["tenancy_scope"]
                and not parts["condition"]):
            findings.append(
                "tenancy-wide %s with no condition: %r" % (parts["verb"], statement[:90])
            )

        if parts["verb"] in WRITE_VERBS and parts["resource"] == "all-resources":
            findings.append(
                "%s on all-resources should name the resource types: %r"
                % (parts["verb"], statement[:90])
            )
    return findings


def summarize(statements):
    """Count statements by verb and scope, for a quick shape check."""
    counts = {verb: 0 for verb in VERBS}
    tenancy = 0
    conditional = 0
    parsed = 0
    for statement in statements if isinstance(statements, list) else []:
        parts = parse_statement(statement)
        if parts is None:
            continue
        parsed += 1
        counts[parts["verb"]] += 1
        tenancy += 1 if parts["tenancy_scope"] else 0
        conditional += 1 if parts["condition"] else 0
    return {
        "parsed": parsed,
        "by_verb": counts,
        "tenancy_scoped": tenancy,
        "conditional": conditional,
    }


def handle(raw):
    """Entry point: JSON document with a statements list."""
    try:
        doc = json.loads(raw)
    except (TypeError, ValueError):
        return {"ok": False, "error": "invalid JSON"}
    if not isinstance(doc, dict):
        return {"ok": False, "error": "document must be a JSON object"}
    statements = doc.get("statements")
    findings = analyze(statements)
    result = {"ok": True, "verdict": "pass" if not findings else "fail", "findings": findings}
    if isinstance(statements, list):
        result["summary"] = summarize(statements)
    return result


if __name__ == "__main__":
    print(json.dumps(handle(sys.stdin.read()), indent=2, sort_keys=True))
