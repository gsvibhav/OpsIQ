"""Break CI/CD logging-command syntax so echoed evidence cannot drive a pipeline."""

import re

# Azure Pipelines: ##vso[...] and ##[...], recognised anywhere in a line.
_AZURE = re.compile(r"##(?=(?:vso)?\[)", re.IGNORECASE)
# GitHub Actions: any "::word" opening a line, and known commands anywhere.
_GITHUB_START = re.compile(r"^(\s*)::(?=[A-Za-z0-9_-])")
_GITHUB_ANY = re.compile(
    r"::(?=(?:set-env|set-output|add-mask|add-path|add-matcher|remove-matcher|stop-commands|save-state"
    r"|set-command-echo|error|warning|notice|debug|group|endgroup|echo)\b)",
    re.IGNORECASE,
)


def neutralize(line: str) -> str:
    line = _AZURE.sub("# #", line)
    line = _GITHUB_START.sub(r"\1: :", line)
    return _GITHUB_ANY.sub(": :", line)
