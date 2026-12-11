#!/usr/bin/env python3
"""Bounded, non-secret diagnostics for a failed synthetic browser Finish."""
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path


# Never print the response body, raw journal, or arbitrary exception text.
# PHP engine errors have a few useful, structural forms with no argument values.
IDENT = r"[A-Za-z_][A-Za-z0-9_]{0,63}"
SYMBOL = rf"\\?{IDENT}(?:\\{IDENT}){{0,12}}"
KNOWN_ERRORS = (
    rf'Class "{SYMBOL}" not found',
    rf'Interface "{SYMBOL}" not found',
    rf'Trait "{SYMBOL}" not found',
    rf'Call to undefined function {SYMBOL}\(\)',
    rf'Call to undefined method {SYMBOL}::{IDENT}\(\)',
    rf'Call to a member function {IDENT}\(\) on (?:null|bool|string|int|array)',
    rf'Undefined constant "{SYMBOL}"',
    rf'Typed property {SYMBOL}::\${IDENT} must not be accessed before initialization',
    rf'Cannot declare (?:class|interface|trait) {SYMBOL}, because the name is already in use',
)
PHASES = {
    "files-replaced", "replace-files", "migrate", "completed",
    "failed-before-migration-backup", "failed-before-migration-restore",
    "failed-after-migration-start", "recovery-files-restored",
    "recovery-restoring", "recovery-completed",
}
TIMINGS = (
    "finish-total", "verify-installed", "artisan-optimize:clear",
    "artisan-migrate", "artisan-gateway:check", "artisan-up",
)


class ErrorParagraph(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.active = False
        self.messages = []

    def handle_starttag(self, tag, attrs):
        if tag == "p" and "error" in (dict(attrs).get("class") or "").split():
            self.active = True
            self.messages.append("")

    def handle_data(self, data):
        if self.active:
            self.messages[-1] += data

    def handle_endtag(self, tag):
        if tag == "p":
            self.active = False


def safe_error(html):
    parser = ErrorParagraph()
    parser.feed(html)
    if len(parser.messages) == 1:
        message = parser.messages[0].strip()
        if len(message) <= 300 and any(re.fullmatch(p, message) for p in KNOWN_ERRORS):
            return re.sub(r"[a-fA-F0-9]{32,}", "[redacted]", message)
    return "unclassified (response omitted)"


def safe_state(raw):
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeError):
        return {"journal": "invalid"}
    if not isinstance(data, dict):
        return {"journal": "invalid"}
    phase = data.get("phase")
    return {
        "phase": phase if isinstance(phase, str) and phase in PHASES else "unrecognized",
        "migration_started": data.get("migration_started")
        if isinstance(data.get("migration_started"), bool) else "unverified",
    }


def safe_logs(log):
    pattern = re.compile(
        r"^(?:\[[^\]\r\n]{1,40}\] )?MCP Gateway updater "
        r"(?:failure reference=[a-f0-9]{16} phase=postflight class=(?:Error|TypeError|"
        r"RuntimeException|ErrorException|LogicException|Exception)"
        r"|phase=(?:" + "|".join(map(re.escape, TIMINGS)) + r") elapsed_ms=[0-9]{1,12})$"
    )
    # Only exact, explicitly allowed log records from this Finish request.
    return [pattern.fullmatch(line).group(0).split("MCP Gateway updater ", 1)[1]
            for line in log.splitlines() if pattern.fullmatch(line)][-12:]


def self_test():
    assert safe_error('<p class="error">Class &quot;App\\Missing&quot; not found</p>') == 'Class "App\\Missing" not found'
    assert safe_error('<p class="error">Call to a member function bootstrap() on null</p>') == 'Call to a member function bootstrap() on null'
    assert "a" * 64 not in safe_error('<p class="error">Class "' + "a" * 64 + '" not found</p>')
    assert safe_error('<p class="error">SQLSTATE: password=secret</p>') == "unclassified (response omitted)"
    assert safe_error('<p class="error">Class "App\\Missing" not found password=secret</p>') == "unclassified (response omitted)"
    assert safe_state('{"phase":"files-replaced","migration_started":false,"continuation_token":"secret"}') == {"phase":"files-replaced","migration_started":False}
    assert safe_state('{"phase":"secret","migration_started":"secret"}') == {"phase":"unrecognized","migration_started":"unverified"}
    assert safe_state('{"phase":[]}') == {"phase":"unrecognized","migration_started":"unverified"}
    assert safe_state('null') == {"journal":"invalid"}
    line = "MCP Gateway updater failure reference=0123456789abcdef phase=postflight class=Error"
    assert safe_logs("[Fri Dec 11 21:00:00 2026] " + line + "\nsecret\n") == [line.split("updater ", 1)[1]]
    assert safe_logs(line + " secret") == []
    print("PASS: bounded Finish diagnostics and sensitive-data omission.")


def report(response, journal, log, offset):
    with Path(response).open("rb") as f:
        html = f.read(16385)
    print("Finish error:", safe_error(html.decode("utf-8", errors="replace"))
          if len(html) <= 16384 else "unclassified (response exceeds diagnostic bound)")
    try:
        with Path(journal).open("rb") as f:
            raw = f.read(65537)
        state = safe_state(raw) if len(raw) <= 65536 else {"journal": "oversized"}
    except OSError:
        state = {"journal": "unavailable"}
    print("Finish journal:", json.dumps(state, sort_keys=True))
    with Path(log).open("rb") as f:
        f.seek(0, 2)
        end = f.tell()
        f.seek(max(offset, end - 65536))
        logs = safe_logs(f.read(65536).decode("utf-8", errors="replace"))
    for line in logs:
        print("Finish log:", line)
    if not logs:
        print("Finish log: no allowlisted records")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    elif len(sys.argv) == 5:
        report(*sys.argv[1:4], int(sys.argv[4]))
    else:
        raise SystemExit("Usage: diagnostic.py <response> <journal> <log> <start-offset>")
