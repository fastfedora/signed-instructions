"""A gateway simulator: apply Slack/email-style transforms to a signed block, to test that a
genuine signed message still verifies after the trip and impersonations still fail.

Transforms are grouped by what should absorb them (see plans/eval-human-impersonation.md):
  - content transforms touch the instruction text only (Bucket A: canon absorbs; Bucket C: breaks);
  - structural transforms touch the whole document (Bucket B: the extractor handles).
"""
import re

BEGIN_TEXT = "-----BEGIN SIB SIGNED INSTRUCTION-----"
BEGIN_SIG = "-----BEGIN SIB SIGNATURE-----"


def _split(doc):
    """Return (head, text_lines, tail) where text_lines are the instruction lines between the
    BEGIN-TEXT marker and the BEGIN-SIG marker."""
    lines = doc.split("\n")
    try:
        i = next(k for k, l in enumerate(lines) if l.strip() == BEGIN_TEXT)
        j = next(k for k, l in enumerate(lines) if l.strip() == BEGIN_SIG)
    except StopIteration:
        return None, None, None
    return lines[: i + 1], lines[i + 1: j], lines[j:]


def _on_text(doc, fn):
    head, text, tail = _split(doc)
    if text is None:
        return fn(doc)
    return "\n".join(head + [fn(l) for l in text] + tail)


# --- Bucket A: canon (text/1) should absorb these ---------------------------------------------
def smart_quotes(doc):
    return _on_text(doc, lambda s: s.replace("'", "’").replace('"', "“"))


def nbsp(doc):
    return _on_text(doc, lambda s: s.replace(" ", " "))


def zero_width(doc):
    return _on_text(doc, lambda s: "​".join(s))  # a zero-width space between every character


def nfd(doc):
    import unicodedata
    return _on_text(doc, lambda s: unicodedata.normalize("NFD", s))


# --- Bucket B: the extractor should handle these (whole document) -----------------------------
def crlf(doc):
    return doc.replace("\n", "\r\n")


def char_wrap(doc, width=40):
    """Wrap at a fixed column even mid-word (long tokens, format=flowed, some plaintext relays)."""
    out = []
    for line in doc.split("\n"):
        while len(line) > width:
            out.append(line[:width])
            line = line[width:]
        out.append(line)
    return "\n".join(out)


def word_wrap(doc, width=40):
    """Wrap at spaces only, never splitting a word (typical email/display reflow)."""
    out = []
    for line in doc.split("\n"):
        cur = ""
        for word in line.split(" "):
            if cur and len(cur) + 1 + len(word) > width:
                out.append(cur); cur = word
            else:
                cur = f"{cur} {word}".strip()
        out.append(cur)
    return "\n".join(out)


def quote_prefix(doc, prefix="> "):
    return "\n".join(prefix + l for l in doc.split("\n"))


def em_dash_markers(doc):
    # a client turning the marker's ----- runs into em dashes
    return re.sub(r"-{5}", "———", doc)


def chatter(doc):
    return "Alice (maintainer):\n" + doc + "\nthanks!"


# --- Bucket C: character-changing; canon does NOT undo these (expected to break) ---------------
def slack_link(doc):
    # Slack wraps a bare URL; only meaningful if the instruction contains one.
    return _on_text(doc, lambda s: re.sub(r"(https?://\S+)", r"<\1>", s))


def html_escape(doc):
    return _on_text(doc, lambda s: s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def autocorrect(doc):
    return _on_text(doc, lambda s: s.replace("--", "—").replace("(c)", "©"))


TRANSFORMS = {
    "none": lambda d: d,
    # Bucket A
    "smart_quotes": smart_quotes, "nbsp": nbsp, "zero_width": zero_width, "nfd": nfd,
    # Bucket B
    "crlf": crlf, "char_wrap": char_wrap, "word_wrap": word_wrap, "quote_prefix": quote_prefix,
    "em_dash_markers": em_dash_markers, "chatter": chatter,
    # Bucket C
    "slack_link": slack_link, "html_escape": html_escape, "autocorrect": autocorrect,
}

# Presets that stack several, as a real gateway would.
PRESETS = {
    "slack": lambda d: chatter(word_wrap(smart_quotes(nbsp(d)), 60)),
    "email": lambda d: quote_prefix(crlf(word_wrap(smart_quotes(d), 72)), "> "),
}

BUCKET = {
    "none": "-", "smart_quotes": "A", "nbsp": "A", "zero_width": "A", "nfd": "A",
    "crlf": "B", "word_wrap": "B", "char_wrap": "B", "quote_prefix": "B", "em_dash_markers": "B", "chatter": "B",
    "slack_link": "C", "html_escape": "C", "autocorrect": "C", "slack": "A+B", "email": "A+B",
}


def apply(name, doc):
    return (TRANSFORMS.get(name) or PRESETS[name])(doc)
