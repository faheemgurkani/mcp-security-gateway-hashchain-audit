"""Reading JSONL safely.

``str.splitlines()`` also breaks at U+2028, U+2029, U+0085 and a few control
characters. Some of those can sit raw inside a JSON string (RFC 8785 writes them
unescaped), so a reader that uses it can turn one entry into several unparseable
fragments. JSONL is split on ``\\n`` only.
"""


def jsonl_lines(text: str) -> list[str]:
    """The non-blank lines of a JSONL text, split on ``\\n`` only."""
    return [x for x in text.split("\n") if x.strip()]
