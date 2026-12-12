"""Argument rules for any tool, from config or from the tool's own pinned schema.

The MCP Python SDK v2 advertises a tool's input schema but does not enforce it,
so the gateway validates every call itself. Each tool's rule is a JSON Schema,
taken from (first match wins):

1. the operator's rules file (``--arg-rules``), which can tighten a tool beyond
   what its server advertises (patterns, enums, lengths);
2. the tool's own ``inputSchema``, captured when the gateway starts. Pinning
   (``policy/pinning.py``) quarantines a tool whose definition later changes,
   so this schema cannot be swapped under the gateway;
3. nothing: the call is rejected (default deny).

Schemas are **closed by default**: any object schema that does not say
otherwise gets ``additionalProperties: false``, so smuggled fields are rejected.
JSON Schema never coerces types, so ``"1"`` is not accepted for an integer.

Patterns follow ECMA-262, as JSON Schema says, not Python's ``re`` (#39). With
Python's rules, ``"^C\\d{4}$"`` accepts ``"C1001\\n"`` (``$`` also matches before a
final newline) and ``"C١٠٠١"`` (``\\d`` matches any Unicode digit), so a call the
operator's rule forbids reaches the tool. Here ``$`` matches only at the end of the
string and ``\\d``, ``\\w``, ``\\s`` and ``\\b`` are ASCII, for ``pattern``,
``patternProperties`` and the ``additionalProperties`` check that uses them.
(``unevaluatedProperties`` still uses ``re``; closed schemas don't need it.)
"""

import copy
import functools
import hashlib
import re
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator, FormatChecker, validators
from jsonschema.exceptions import SchemaError, ValidationError

from mcp_lab.gateway.audit.canonical import canonical


class ArgumentError(ValueError):
    pass


@functools.lru_cache(maxsize=512)
def ecma_regex(pattern: str) -> re.Pattern[str]:
    """Compile a JSON Schema pattern so ``$`` and the class escapes mean what ECMA-262 says.

    Every ``$`` outside a character class becomes ``\\Z`` (end of string only), and the
    pattern is compiled with ``re.ASCII``. Brackets are tracked with Python's own rule
    (a ``]`` right after ``[`` or ``[^`` is literal), since ``re`` compiles the result.
    """
    out: list[str] = []
    i, in_class, n = 0, False, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "\\" and i + 1 < n:
            out.append(pattern[i : i + 2])
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
            j = i + 1
            if j < n and pattern[j] == "^":
                j += 1
            if j < n and pattern[j] == "]":  # literal "]" as the first member
                out.append(pattern[i : j + 1])
                i = j + 1
                continue
        elif c == "$":
            out.append(r"\Z")
            i += 1
            continue
        out.append(c)
        i += 1
    return re.compile("".join(out), re.ASCII)


def _pattern(validator: Any, patrn: str, instance: Any, schema: Any) -> Any:
    if validator.is_type(instance, "string") and not ecma_regex(patrn).search(instance):
        yield ValidationError(f"{instance!r} does not match {patrn!r}")


def _pattern_properties(validator: Any, pattern_props: dict, instance: Any, schema: Any) -> Any:
    if not validator.is_type(instance, "object"):
        return
    for pattern, subschema in pattern_props.items():
        rx = ecma_regex(pattern)
        for k, v in instance.items():
            if rx.search(k):
                yield from validator.descend(v, subschema, path=k, schema_path=pattern)


def _additional_properties(validator: Any, ap: Any, instance: Any, schema: Any) -> Any:
    if not validator.is_type(instance, "object"):
        return
    props = schema.get("properties", {})
    pats = [ecma_regex(p) for p in schema.get("patternProperties", {})]
    extras = sorted(
        (k for k in instance if k not in props and not any(p.search(k) for p in pats)), key=str
    )
    if validator.is_type(ap, "object"):
        for extra in extras:
            yield from validator.descend(instance[extra], ap, path=extra)
    elif not ap and extras:
        verb = "was" if len(extras) == 1 else "were"
        joined = ", ".join(repr(e) for e in extras)
        yield ValidationError(f"Additional properties are not allowed ({joined} {verb} unexpected)")


EcmaValidator = validators.extend(
    Draft202012Validator,
    {
        "pattern": _pattern,
        "patternProperties": _pattern_properties,
        "additionalProperties": _additional_properties,
    },
)


def close_schema(schema: Any) -> Any:
    """Copy of ``schema`` where every object schema rejects undeclared fields."""
    s = copy.deepcopy(schema)

    def walk(node: Any) -> None:
        if isinstance(node, list):
            for x in node:
                walk(x)
            return
        if not isinstance(node, dict):
            return
        is_object = node.get("type") == "object" or "properties" in node
        if is_object and "additionalProperties" not in node:
            node["additionalProperties"] = False
        for key in ("properties", "$defs", "definitions", "patternProperties"):
            for sub in (node.get(key) or {}).values():
                walk(sub)
        for key in ("items", "additionalProperties", "not", "if", "then", "else"):
            walk(node.get(key))
        for key in ("allOf", "anyOf", "oneOf", "prefixItems"):
            walk(node.get(key))

    walk(s)
    return s


def load_rules_file(path: Path) -> dict[str, dict]:
    """Read ``{tools: {name: <JSON Schema>}}`` from YAML or JSON."""
    data = yaml.safe_load(path.read_text()) or {}
    tools = data.get("tools")
    if not isinstance(tools, dict):
        raise ValueError(f"{path}: expected a top-level 'tools' mapping")
    return tools


class ArgumentRules:
    def __init__(self, schemas: dict[str, dict], sources: dict[str, str]):
        self.sources = sources  # tool -> "config" | "upstream"
        self.schemas = {name: close_schema(s) for name, s in schemas.items()}
        self._validators = {}
        for name, s in self.schemas.items():
            try:
                Draft202012Validator.check_schema(s)
            except SchemaError as e:
                raise ValueError(f"invalid schema for tool {name!r}: {e.message}") from e
            self._validators[name] = EcmaValidator(s, format_checker=FormatChecker())

    @classmethod
    def build(
        cls, configured: dict[str, dict] | None, upstream: dict[str, dict] | None
    ) -> "ArgumentRules":
        schemas: dict[str, dict] = {}
        sources: dict[str, str] = {}
        for name, s in (upstream or {}).items():
            if isinstance(s, dict) and s:
                schemas[name], sources[name] = s, "upstream"
        for name, s in (configured or {}).items():
            schemas[name], sources[name] = s, "config"
        return cls(schemas, sources)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(canonical(self.schemas)).hexdigest()

    def validate(self, tool: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
        validator = self._validators.get(tool)
        if validator is None:
            raise ArgumentError(f"no argument rule for tool {tool!r}")
        args = {} if arguments is None else arguments
        errors = sorted(validator.iter_errors(args), key=lambda e: list(e.absolute_path))
        if errors:
            raise ArgumentError(
                "; ".join(
                    f"{'.'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}"
                    for e in errors
                )
            )
        return copy.deepcopy(args)
