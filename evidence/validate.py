#!/usr/bin/env python3
"""Validate rattle-cat run evidence against its schema (rattle-http docs/INTERFACES.md, I5).

Usage: python3 -I evidence/validate.py [--v1 | --v3] EVIDENCE.json [...]

The evidence's `schema_version` selects the schema (v3 is current, evidence/SCHEMA-V3.md; v1 is
kept only to read old records). With --v1 or --v3 only that version is accepted: the v1 path
refuses v3 evidence and the v3 path refuses v1 evidence, before any other check. The
acceptance launcher always uses the v3 path. Schema v2 is retired and refused (CR-10): the
archived CR-9 evidence was validated by this validator as it stood at rattle-cat `080745a`.

Standard library only. It implements exactly the JSON Schema keywords that the schemas
use: type, const, enum, pattern, properties, required, additionalProperties (false only),
items, minItems, maxItems, uniqueItems, minimum, maximum and oneOf. An unknown keyword in the
schema is an error, so the schema cannot silently ask for a check this validator does not make.

Two checks go beyond the schema, as defence in depth for the allowlist:
  * every string is at most 64 characters, the length of a SHA-256 in hex; and
  * no object key names a secret (private, seed, secret, nonce, token, jws, ...), whatever
    the schema says.
Cross-field checks (counts, fingerprint equality, the boundaries a case needs) are the
acceptance cases' job, in acceptance/cases.py. Diagnostics name the path and the reason, never
the rejected value or key, so that a refused secret is not echoed into logs.
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA_PATHS = {1: os.path.join(HERE, "schema-v1.json"), 3: os.path.join(HERE, "schema-v3.json")}
CURRENT = 3
RETIRED = {2: "schema v2 is retired (CR-10); the archived CR-9 evidence was validated by the validator at rattle-cat 080745a"}
MAX_EVIDENCE_BYTES = 1 << 20          # PROFILE.md "Size limits": evidence file, 1 MiB
MAX_STRING = 64
FORBIDDEN_KEY = re.compile(
    r"(priv|seed|secret|nonce|token|jws|jwk|protected|payload|signature_value|rnd|entropy_bytes|"
    r"key_authorization|keyauth|transcript|traffic|password|bearer|random|psk|master|shared_key|body$)",
    re.IGNORECASE,
)
# Keys the schema allows that would trip the pattern above, by exact name.
ALLOWED_KEYS = {"body_sha256", "fixture"}

KNOWN_KEYWORDS = {
    "$schema", "$id", "title", "description", "type", "const", "enum", "pattern", "properties",
    "required", "additionalProperties", "items", "minItems", "maxItems", "uniqueItems",
    "minimum", "maximum", "oneOf",
}


class Invalid(Exception):
    pass


def _type_ok(value, t):
    if t == "object":
        return isinstance(value, dict)
    if t == "array":
        return isinstance(value, list)
    if t == "string":
        return isinstance(value, str)
    if t == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if t == "boolean":
        return isinstance(value, bool)
    if t == "null":
        return value is None
    raise Invalid(f"schema uses unsupported type {t!r}")


def _same(a, b):
    # JSON equality without Python's True == 1.
    return type(a) is type(b) and a == b


def check(value, schema, path="$"):
    unknown = set(schema) - KNOWN_KEYWORDS
    if unknown:
        raise Invalid(f"{path}: schema keyword(s) not implemented: {sorted(unknown)}")
    if "oneOf" in schema:
        matches = 0
        errors = []
        for sub in schema["oneOf"]:
            try:
                check(value, sub, path)
                matches += 1
            except Invalid as e:
                errors.append(str(e))
        if matches != 1:
            raise Invalid(f"{path}: matches {matches} of oneOf ({'; '.join(errors)})")
        return
    if "type" in schema and not _type_ok(value, schema["type"]):
        raise Invalid(f"{path}: expected {schema['type']}, got {type(value).__name__}")
    if "const" in schema and not _same(value, schema["const"]):
        raise Invalid(f"{path}: must be {schema['const']!r}")
    if "enum" in schema and not any(_same(value, e) for e in schema["enum"]):
        raise Invalid(f"{path}: value is not one of the allowed values")
    if isinstance(value, str):
        if len(value) > MAX_STRING:
            raise Invalid(f"{path}: string longer than {MAX_STRING} characters")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            raise Invalid(f"{path}: value does not match the required pattern")
    if isinstance(value, int) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            raise Invalid(f"{path}: below minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            raise Invalid(f"{path}: above maximum {schema['maximum']}")
    if isinstance(value, dict):
        for key in value:
            if FORBIDDEN_KEY.search(key) and key not in ALLOWED_KEYS:
                raise Invalid(f"{path}: a key names excluded material")
        props = schema.get("properties", {})
        if schema.get("additionalProperties", True) is not False and schema.get("type") == "object":
            raise Invalid(f"{path}: schema object is not closed (additionalProperties must be false)")
        for key in value:
            if key not in props:
                raise Invalid(f"{path}: unexpected key")
        for key in schema.get("required", []):
            if key not in value:
                raise Invalid(f"{path}: missing required key {key!r}")
        for key, sub in props.items():
            if key in value:
                check(value[key], sub, f"{path}.{key}")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            raise Invalid(f"{path}: fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise Invalid(f"{path}: more than {schema['maxItems']} items")
        if schema.get("uniqueItems"):
            seen = [json.dumps(v, sort_keys=True) for v in value]
            if len(seen) != len(set(seen)):
                raise Invalid(f"{path}: items are not unique")
        if "items" in schema:
            for i, item in enumerate(value):
                check(item, schema["items"], f"{path}[{i}]")


def load_schema(version=CURRENT):
    with open(SCHEMA_PATHS[version], "rb") as f:
        return json.load(f)


def _no_duplicate_keys(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise Invalid("duplicate object key in evidence")
    return dict(pairs)


def parse_evidence(raw: bytes):
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise Invalid(f"evidence larger than {MAX_EVIDENCE_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise Invalid(f"evidence is not UTF-8: {e}") from None
    try:
        return json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except json.JSONDecodeError as e:
        raise Invalid(f"evidence is not JSON: {e}") from None


def schema_version(evidence):
    v = evidence.get("schema_version") if isinstance(evidence, dict) else None
    return v if isinstance(v, int) and not isinstance(v, bool) and v in SCHEMA_PATHS else None


def validate_bytes(raw: bytes, schema=None, version=None):
    """Return the parsed evidence, or raise Invalid with the first problem found.

    `version` None dispatches on the evidence's schema_version; 1 or 3 accepts only that
    version (the v1 path refuses v3, the v3 path refuses v1). Retired v2 is always refused."""
    evidence = parse_evidence(raw)
    v = evidence.get("schema_version") if isinstance(evidence, dict) else None
    if isinstance(v, int) and not isinstance(v, bool) and v in RETIRED:
        raise Invalid(f"$.schema_version: {RETIRED[v]}")
    found = schema_version(evidence)
    if found is None:
        raise Invalid("$.schema_version: not a known schema version")
    if version is not None and found != version:
        raise Invalid(f"$.schema_version: the schema v{version} path refuses schema v{found} evidence")
    check(evidence, schema if schema is not None else load_schema(found))
    return evidence


def main(argv):
    args = argv[1:]
    version = None
    if args and args[0] == "--v2":
        print(f"--v2: {RETIRED[2]}", file=sys.stderr)
        return 2
    if args and args[0] in ("--v1", "--v3"):
        version = int(args.pop(0)[3:])
    if not args:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    status = 0
    for name in args:
        try:
            with open(name, "rb") as f:
                ev = validate_bytes(f.read(), version=version)
            print(f"{name}: valid (schema v{ev['schema_version']})")
        except (OSError, Invalid) as e:
            print(f"{name}: INVALID: {e}")
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv))
