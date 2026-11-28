#!/usr/bin/env python3
"""
Check that every line SimpleIDS writes to its JSON log matches
docs/eve-schema.json, the contract the dashboard (dashboard/) reads.

Runs SimpleIDS over every tests/pcaps/*.pcap twice:
  * with the regression arguments (core rules) plus
    --stats-interval 1 --measure-latency, so stats events are covered;
  * with the default rule set (rules/ + rules/crs/), whose rules carry
    classtype (alert.category) and rev.
Also validates the dashboard's test fixtures (dashboard/testdata/*.log)
so the Go tests read real, schema-valid lines.

The validator is a small built-in subset of JSON Schema 2020-12, so
`make test` needs no extra packages; a keyword outside the subset is an
error rather than silently ignored. When the `jsonschema` package is
installed (CI installs it), every line is validated with it too, to
check that the subset agrees with the real thing.

It also reports schema properties that no line exercised, for
information (some only appear in live capture, e.g. kernel_drops).

Usage: python3 tests/schema/check_log.py [--bin ./SimpleIDS] [--require-jsonschema] [FILE.log ...]
With FILE arguments, only those logs are validated (no SimpleIDS runs).
"""

import argparse
import glob
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SCHEMA = os.path.join(REPO, "docs", "eve-schema.json")
PCAPS = os.path.join(REPO, "tests", "pcaps")
FIXTURES = os.path.join(REPO, "dashboard", "testdata")

SUPPORTED = {
    "$schema", "$id", "$defs", "$ref", "title", "description",
    "type", "const", "enum", "pattern", "minimum", "maximum",
    "properties", "required", "additionalProperties", "dependentRequired", "oneOf",
}


class SchemaError(Exception):
    pass


def check_keywords(node, path="#"):
    """Fail on keywords the subset validator would ignore."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k not in SUPPORTED and not path.endswith(("/properties", "/$defs",
                                                         "/dependentRequired")):
                raise SchemaError(f"{path}: unsupported keyword {k!r}")
            check_keywords(v, f"{path}/{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            check_keywords(v, f"{path}/{i}")


def type_ok(value, t):
    if t == "object":
        return isinstance(value, dict)
    if t == "string":
        return isinstance(value, str)
    if t == "boolean":
        return isinstance(value, bool)
    if t == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if t == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    raise SchemaError(f"unsupported type {t!r}")


class Validator:
    def __init__(self, schema):
        check_keywords(schema)
        self.root = schema
        self.seen = set()  # schema property paths some instance had

    def resolve(self, ref):
        if not ref.startswith("#/$defs/"):
            raise SchemaError(f"unsupported $ref {ref!r}")
        return self.root["$defs"][ref[len("#/$defs/"):]], ref

    def errors(self, value, schema, where="$", spath="#"):
        """Yield error strings; empty means valid."""
        if "$ref" in schema:
            target, spath = self.resolve(schema["$ref"])
            yield from self.errors(value, target, where, spath)
        if "oneOf" in schema:
            results = [list(self.errors(value, s, where, f"{spath}/oneOf/{i}"))
                       for i, s in enumerate(schema["oneOf"])]
            ok = sum(1 for r in results if not r)
            if ok != 1:
                if ok == 0:
                    best = min(results, key=len)
                    yield from best
                else:
                    yield f"{where}: matches {ok} oneOf branches"
        if "type" in schema and not type_ok(value, schema["type"]):
            yield f"{where}: expected {schema['type']}, got {type(value).__name__}"
            return
        if "const" in schema and value != schema["const"]:
            yield f"{where}: expected {schema['const']!r}, got {value!r}"
        if "enum" in schema and value not in schema["enum"]:
            yield f"{where}: {value!r} not in {schema['enum']}"
        if "pattern" in schema and isinstance(value, str) \
                and not re.search(schema["pattern"], value):
            yield f"{where}: {value!r} does not match {schema['pattern']}"
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if "minimum" in schema and value < schema["minimum"]:
                yield f"{where}: {value} < minimum {schema['minimum']}"
            if "maximum" in schema and value > schema["maximum"]:
                yield f"{where}: {value} > maximum {schema['maximum']}"
        if isinstance(value, dict):
            props = schema.get("properties", {})
            for k in schema.get("required", []):
                if k not in value:
                    yield f"{where}: missing required {k!r}"
            for k, deps in schema.get("dependentRequired", {}).items():
                if k in value:
                    for d in deps:
                        if d not in value:
                            yield f"{where}: {k!r} requires {d!r}"
            for k, v in value.items():
                if k in props:
                    self.seen.add(f"{spath}/properties/{k}")
                    yield from self.errors(v, props[k], f"{where}.{k}",
                                           f"{spath}/properties/{k}")
                elif schema.get("additionalProperties", True) is False:
                    yield f"{where}: unexpected property {k!r}"

    def all_properties(self):
        out = set()

        def walk(node, spath):
            if not isinstance(node, dict):
                return
            for k, sub in node.get("properties", {}).items():
                out.add(f"{spath}/properties/{k}")
                walk(sub, f"{spath}/properties/{k}")
        for name, d in self.root["$defs"].items():
            walk(d, f"#/$defs/{name}")
        return out


def load_external(schema):
    try:
        import jsonschema  # noqa: F401
    except ImportError:
        return None
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema)


def validate_file(path, v, ext, label, problems):
    n = 0
    with open(path, "rb") as f:
        for lineno, raw in enumerate(f, 1):
            n += 1
            try:
                ev = json.loads(raw.decode("ascii"))
            except (UnicodeDecodeError, json.JSONDecodeError) as e:
                problems.append(f"{label}:{lineno}: not ASCII JSON: {e}")
                continue
            errs = list(v.errors(ev, v.root))
            if errs:
                problems.append(f"{label}:{lineno}: " + "; ".join(errs[:3]))
            if ext is not None:
                ext_errs = sorted(ext.iter_errors(ev), key=lambda e: e.path)
                if bool(ext_errs) != bool(errs):
                    problems.append(f"{label}:{lineno}: built-in validator says "
                                    f"{'invalid' if errs else 'valid'}, jsonschema says "
                                    f"{ext_errs[0].message if ext_errs else 'valid'}")
    return n


GOOD_ALERT = {
    "timestamp": "2023-11-14T22:13:20.000000Z", "flow_id": 1, "event_type": "alert",
    "src_ip": "10.0.0.2", "src_port": 40000, "dest_ip": "2001:db8::1", "dest_port": 80,
    "proto": "TCP", "app_proto": "http",
    "alert": {"action": "alert", "sid": 1001, "rev": 0, "priority": 1,
              "source": "signature", "msg": "XSS"},
    "payload": "/?x=<script>", "payload_truncated": False,
}


def self_test(v):
    """The validator must reject lines that break the contract."""
    def mutate(fn):
        ev = json.loads(json.dumps(GOOD_ALERT))
        fn(ev)
        return ev
    bad = {
        "extra field": mutate(lambda e: e.update(new_field=1)),
        "extra alert field": mutate(lambda e: e["alert"].update(gid=1)),
        "missing sid": mutate(lambda e: e["alert"].pop("sid")),
        "sid as string": mutate(lambda e: e["alert"].update(sid="1001")),
        "bool as integer": mutate(lambda e: e.update(src_port=True)),
        "port out of range": mutate(lambda e: e.update(dest_port=70000)),
        "bad timestamp": mutate(lambda e: e.update(timestamp="2023-11-14 22:13:20")),
        "unknown event_type": mutate(lambda e: e.update(event_type="flow")),
        "unknown proto": mutate(lambda e: e.update(proto="SCTP")),
        "bad ip": mutate(lambda e: e.update(src_ip="<script>")),
        "kernel_received alone": {
            "timestamp": GOOD_ALERT["timestamp"], "event_type": "stats",
            "stats": {"capture": {"kernel_received": 1}}},
    }
    problems = [] if not list(v.errors(GOOD_ALERT, v.root)) else ["self-test: good alert rejected"]
    for name, ev in bad.items():
        if not list(v.errors(ev, v.root)):
            problems.append(f"self-test: accepted a line with {name}")
    return problems


def run_ids(binary, pcap, args, log):
    proc = subprocess.run([binary, "-r", pcap, "-l", log, "-q"] + args,
                          cwd=REPO, capture_output=True, text=True)
    if proc.returncode != 0:
        return f"exit status {proc.returncode}: {proc.stderr.strip()[-400:]}"
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default="./SimpleIDS")
    ap.add_argument("--require-jsonschema", action="store_true",
                    help="fail if the jsonschema package is not installed (CI)")
    ap.add_argument("logs", nargs="*")
    opts = ap.parse_args()

    with open(SCHEMA) as f:
        schema = json.load(f)
    try:
        v = Validator(schema)
    except SchemaError as e:
        print(f"FAIL {SCHEMA}: {e}")
        return 1
    ext = load_external(schema)
    if ext is None and opts.require_jsonschema:
        print("FAIL --require-jsonschema: the jsonschema package is not installed")
        return 1
    problems, lines, files = self_test(v), 0, 0

    if opts.logs:
        for p in opts.logs:
            lines += validate_file(p, v, ext, p, problems)
            files += 1
    else:
        binary = os.path.abspath(os.path.join(REPO, opts.bin)) \
            if not os.path.isabs(opts.bin) else opts.bin
        with tempfile.TemporaryDirectory() as tmp:
            for pcap in sorted(glob.glob(os.path.join(PCAPS, "*.pcap"))):
                name = os.path.basename(pcap)[:-5]
                exp_path = os.path.join(PCAPS, name + ".expected.json")
                args = []
                if os.path.exists(exp_path):
                    with open(exp_path) as f:
                        args = json.load(f).get("args", [])
                runs = {
                    "core": (args if "-R" in args else ["-R", "rules"] + args)
                            + ["--stats-interval", "1", "--measure-latency"],
                    "default": list(args),
                }
                for kind, run_args in runs.items():
                    log = os.path.join(tmp, f"{name}.{kind}.log")
                    err = run_ids(binary, os.path.relpath(pcap, REPO), run_args, log)
                    if err:
                        problems.append(f"{name} ({kind}): {err}")
                        continue
                    lines += validate_file(log, v, ext, f"{name} ({kind})", problems)
                    files += 1
        for p in sorted(glob.glob(os.path.join(FIXTURES, "*.log"))):
            lines += validate_file(p, v, ext, os.path.relpath(p, REPO), problems)
            files += 1

    for p in problems[:40]:
        print("FAIL", p)
    if len(problems) > 40:
        print(f"... and {len(problems) - 40} more")
    unseen = sorted(v.all_properties() - v.seen)
    if unseen and not opts.logs:
        print("note: schema properties no line exercised (live capture only?):")
        for u in unseen:
            print("   ", u)
    checker = "built-in subset" + (" + jsonschema" if ext else "")
    print(f"schema: {lines} lines from {files} logs, {len(problems)} problems ({checker})")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
