#!/usr/bin/env python3
"""Validate a CycloneDX 1.6 BOM against the official JSON schema.

    validate-cbom.py <schema-dir> <bom.json>

<schema-dir> holds bom-1.6.schema.json, spdx.schema.json and
jsf-0.82.schema.json from the CycloneDX specification repository. Needs the
python jsonschema package (4.18 or newer).
"""
import json
import pathlib
import sys

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

schema_dir, bom_path = pathlib.Path(sys.argv[1]), sys.argv[2]
load = lambda name: json.loads((schema_dir / name).read_text())
registry = Registry()
for name in ("spdx.schema.json", "jsf-0.82.schema.json"):
    resource = Resource.from_contents(load(name), default_specification=DRAFT7)
    registry = registry.with_resource(f"http://cyclonedx.org/schema/{name}", resource).with_resource(name, resource)

errors = sorted(Draft7Validator(load("bom-1.6.schema.json"), registry=registry).iter_errors(json.loads(pathlib.Path(bom_path).read_text())), key=lambda e: list(e.path))
for e in errors[:20]:
    print(f"{'/'.join(map(str, e.path))}: {e.message[:200]}", file=sys.stderr)
if errors:
    sys.exit(f"{bom_path}: {len(errors)} schema error(s)")
print(f"{bom_path}: valid CycloneDX 1.6")
