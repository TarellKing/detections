"""Check each rule against hand-written events that should and should not match."""

import ipaddress
import json
import re
import sys
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND, ConditionNOT, ConditionOR
from sigma.types import SigmaCIDRExpression, SigmaNumber, SigmaRegularExpression, SigmaString

ROOT = Path(__file__).resolve().parent.parent


def value_matches(expected, actual):
    if actual is None:
        return False
    if isinstance(expected, SigmaCIDRExpression):
        return ipaddress.ip_address(actual) in ipaddress.ip_network(expected.cidr)
    if isinstance(expected, SigmaRegularExpression):
        return re.search(str(expected.regexp), str(actual)) is not None
    if isinstance(expected, SigmaNumber):
        return str(expected.number) == str(actual)
    if isinstance(expected, SigmaString):
        pattern = str(expected.to_regex().regexp)
        return re.fullmatch(pattern, str(actual), re.IGNORECASE | re.DOTALL) is not None
    raise TypeError(f"Unsupported Sigma value: {type(expected).__name__}")


def matches(node, event):
    if isinstance(node, ConditionAND):
        return all(matches(arg, event) for arg in node.args)
    if isinstance(node, ConditionOR):
        return any(matches(arg, event) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return not matches(node.args[0], event)
    return value_matches(node.value, event.get(node.field))


def main():
    cases = json.loads((ROOT / "tests" / "events.json").read_text())
    total = failures = 0
    for path, groups in cases.items():
        rule = SigmaCollection.from_yaml((ROOT / path).read_text()).rules[0]
        condition = rule.detection.parsed_condition[0].parsed
        for name, expected in (("match", True), ("no_match", False)):
            if not groups[name]:
                sys.exit(f"{path} has no {name} events")
            for event in groups[name]:
                total += 1
                if matches(condition, event) != expected:
                    failures += 1
                    print(f"FAIL {path}: expected {name}: {json.dumps(event)}")
    print(f"{total - failures} of {total} events passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
