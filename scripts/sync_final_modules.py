import hashlib
import json
from pathlib import Path

from loon_to_mihomo import SOURCE, normalize_ip, split_rule


MATCH_KEYS = {
    "DOMAIN": "domain",
    "DOMAIN-SUFFIX": "domain-suffix",
    "DOMAIN-KEYWORD": "domain-keyword",
    "DOMAIN-REGEX": "domain-regex",
    "URL-REGEX": "url-regex",
    "IP-CIDR": "ip-cidr",
    "IP-CIDR6": "ip-cidr",
    "IP-ASN": "ip-asn",
    "GEOIP": "geoip",
}
REKA_BUILTINS = {
    "DIRECT": "direct",
    "REJECT": "reject",
    "REJECT-NO-DROP": "reject",
    "REJECT-DROP": "reject-drop",
}


def quoted(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def convert(source: str) -> tuple[str, str]:
    header, marker, body = source.partition("[Rule]\n")
    if not marker:
        raise ValueError(f"Missing [Rule] in {SOURCE}")

    metadata = dict(line.strip()[2:].split("=", 1) for line in header.splitlines()
                    if line.strip().startswith("#!"))
    name = metadata["name"]
    surge = [f"#!{key}={value}" for key, value in metadata.items()
             if key in {"name", "desc", "author", "icon", "homepage", "date"}]
    reka = ["schema-version: 1", "kind: module", "", "meta:", "  id: eleven.final-rules",
            f"  name: {quoted(name)}"]
    for key, field in (("desc", "description"), ("author", "author")):
        if key in metadata:
            reka.append(f"  {field}: {quoted(metadata[key])}")

    groups = {}
    surge_rules = []
    reka_rules = []
    rule_count = 0
    for raw in body.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            surge_rules.append(line)
            reka_rules.append("  " + line if line else "")
            continue

        fields = split_rule(line)
        kind = fields[0].upper()
        if kind == "FINAL":
            continue
        if kind not in MATCH_KEYS or len(fields) not in {3, 4}:
            raise ValueError(f"Unsupported Final rule: {line}")
        _, target, policy, *options = fields
        if not target or not policy or (options and options != ["no-resolve"]):
            raise ValueError(f"Unsupported Final rule: {line}")

        builtin = policy.upper()
        if builtin in REKA_BUILTINS:
            surge_policy = builtin
            reka_policy = REKA_BUILTINS[builtin]
        else:
            group_id = hashlib.sha256(policy.encode()).hexdigest()[:16]
            groups[policy] = group_id
            surge_policy = "{{{group_" + group_id + "}}}"
            reka_policy = "$arg.group-" + group_id

        target = normalize_ip(kind, target)
        surge_rules.append(",".join((kind, target, surge_policy, *options)))
        reka_target = target[1:-1] if len(target) >= 2 and target.startswith('"') and target.endswith('"') else target
        reka_rules.extend(["  - match:", f"      {MATCH_KEYS[kind]}: {quoted(reka_target)}"])
        if options:
            reka_rules.append("      no-resolve: true")
        reka_rules.append(f"    policy: {reka_policy}")
        rule_count += 1

    if not rule_count:
        raise ValueError("No Final module rules generated")
    if groups:
        surge.append("#!arguments=" + ",".join(f"group_{key}:{name}" for name, key in groups.items()))
        surge.append("#!arguments-desc=按原策略组分别配置，默认使用源规则中的组名")
        reka.extend(["", "arguments:"])
        for group, key in groups.items():
            reka.extend([f"  group-{key}:", "    type: policy",
                         f"    default: {quoted(group)}", f"    label: {quoted(group)}"])
    surge.extend(["", "[Rule]", *surge_rules])
    reka.extend(["", "rules:", *reka_rules])
    return "\n".join(surge).rstrip() + "\n", "\n".join(reka).rstrip() + "\n"


if __name__ == "__main__":
    surge, reka = convert(SOURCE.read_text(encoding="utf-8-sig"))
    Path("Surge/Final.sgmodule").write_text(surge, encoding="utf-8")
    Path("Reka/Final.rkmod").write_text(reka, encoding="utf-8")
