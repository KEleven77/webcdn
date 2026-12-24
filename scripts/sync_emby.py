import json
from pathlib import Path


SOURCE = Path("Loon/emby.lpx")
SURGE_PATH = Path("Surge/emby.sgmodule")
REKA_PATH = Path("Reka/emby.rkmod")
MATCH_KEYS = {
    "DOMAIN": "domain",
    "DOMAIN-SUFFIX": "domain-suffix",
    "DOMAIN-KEYWORD": "domain-keyword",
    "IP-CIDR": "ip-cidr",
    "IP-CIDR6": "ip-cidr",
    "IP-ASN": "ip-asn",
}
SURGE_POLICIES = {
    "PROXY": "{{{emby_policy}}}",
    "DIRECT": "DIRECT",
    "REJECT": "REJECT",
    "REJECT-DROP": "REJECT-DROP",
}
REKA_POLICIES = {
    "PROXY": "$arg.emby-policy",
    "DIRECT": "direct",
    "REJECT": "reject",
    "REJECT-DROP": "reject-drop",
}


def convert(source: str) -> tuple[str, str]:
    header, separator, rules = source.partition("[Rule]\n")
    if not separator:
        raise ValueError("Missing [Rule] section in Loon/emby.lpx")

    metadata = {}
    for line in header.splitlines():
        line = line.strip()
        if line.startswith("#!"):
            key, value = line.removeprefix("#!").split("=", 1)
            metadata[key.strip()] = value.strip()
        elif line and not line.startswith(("#", ";", "//")):
            raise ValueError(f"Unsupported line before [Rule]: {line}")

    surge = [
        "# Generated from Loon/emby.lpx.",
        *(f"#!{key}={metadata[key]}" for key in ("name", "desc", "author", "icon", "homepage", "date")
          if key in metadata),
        "#!arguments=emby_policy:Emby",
        "#!arguments-desc=emby_policy：填写主配置中已有的策略或策略组名称",
        "",
        "[Rule]",
    ]
    reka = ["schema-version: 1", "kind: module", "# Generated from Loon/emby.lpx.", "", "meta:",
            "  id: eleven.emby"]
    for source_key, target_key in (("name", "name"), ("desc", "description"),
                                   ("author", "author"), ("homepage", "homepage")):
        if source_key in metadata:
            value = json.dumps(metadata[source_key], ensure_ascii=False)
            reka.append(f"  {target_key}: {value}")
    reka.extend([
        "", "arguments:", "  emby-policy:", "    type: policy", "    default: direct",
        "    label: Emby 策略组", "", "rules:",
    ])

    rule_count = 0
    for number, original in enumerate(rules.splitlines(), len(header.splitlines()) + 2):
        line = original.strip()
        if not line:
            surge.append("")
            reka.append("")
            continue
        if line.startswith(("#", ";", "//")):
            comment = line if line.startswith("#") else "# " + line.lstrip(";/").strip()
            surge.append(comment)
            reka.append("  " + comment)
            continue

        fields = [part.strip() for part in line.split(",")]
        if len(fields) not in {3, 4}:
            raise ValueError(f"Unsupported Emby rule on line {number}: {line}")
        kind, target, policy = fields[:3]
        if kind not in MATCH_KEYS or not target or policy not in SURGE_POLICIES:
            raise ValueError(f"Unsupported Emby rule on line {number}: {line}")
        no_resolve = len(fields) == 4
        if no_resolve and (fields[3] != "no-resolve" or not kind.startswith("IP-")):
            raise ValueError(f"Unsupported Emby rule option on line {number}: {line}")

        surge.append(",".join((kind, target, SURGE_POLICIES[policy], *fields[3:])))
        reka.extend(["  - match:", f"      {MATCH_KEYS[kind]}: {json.dumps(target)}"])
        if no_resolve:
            reka.append("      no-resolve: true")
        reka.append(f"    policy: {REKA_POLICIES[policy]}")
        rule_count += 1

    if not metadata.get("name") or not rule_count:
        raise ValueError("Expected a plugin name and at least one Emby rule")
    surge_text = "\n".join(surge).rstrip() + "\n"
    reka_text = "\n".join(reka).rstrip() + "\n"
    return surge_text, reka_text


if __name__ == "__main__":
    surge, reka = convert(SOURCE.read_text(encoding="utf-8-sig"))
    SURGE_PATH.write_text(surge, encoding="utf-8")
    REKA_PATH.write_text(reka, encoding="utf-8")
