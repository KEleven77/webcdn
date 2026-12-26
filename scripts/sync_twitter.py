import json
import re
import sys
from pathlib import Path


NAME = "Twitter最高画质"
IMAGE_HOST = "pbs.twimg.com"
DEFAULT_POLICY = "推特社交"
BUILTIN_POLICIES = {"DIRECT", "REJECT", "REJECT-DROP", "REJECT-NO-DROP"}
SURGE_POLICY = "{{{twitter_policy}}}"
DESCRIPTION = "Twitter/X 图片、头像和横幅原画质复写，媒体与 API 分流。HTTPS 图片复写需启用 MitM。"
DOMAIN_RULE = re.compile(r"(DOMAIN(?:-SUFFIX)?|IP-CIDR6?),([^,]+),([^,]+)(,no-resolve)?")
LOON_ACTIONS = {"header": "url.replace({})", "302": "redirect(302, {})", "307": "redirect(307, {})"}


def parse_module(source: str) -> tuple[dict[str, str], dict[str, list[str]]]:
    metadata = {}
    sections = {}
    current = None
    for line in source.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#!") or (current is None and line.startswith("name=")):
            key, value = line.removeprefix("#!").split("=", 1)
            metadata[key.strip()] = value.strip()
        elif line.startswith(("#", ";", "//")):
            continue
        elif header := re.fullmatch(r"\[([^\]]+)\]", line):
            current = header[1]
            if current in sections or current not in {"General", "URL Rewrite", "Rule"}:
                raise ValueError(f"Unsupported upstream section [{current}]")
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
        else:
            raise ValueError(f"Expected a section before {line!r}")

    if not metadata.get("name") or not sections.get("URL Rewrite") or not sections.get("Rule"):
        raise ValueError("Missing the upstream module name, rewrites, or rules")
    return metadata, sections


def convert(source: str) -> tuple[str, str]:
    metadata, sections = parse_module(source)
    common = [f"#!name={NAME}", f"#!desc={DESCRIPTION}"]
    for field in ("author", "date"):
        if field in metadata:
            common.append(f"#!{field}={metadata[field]}")
    surge_meta = [
        *common,
        f"#!arguments=twitter_policy:{DEFAULT_POLICY}",
        "#!arguments-desc=twitter_policy：填写主配置中已有的策略或策略组名称",
    ]
    loon_meta = [*common, "#!loon_version=3.5.1(978)"]
    if category := metadata.get("category"):
        surge_meta.append(f"#!category={category}")
        loon_meta.append(f"#!tag={category}")

    surge_general = []
    for line in sections.get("General", []):
        key, value = (part.strip() for part in line.split("=", 1))
        if key == "always-raw-tcp-hosts" and value.startswith("%APPEND%"):
            hosts = [host.strip() for host in value.removeprefix("%APPEND%").split(",")]
            if any(not re.fullmatch(r"[a-zA-Z0-9.-]+", host) for host in hosts):
                raise ValueError("Review upstream raw-TCP host matching before publishing")
            hosts = [host for host in hosts if host.rstrip(".").lower() != IMAGE_HOST]
            if hosts:
                surge_general.append("always-raw-tcp-hosts = %APPEND% " + ", ".join(hosts))
        elif key != "tcp-fast-open":
            raise ValueError(f"Unsupported upstream General setting: {key}")

    surge_rules = []
    loon_rules = []
    for line in sections["Rule"]:
        match = DOMAIN_RULE.fullmatch(line)
        if not match or not match[3].strip():
            raise ValueError(f"Unsupported upstream routing rule: {line}")
        kind, target, policy, option = match.groups()
        builtin = policy.strip().upper()
        surge_policy = builtin if builtin in BUILTIN_POLICIES else SURGE_POLICY
        loon_policy = builtin if builtin in BUILTIN_POLICIES else "PROXY"
        surge_rules.append(f"{kind},{target},{surge_policy}{option or ''}")
        loon_rules.append(f"{kind},{target},{loon_policy}{option or ''}")

    loon_rewrites = []
    for line in sections["URL Rewrite"]:
        pattern, target, action = line.split()
        if (
            not pattern.startswith(r"^https?://pbs\.twimg\.com/")
            or not target.startswith(f"https://{IMAGE_HOST}/")
            or action not in LOON_ACTIONS
        ):
            raise ValueError(f"Unsupported upstream image rewrite: {line}")
        regex_groups = re.compile(pattern).groups
        captures = re.findall(r"\$(\d+)", target)
        if any(int(index) < 1 or int(index) > regex_groups for index in captures):
            raise ValueError(f"Invalid rewrite capture: {line}")
        replacement = re.sub(r"\$(\d+)", lambda match: "${image." + match[1] + "}", target)
        regex_literal = pattern.replace("/", r"\/")
        loon_action = LOON_ACTIONS[action].format(json.dumps(replacement, ensure_ascii=False))
        loon_rewrites.append(f"request if ${{url}} ~= /{regex_literal}/ as image then {loon_action}")

    surge_sections = [surge_meta]
    if surge_general:
        surge_sections.append(["[General]", *surge_general])
    surge_sections.extend([
        ["[URL Rewrite]", *sections["URL Rewrite"]],
        ["[Rule]", *surge_rules],
        ["[MITM]", f"hostname = %APPEND% {IMAGE_HOST}"],
    ])
    loon_sections = [
        loon_meta,
        ["[Rule]", *loon_rules],
        ["[Rewrite]", *loon_rewrites],
        ["[Mitm]", f"hostname = {IMAGE_HOST}"],
    ]
    surge = "\n\n".join("\n".join(section) for section in surge_sections) + "\n"
    loon = "\n\n".join("\n".join(section) for section in loon_sections) + "\n"
    return surge, loon


if __name__ == "__main__":
    upstream = Path(sys.argv[1]).read_text(encoding="utf-8-sig")
    surge, loon = convert(upstream)
    Path(f"Surge/{NAME}.sgmodule").write_text(surge, encoding="utf-8")
    Path(f"Loon/{NAME}.lpx").write_text(loon, encoding="utf-8")
