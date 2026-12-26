from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from sync_telegram_surge import DEFAULT_TELEGRAM_POLICY, MODULE_SWITCH, PLACEHOLDER
from sync_twitter import IMAGE_HOST, NAME as TWITTER_NAME, SURGE_POLICY


TELEGRAM_NAME = "Telegram优化"
TELEGRAM_SWITCHES = {
    "屏蔽QUIC": ("block-udp", "屏蔽 Telegram UDP"),
    "DCIP直连": ("route-telegram", "Telegram 域名和 IP 分流"),
    "CDN优化": ("route-cdn", "Telegram CDN 分流"),
}
MATCH_KEYS = {
    "DOMAIN": "domain",
    "DOMAIN-SUFFIX": "domain-suffix",
    "IP-CIDR": "ip-cidr",
    "IP-CIDR6": "ip-cidr",
    "IP-ASN": "ip-asn",
}
ROUTE_RULE = re.compile(r"([A-Z0-9-]+),([^,()]+),([^,]+)(,no-resolve)?")
UDP_BLOCK = re.compile(
    r"AND,\(\(([A-Z0-9-]+),([^,()]+)\),\(PROTOCOL,UDP\)\),REJECT-NO-DROP"
)


def module_header(module_id: str, name: str, description: str, default_policy: str = "direct") -> list[str]:
    return [
        "schema-version: 1",
        "kind: module",
        "# 此文件由 scripts/sync_reka.py 自动生成。",
        "",
        "meta:",
        f"  id: {module_id}",
        f"  name: {json.dumps(name, ensure_ascii=False)}",
        f"  description: {json.dumps(description, ensure_ascii=False)}",
        "",
        "arguments:",
        "  route-policy:",
        "    type: policy",
        f"    default: {default_policy}",
        "    label: 分流策略组",
    ]


def section_lines(surge: str, section: str) -> list[str]:
    _, separator, body = surge.partition(f"\n[{section}]\n")
    if not separator:
        raise ValueError(f"Missing [{section}] in the generated Surge module")
    body = re.split(r"\n\[[^\]\r\n]+\][ \t]*(?:\n|$)", body, maxsplit=1)[0]
    return [
        line.strip() for line in body.splitlines()
        if line.strip() and not line.lstrip().startswith(("#", ";", "//"))
    ]


def routing_rule(line: str, placeholder: str, enabled: str | None = None, *,
                 fixed_policies: dict[str, str] | None = None) -> list[str]:
    match = ROUTE_RULE.fullmatch(line)
    policies = {placeholder: "$arg.route-policy", **(fixed_policies or {})}
    if not match or match[1] not in MATCH_KEYS or match[3] not in policies:
        raise ValueError(f"Unsupported Reka routing rule: {line}")

    condition, target, _, no_resolve = match.groups()
    result = ["  - match:", f"      {MATCH_KEYS[condition]}: {json.dumps(target)}"]
    if no_resolve:
        result.append("      no-resolve: true")
    result.append(f"    policy: {policies[match[3]]}")
    if enabled:
        result.append(f"    enabled: $arg.{enabled}")
    return result


def render_telegram(surge: str) -> str:
    lines = module_header(
        "telegram-optimization", TELEGRAM_NAME,
        "Telegram 域名、IP 和 CDN 分流，按上游范围拦截 UDP。请在参数设置中选择策略组。",
        default_policy=DEFAULT_TELEGRAM_POLICY,
    )
    declaration = next(line.removeprefix("#!arguments=") for line in surge.splitlines()
                       if line.startswith("#!arguments="))
    defaults = dict(item.split(":", 1) for item in declaration.split(","))
    routes = []
    blocks = []
    active_switch = None
    used_switches = set()
    for line in section_lines(surge, "Rule"):
        if switch := MODULE_SWITCH.fullmatch(line):
            action, key = switch.groups()
            if action == "#" and active_switch is None and key in TELEGRAM_SWITCHES:
                active_switch = key
                used_switches.add(key)
            elif action == "/" and key == active_switch:
                active_switch = None
            else:
                raise ValueError(f"Unsupported Reka rule switch: {line}")
            continue

        enabled = TELEGRAM_SWITCHES[active_switch][0] if active_switch else None
        if block := UDP_BLOCK.fullmatch(line):
            condition, target = block.groups()
            if condition not in MATCH_KEYS:
                raise ValueError(f"Unsupported Reka UDP match: {line}")
            blocks.extend([
                "  - match:",
                "      and:",
                "        - network: udp",
                f"        - {MATCH_KEYS[condition]}: {json.dumps(target)}",
                "    policy: reject",
            ])
            if enabled:
                blocks.append(f"    enabled: $arg.{enabled}")
        else:
            routes.extend(routing_rule(line, PLACEHOLDER, enabled))

    if active_switch or not routes:
        raise ValueError("Incomplete Reka Telegram routes")
    for key, (argument, label) in TELEGRAM_SWITCHES.items():
        if key in used_switches:
            default = defaults.get(key)
            if default not in {"true", "false"}:
                raise ValueError(f"Unsupported default for Telegram switch: {key}")
            lines.extend([f"  {argument}:", "    type: bool", f"    default: {default}", f"    label: {label}"])

    # Reka uses the first matching rule, so UDP rejects go before the broader routes.
    return "\n".join([*lines, "", "rules:", *blocks, *routes]) + "\n"


def render_twitter(surge: str) -> str:
    lines = module_header(
        "twitter-high-quality", TWITTER_NAME,
        "Twitter/X 图片、头像和横幅原画质复写，媒体与 API 分流。HTTPS 图片复写需开启 HTTPS 解密。",
    )
    lines.extend(["", "rules:"])
    for rule in section_lines(surge, "Rule"):
        lines.extend(routing_rule(rule, SURGE_POLICY, fixed_policies={
            "DIRECT": "direct", "REJECT": "reject",
            "REJECT-DROP": "reject-drop", "REJECT-NO-DROP": "reject",
        }))

    lines.extend([
        "",
        "mitm:",
        "  hostnames:",
        f"    - {IMAGE_HOST}",
        "  auto-quic-block: true",
        "",
        "http-rewrites:",
    ])
    for rewrite in section_lines(surge, "URL Rewrite"):
        pattern, target, action = rewrite.split()
        if action not in {"header", "302", "307"}:
            raise ValueError(f"Unsupported Reka URL rewrite: {rewrite}")
        lines.extend([
            f"  - match: {json.dumps(pattern)}",
            f"    action: {json.dumps(action)}",
            f"    target: {json.dumps(target)}",
        ])
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    renderers = {
        "telegram": (TELEGRAM_NAME, render_telegram),
        "twitter": (TWITTER_NAME, render_twitter),
    }
    name, render = renderers[sys.argv[1]]
    surge_module = Path(f"Surge/{name}.sgmodule").read_text(encoding="utf-8")
    Path(f"Reka/{name}.rkmod").write_text(render(surge_module), encoding="utf-8")
