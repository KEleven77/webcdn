import re
import sys
from pathlib import Path

from loon_to_mihomo import render_js, yaml_quote


UPSTREAM_POLICY = "飛機電報"
DEFAULT_TELEGRAM_POLICY = "Telegram"
ARGUMENT = "telegram_policy"
PLACEHOLDER = "{{{telegram_policy}}}"
ARGUMENT_HELP = f"telegram_policy：填写主配置中已有的策略或策略组名称，默认{DEFAULT_TELEGRAM_POLICY}"
DESTINATION = Path("Surge/Telegram优化.sgmodule")
LOON_DESTINATION = Path("Loon/Telegram优化.lpx")
MIHOMO_JS = Path("Mihomo/Telegram优化.js")
MIHOMO_YAML = Path("Mihomo/Telegram优化.yaml")

# Local additions that must survive each upstream refresh.
LOCAL_IPV6_NETWORKS = (
    "2001:67c:4e8::/48",
    "2001:b28:f23c::/47",
    "2001:b28:f23f::/48",
    "2a0a:f280::/29",
)

RULE_POLICY = re.compile(
    r"^([ \t]*(?:FINAL,|[A-Z][A-Z0-9-]*,[ \t]*(?:\(.*\)|[^,]*),)[ \t]*)"
    + UPSTREAM_POLICY
    + r"(?=[ \t]*(?:,|$))"
)
POLICY_FIELD = re.compile(r",[ \t]*" + UPSTREAM_POLICY + r"(?=[ \t]*(?:,|$))")
LOON_DOMAIN_RULE = re.compile(r"(DOMAIN(?:-SUFFIX)?),([^,()]+)," + re.escape(PLACEHOLDER))
LOON_IP_RULE = re.compile(
    r"(IP-CIDR6?|IP-ASN),([^,()]+)," + re.escape(PLACEHOLDER) + r"(,no-resolve)?"
)
LOON_UDP_BLOCK = re.compile(
    r"AND,\(\((?:DOMAIN(?:-SUFFIX)?|IP-CIDR6?),[^,()]+\),\(PROTOCOL,UDP\)\),REJECT-NO-DROP"
)
MODULE_SWITCH = re.compile(r"\{\{([#/])([^{}]+)\}\}")


def render_module(source: str) -> str:
    lines = source.splitlines()
    name_lines = [index for index, line in enumerate(lines) if line.startswith("#!name=")]
    if len(name_lines) != 1:
        raise ValueError("Expected exactly one upstream module name")
    name_index = name_lines[0]
    lines[name_index] = "#!name=Telegram优化"

    for index, line in enumerate(lines):
        if line.startswith("#!arguments="):
            arguments = line.split("=", 1)[1].strip()
            names = {item.split(":", 1)[0].strip() for item in arguments.split(",")}
            if ARGUMENT in names:
                raise ValueError(f"Upstream already defines {ARGUMENT}")
            separator = "," if arguments else ""
            lines[index] = f"#!arguments={arguments}{separator}{ARGUMENT}:{DEFAULT_TELEGRAM_POLICY}"
            break
    else:
        lines.insert(name_index + 1, f"#!arguments={ARGUMENT}:{DEFAULT_TELEGRAM_POLICY}")

    for index, line in enumerate(lines):
        if line.startswith("#!arguments-desc="):
            description = line.split("=", 1)[1].strip()
            description = re.sub(r"飛機電報(?:策略组|策略組)?", "所设策略组", description)
            separator = "；" if description else ""
            lines[index] = f"#!arguments-desc={description}{separator}{ARGUMENT_HELP}"
            break
    else:
        lines.insert(name_index + 1, f"#!arguments-desc={ARGUMENT_HELP}")

    in_rule_section = False
    changed = 0
    for index, line in enumerate(lines):
        stripped = line.strip()
        if re.fullmatch(r"\[[^\]]+\]", stripped):
            in_rule_section = stripped == "[Rule]"
        if not in_rule_section or stripped.startswith(("#", ";", "//")):
            continue

        updated, count = RULE_POLICY.subn(lambda match: match[1] + PLACEHOLDER, line)
        if POLICY_FIELD.search(updated):
            raise ValueError(f"Unrecognized policy field at line {index + 1}")
        lines[index] = updated
        changed += count

    if not changed:
        raise ValueError(f"No rules found with upstream policy {UPSTREAM_POLICY}")
    rule_start = next(index for index, line in enumerate(lines) if line.strip() == "[Rule]") + 1
    rule_end = next(
        (index for index in range(rule_start, len(lines)) if re.fullmatch(r"\[[^\]]+\]", lines[index].strip())),
        len(lines),
    )
    existing = {
        tuple(field.strip() for field in line.split(","))
        for line in lines[rule_start:rule_end]
    }
    additions = [
        f"IP-CIDR6,{network},{PLACEHOLDER},no-resolve"
        for network in LOCAL_IPV6_NETWORKS
        if ("IP-CIDR6", network, PLACEHOLDER, "no-resolve") not in existing
    ]
    if additions:
        lines[rule_end:rule_end] = ["", "# Local Telegram IPv6 routes", *additions, ""]
    return "\n".join(lines).rstrip() + "\n"


def collect_plugin_rules(module: str) -> tuple[list[str], list[str], list[str]]:
    arguments = next(line.removeprefix("#!arguments=") for line in module.splitlines()
                     if line.startswith("#!arguments="))
    defaults = dict(argument.split(":", 1) for argument in arguments.split(",") if ":" in argument)
    _, separator, rules = module.partition("\n[Rule]\n")
    if not separator:
        raise ValueError("No [Rule] section to convert to Loon")

    active_switch = None
    blocks = []
    domains = []
    addresses = []
    for line in rules.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        switch = MODULE_SWITCH.fullmatch(line)
        if switch:
            action, name = switch.groups()
            if action == "#" and active_switch is None and defaults.get(name) in {"true", "false"}:
                active_switch = name
            elif action == "/" and name == active_switch:
                active_switch = None
            else:
                raise ValueError(f"Unsupported Loon rule switch: {line}")
            continue

        if active_switch and defaults[active_switch] == "false":
            continue
        if LOON_UDP_BLOCK.fullmatch(line):
            blocks.append(line)
        elif domain := LOON_DOMAIN_RULE.fullmatch(line):
            domains.append(f"({domain[1]},{domain[2]})")
        elif address := LOON_IP_RULE.fullmatch(line):
            addresses.append(f"({address[1]},{address[2]}{address[3] or ''})")
        else:
            raise ValueError(f"Unsupported rule for Loon: {line}")

    if active_switch or not (domains or addresses):
        raise ValueError("Incomplete Telegram rules for Loon")

    return blocks, domains, addresses


def render_loon_plugin(module: str) -> str:
    blocks, domains, addresses = collect_plugin_rules(module)
    plugin = [
        "#!name=Telegram优化",
        "#!desc=Telegram 域名、IP 与 CDN 分流，拦截上游指定的 UDP 流量。请在插件设置中选择代理策略组。",
        "",
        "[Rule]",
    ]
    if blocks:
        plugin.extend(["# Telegram UDP 拦截", *blocks, ""])
    # Keep routing in the same logical-rule phase as UDP blocking.
    for label, matchers in (("域名与 CDN", domains), ("IP 与 ASN", addresses)):
        if matchers:
            plugin.extend([f"# Telegram {label}分流", f"OR,({','.join(matchers)}),PROXY", ""])
    return "\n".join(plugin).rstrip() + "\n"


def render_mihomo(module: str) -> tuple[str, str]:
    blocks, domains, addresses = collect_plugin_rules(module)
    # Reject the UDP matches before the broader Telegram routes.
    rules = [
        rule.replace("(PROTOCOL,UDP)", "(NETWORK,udp)").removesuffix("REJECT-NO-DROP") + "REJECT"
        for rule in blocks
    ]
    for matcher in domains + addresses:
        kind, target, *options = matcher[1:-1].split(",")
        rules.append(",".join((kind, target, DEFAULT_TELEGRAM_POLICY, *options)))
    source = Path("ConsHorGod/Surge/Module/Telegram優化.sgmodule + local IPv6 routes")
    yaml = "\n".join(["+rules:", *("- " + yaml_quote(rule) for rule in rules)]) + "\n"
    return render_js(source, rules), yaml


if __name__ == "__main__":
    source = Path(sys.argv[1]).read_text(encoding="utf-8-sig")
    module = render_module(source)
    plugin = render_loon_plugin(module)
    mihomo_js, mihomo_yaml = render_mihomo(module)
    DESTINATION.write_text(module, encoding="utf-8")
    LOON_DESTINATION.write_text(plugin, encoding="utf-8")
    MIHOMO_JS.write_text(mihomo_js, encoding="utf-8")
    MIHOMO_YAML.write_text(mihomo_yaml, encoding="utf-8")
