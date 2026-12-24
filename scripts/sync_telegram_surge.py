import re
import sys
from pathlib import Path


UPSTREAM_POLICY = "飛機電報"
ARGUMENT = "telegram_policy"
PLACEHOLDER = "{{{telegram_policy}}}"
ARGUMENT_HELP = "telegram_policy：填写主配置中已有的策略或策略组名称，默认飛機電報"
DESTINATION = Path("Surge/Telegram优化.sgmodule")

RULE_POLICY = re.compile(
    r"^([ \t]*(?:FINAL,|[A-Z][A-Z0-9-]*,[ \t]*(?:\(.*\)|[^,]*),)[ \t]*)"
    + UPSTREAM_POLICY
    + r"(?=[ \t]*(?:,|$))"
)
POLICY_FIELD = re.compile(r",[ \t]*" + UPSTREAM_POLICY + r"(?=[ \t]*(?:,|$))")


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
            lines[index] = f"#!arguments={arguments}{separator}{ARGUMENT}:{UPSTREAM_POLICY}"
            break
    else:
        lines.insert(name_index + 1, f"#!arguments={ARGUMENT}:{UPSTREAM_POLICY}")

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
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    source = Path(sys.argv[1]).read_text(encoding="utf-8-sig")
    DESTINATION.write_text(render_module(source), encoding="utf-8")
