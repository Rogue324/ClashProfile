#!/usr/bin/env python3
"""Sync stash-groups-override.stoverride from clash-groups-override.yaml.

clash-groups-override.yaml is the single source of truth.
This script validates the Clash override config and deterministically generates
stash-groups-override.stoverride with Stash metadata, `#!replace` directives,
and Stash-compatible rule-providers (omitting `type: http`).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLASH_PATH = ROOT / "clash-groups-override.yaml"
STASH_PATH = ROOT / "stash-groups-override.stoverride"

BUILTIN_POLICIES = {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}


def parse_clash_sections(text: str) -> tuple[list[dict], list[str], list[str]]:
    """Parse proxy-groups, rule-providers, and rules using stdlib only."""
    section: str | None = None
    groups: list[dict] = []
    current_group: dict | None = None
    in_proxies = False
    providers: list[str] = []
    rules: list[str] = []

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if not raw_line.startswith(" "):
            in_proxies = False
            current_group = None
            key = stripped.split(":", 1)[0]
            if key in {"proxy-groups", "rule-providers", "rules"}:
                section = key
            else:
                section = None
            continue

        if section == "proxy-groups":
            m_name = re.match(r"^  - name:\s*(.+)$", raw_line)
            if m_name:
                in_proxies = False
                current_group = {
                    "name": m_name.group(1).strip().strip("'\""),
                    "proxies": [],
                    "filter": None,
                    "line": lineno,
                }
                groups.append(current_group)
                continue

            if current_group is None:
                continue

            if re.match(r"^    proxies:\s*$", raw_line):
                in_proxies = True
                continue

            if in_proxies:
                m_proxy = re.match(r"^      - (.+)$", raw_line)
                if m_proxy:
                    current_group["proxies"].append(
                        m_proxy.group(1).strip().strip("'\"")
                    )
                    continue
                if not raw_line.startswith("      "):
                    in_proxies = False

            m_filter = re.match(r'^    filter:\s*"(.*)"\s*$', raw_line)
            if not m_filter:
                m_filter = re.match(r"^    filter:\s*'(.*)'\s*$", raw_line)
            if m_filter:
                current_group["filter"] = m_filter.group(1)

        elif section == "rule-providers":
            m_prov = re.match(r"^  ([^ ][^:]*):\s*$", raw_line)
            if m_prov:
                providers.append(m_prov.group(1).strip())

        elif section == "rules":
            m_rule = re.match(r"^  - (.+)$", raw_line)
            if m_rule:
                rules.append(m_rule.group(1).strip())

    return groups, providers, rules


def validate_clash_config(text: str) -> tuple[int, int]:
    """Validate YAML syntax (if PyYAML installed), references, regexes, and ordering."""
    errors: list[str] = []

    try:
        import yaml  # type: ignore
    except ImportError:
        yaml = None

    if yaml is not None:
        try:
            loaded = yaml.safe_load(text)
            if not isinstance(loaded, dict):
                errors.append("Root YAML document must be a mapping.")
        except Exception as exc:  # pragma: no cover
            errors.append(f"Invalid YAML syntax: {exc}")

    groups, providers, rules = parse_clash_sections(text)

    if not groups:
        errors.append("No proxy-groups found.")
    if not providers:
        errors.append("No rule-providers found.")
    if not rules:
        errors.append("No rules found.")

    group_names = [g["name"] for g in groups]
    if len(group_names) != len(set(group_names)):
        errors.append("Duplicate proxy-group names found.")
    group_set = set(group_names)

    if len(providers) != len(set(providers)):
        errors.append("Duplicate rule-provider names found.")
    provider_set = set(providers)

    referenced_groups: set[str] = set()
    referenced_providers: set[str] = set()

    for g in groups:
        for proxy in g["proxies"]:
            if proxy not in group_set and proxy not in BUILTIN_POLICIES:
                errors.append(
                    f"Group '{g['name']}' (line {g['line']}) references unknown proxy/group '{proxy}'."
                )
            elif proxy in group_set:
                referenced_groups.add(proxy)

        if g["filter"] is not None:
            try:
                re.compile(g["filter"])
            except re.error as exc:
                errors.append(
                    f"Group '{g['name']}' (line {g['line']}) has invalid filter regex: {exc}"
                )

    rule_set_order: list[str] = []
    for rule in rules:
        rule_type = rule.split(",", 1)[0].strip()
        if rule_type == "MATCH":
            parts = [p.strip() for p in rule.split(",")]
            if len(parts) < 2:
                errors.append(f"Malformed MATCH rule: {rule}")
                continue
            target = parts[1]
        elif rule_type in {"AND", "OR", "NOT"}:
            if ")," not in rule:
                errors.append(f"Malformed compound rule: {rule}")
                continue
            tail = [p.strip() for p in rule.rsplit("),", 1)[1].split(",")]
            if not tail or not tail[0]:
                errors.append(f"Malformed compound rule target: {rule}")
                continue
            target = tail[0]
        elif rule_type == "RULE-SET":
            parts = [p.strip() for p in rule.split(",")]
            if len(parts) < 3:
                errors.append(f"Malformed RULE-SET rule: {rule}")
                continue
            prov_name, target = parts[1], parts[2]
            rule_set_order.append(prov_name)
            if prov_name not in provider_set:
                errors.append(f"Rule references unknown rule-provider '{prov_name}': {rule}")
            else:
                referenced_providers.add(prov_name)
        else:
            parts = [p.strip() for p in rule.split(",")]
            if len(parts) < 3:
                errors.append(f"Malformed rule: {rule}")
                continue
            target = parts[2]

        if target not in group_set and target not in BUILTIN_POLICIES:
            errors.append(f"Rule references unknown target group '{target}': {rule}")
        elif target in group_set:
            referenced_groups.add(target)

    unused_providers = sorted(provider_set - referenced_providers)
    if unused_providers:
        errors.append(f"Unused rule-providers: {', '.join(unused_providers)}")

    unused_groups = [name for name in group_names if name not in referenced_groups]
    if unused_groups:
        errors.append(f"Unused proxy-groups: {', '.join(unused_groups)}")

    if rules and not rules[-1].startswith("MATCH,"):
        errors.append(f"Last rule must be MATCH, got: {rules[-1]}")

    for specific, broad in (
        ("Apple-CN / Domain", "Apple / Domain"),
        ("Steam-CN / Domain", "Steam / Domain"),
        ("AppleTV / Domain", "Apple / Domain"),
    ):
        if specific in rule_set_order and broad in rule_set_order:
            if rule_set_order.index(specific) > rule_set_order.index(broad):
                errors.append(
                    f"Rule '{specific}' must appear before '{broad}'."
                )

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        sys.exit(1)

    return len(groups), len(providers)


def generate_stash_override(clash_text: str, group_count: int, provider_count: int) -> str:
    """Convert clash-groups-override.yaml content to stash-groups-override.stoverride."""
    header = f"""# ============================================================
# Stash 分组 + 分流规则覆写文件（.stoverride）
# 自动生成自：clash-groups-override.yaml（共 {group_count} 个策略组 + {provider_count} 个规则集）
# 请勿直接手工编辑本文件！如需修改，请编辑 clash-groups-override.yaml 后运行：
#   python3 scripts/sync_stash.py
# （推送到 main 分支时 GitHub Actions 也会自动同步更新本文件）
#
# 适配说明：
#   1. 添加 Stash 覆写元数据（name / desc / category），仅用于界面展示。
#   2. 使用 `#!replace` 完整替换原订阅的 proxy-groups / rule-providers / rules
#      （Stash 覆写对数组默认是前插而非替换，必须显式声明 #!replace）。
#   3. 移除 Clash 专用的 `rule-providers.*.type: http` 字段（Stash 默认 HTTP）。
#   4. 7 个地区组设为 `url-test` 自动测速选优（300s / lazy / 50ms 容差），忽略大小写并排除提示类假节点；
#      `AI 专用`（仅新/美/日/韩，作为 `AI` 组默认项）与 `手动选择` 保持 `select`，方便手动固定干净节点。
#      `流媒体` 组汇总 Netflix / Disney+ / HBO Max / Prime Video / Hulu / Apple TV+ / DAZN / Twitch / Spotify，默认自动选择。
#   5. 规则集统一使用 jsDelivr CDN，不含任何个人或私有域名。
#   6. 不包含 proxies / proxy-providers / dns 等字段，不影响原订阅节点与 DNS。
# ============================================================

name: 分组与规则覆写
desc: 精简版 {group_count} 个策略组（地区组自动测速选优，AI 专用支持手动固定节点）及配套分流规则，自动引入订阅节点与代理集
category: 策略组与规则
"""

    lines = clash_text.splitlines()
    # Skip leading header comments and blank lines before `proxy-groups:`
    start_idx = 0
    for idx, line in enumerate(lines):
        if line.startswith("proxy-groups:"):
            start_idx = idx
            break
    else:
        print("ERROR: Could not find top-level 'proxy-groups:' in source file.", file=sys.stderr)
        sys.exit(1)

    body_lines: list[str] = []
    current_section: str | None = None

    for line in lines[start_idx:]:
        if line in {"proxy-groups:", "rule-providers:", "rules:"}:
            current_section = line[:-1]
            body_lines.append(f"{line} #!replace")
            continue

        if not line.startswith(" ") and line.strip() and not line.lstrip().startswith("#"):
            current_section = None

        # Omit Clash-only `type: http` inside rule-providers
        if current_section == "rule-providers" and re.match(r"^    type:\s*http\s*$", line):
            continue

        body_lines.append(line)

    return header + "\n" + "\n".join(body_lines).rstrip() + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Sync stash-groups-override.stoverride from clash-groups-override.yaml"
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate clash-groups-override.yaml and verify stash-groups-override.stoverride is up to date.",
    )
    args = parser.parse_args()

    clash_text = CLASH_PATH.read_text(encoding="utf-8")
    group_count, provider_count = validate_clash_config(clash_text)
    expected_stash = generate_stash_override(clash_text, group_count, provider_count)

    if args.check:
        if not STASH_PATH.exists():
            print(f"ERROR: {STASH_PATH.name} does not exist.", file=sys.stderr)
            sys.exit(1)
        actual_stash = STASH_PATH.read_text(encoding="utf-8")
        if actual_stash != expected_stash:
            print(
                f"ERROR: {STASH_PATH.name} is out of sync with {CLASH_PATH.name}. "
                "Run `python3 scripts/sync_stash.py` to update it.",
                file=sys.stderr,
            )
            sys.exit(1)
        print(
            f"OK: {CLASH_PATH.name} ({group_count} groups, {provider_count} providers) "
            f"and {STASH_PATH.name} are valid and in sync."
        )
        return

    STASH_PATH.write_text(expected_stash, encoding="utf-8")
    print(
        f"Synced {STASH_PATH.name} from {CLASH_PATH.name} "
        f"({group_count} groups, {provider_count} providers)."
    )


if __name__ == "__main__":
    main()
