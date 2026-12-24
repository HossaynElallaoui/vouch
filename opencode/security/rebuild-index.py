#!/usr/bin/env python3
"""Rebuild the OpenCode security skill/context indexes.

Scans:
  ~/.config/opencode/skills                    (local skills)
  ~/.config/opencode/external/rifteo-skills    (Rifteo skills)
  ~/.config/opencode/external/rifteo-contexts  (Rifteo engagement contexts)

Writes:
  ~/.config/opencode/security/skill-index.md
  ~/.config/opencode/security/context-index.md
"""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path

HOME = Path.home()
BASE = HOME / ".config" / "opencode"
SKILL_SOURCES = [
    ("local", BASE / "skills"),
    ("rifteo", BASE / "external" / "rifteo-skills"),
]
CONTEXT_SOURCE = BASE / "external" / "rifteo-contexts"
OUT_DIR = BASE / "security"

MAX_DESC = 700
MAX_DEPTH = 6  # directories below the source root


def parse_frontmatter(text: str) -> dict[str, str]:
    """Small YAML-frontmatter reader for name/description/l0-style keys."""
    if not text.startswith("---"):
        return {}
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}

    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() in ("---", "..."):
            end = i
            break
    if end is None:
        return {}

    data: dict[str, str] = {}
    key: str | None = None
    for raw in lines[1:end]:
        if not raw.strip():
            continue
        match = re.match(r"^([A-Za-z0-9_\-/]+):\s*(.*)$", raw)
        if match and not raw.startswith((" ", "\t")):
            key = match.group(1)
            value = match.group(2).strip()
            if value in ("|", ">", "|-", ">-", "|+", ">+"):
                value = ""
            data[key] = value
        elif key and raw.startswith((" ", "\t")):
            data[key] = (data.get(key, "") + " " + raw.strip()).strip()

    for k, value in list(data.items()):
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        data[k] = value
    return data


def clean(value: str) -> str:
    value = re.sub(r"\s+", " ", value or "").strip()
    value = value.replace("|", "\\|")
    if len(value) > MAX_DESC:
        value = value[: MAX_DESC - 1].rstrip() + "\u2026"
    return value


def read_frontmatter(path: Path) -> dict[str, str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    return parse_frontmatter(text)


def find_skills() -> tuple[dict[str, dict[str, str]], list[str]]:
    """Return {skill_id: {source, path, description}} plus duplicate notes."""
    skills: dict[str, dict[str, str]] = {}
    duplicates: list[str] = []

    for source, root in SKILL_SOURCES:
        if not root.is_dir():
            continue
        for skill_file in sorted(root.rglob("SKILL.md")):
            rel = skill_file.relative_to(root)
            if any(part.startswith(".") or part == "node_modules" for part in rel.parts):
                continue
            if len(rel.parts) - 1 > MAX_DEPTH:
                continue

            skill_id = skill_file.parent.name
            if skill_id in skills:
                duplicates.append(f"{skill_id}: {skills[skill_id]['source']} -> {source}")
            fm = read_frontmatter(skill_file)
            description = clean(fm.get("description", ""))
            if not description:
                continue
            skills[skill_id] = {
                "source": source,
                "path": str(skill_file),
                "description": description,
            }
    return skills, duplicates


def find_contexts() -> list[dict[str, str]]:
    contexts: list[dict[str, str]] = []
    if not CONTEXT_SOURCE.is_dir():
        return contexts
    for context_file in sorted(CONTEXT_SOURCE.glob("*/CONTEXT.md")):
        fm = read_frontmatter(context_file)
        summary = clean(fm.get("l0", "")) or clean(fm.get("description", ""))
        contexts.append(
            {
                "id": context_file.parent.name,
                "path": str(context_file),
                "summary": summary or "(no summary in frontmatter)",
            }
        )
    return contexts


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    skills, duplicates = find_skills()
    contexts = find_contexts()

    local_count = sum(1 for s in skills.values() if s["source"] == "local")
    rifteo_count = sum(1 for s in skills.values() if s["source"] == "rifteo")

    skill_lines = [
        "# Security Skill Index",
        "",
        f"Generated: {now}",
        f"Total: {len(skills)} skills (local: {local_count}, rifteo: {rifteo_count})",
        "",
        "How to use:",
        '1. Grep this file case-insensitively for task keywords: `grep -i "keyword" skill-index.md`.',
        "2. Read the matching `SKILL.md` in full with the read tool.",
        "3. Read supporting files (`references/`, `scripts/`, `assets/`) when the skill says to.",
        "",
        "Format: `- id | source | path | description`",
        "",
    ]
    if duplicates:
        skill_lines.append("Duplicate IDs (later source wins): " + "; ".join(duplicates))
        skill_lines.append("")
    skill_lines.append("## Skills")
    skill_lines.append("")
    for skill_id in sorted(skills):
        item = skills[skill_id]
        skill_lines.append(
            f"- `{skill_id}` | {item['source']} | `{item['path']}` | {item['description']}"
        )
    (OUT_DIR / "skill-index.md").write_text("\n".join(skill_lines) + "\n", encoding="utf-8")

    context_lines = [
        "# Security Engagement Contexts",
        "",
        f"Generated: {now}",
        f"Total: {len(contexts)} contexts",
        "",
        "How to use:",
        "1. Pick the context matching the engagement type (or read more than one when a task spans domains).",
        "2. Read the whole `CONTEXT.md`; it contains an L1 overview and the L2 full methodology.",
        "3. Follow the context methodology together with the relevant skills from `skill-index.md`.",
        "",
        "Format: `- id | path | summary`",
        "",
        "## Contexts",
        "",
    ]
    for ctx in contexts:
        context_lines.append(f"- `{ctx['id']}` | `{ctx['path']}` | {ctx['summary']}")
    (OUT_DIR / "context-index.md").write_text(
        "\n".join(context_lines) + "\n", encoding="utf-8"
    )

    print(f"skill-index.md:   {len(skills)} skills (local {local_count}, rifteo {rifteo_count})")
    print(f"context-index.md: {len(contexts)} contexts")
    print(f"written to:       {OUT_DIR}")


if __name__ == "__main__":
    main()
