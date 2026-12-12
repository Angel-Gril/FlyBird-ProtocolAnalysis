#!/usr/bin/env python3
"""_summary.py — 汇总输出目录里的订阅（供 local.sh / local.ps1 调用）"""
import collections
import sys
from pathlib import Path


def main() -> int:
    d = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    sources = sys.argv[2:]
    if any(s not in ("v1", "v2", "both") for s in sources):
        print("  未知线路")
        return 2
    files = [d / f"{s}.yaml" for s in sources] if sources else sorted(d.glob("*.yaml"))
    if not files:
        print("  （没有产物）")
        return 0

    try:
        import yaml
    except ImportError:
        yaml = None

    status = 0
    for p in files:
        try:
            size = p.stat().st_size
        except OSError:
            print(f"  {p.name:10} 文件不可用")
            status = 1
            continue
        if not yaml:
            print(f"  {p.name:10} {size} B（无 PyYAML，跳过统计）")
            continue
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8"))
            if not isinstance(doc, dict) or not isinstance(doc.get("proxies"), list):
                raise ValueError
            proxies = doc["proxies"]
            kinds = collections.Counter(x.get("type") for x in proxies)
            groups = len(doc.get("proxy-groups") or [])
            rules = len(doc.get("rules") or [])
        except (OSError, ValueError, TypeError, AttributeError, yaml.YAMLError):
            print(f"  {p.name:10} 解析失败，已省略配置内容")
            status = 1
            continue
        detail = " ".join(f"{k}:{v}" for k, v in kinds.most_common())
        print(f"  {p.name:10} {len(proxies):4} 节点  [{detail}]  分组 {groups} / 规则 {rules}  {size} B")
    return status


if __name__ == "__main__":
    sys.exit(main())
