#!/usr/bin/env python3
"""Check local dependencies or the presence of workflow inputs, without network I/O."""
import argparse
import importlib
import os
import sys


WORKFLOW_INPUTS = (
    "APEX_EMAIL", "APEX_PASSWORD",
    "APEX_API_CERT_B64", "APEX_API_KEY_B64",
    "APEX_SUB_CERT_B64", "APEX_SUB_KEY_B64",
)


def main() -> int:
    parser = argparse.ArgumentParser(description="离线运行环境检查")
    parser.add_argument("--check-inputs", action="store_true",
                        help="只检查 Actions 的必填项是否为空，省略所有字段值")
    args = parser.parse_args()
    if args.check_inputs:
        missing = [name for name in WORKFLOW_INPUTS if not os.environ.get(name, "").strip()]
        if missing:
            print("缺少工作流输入：" + ", ".join(missing))
            return 2
        print("工作流必填项均非空，尚未进行登录或证书验证")
        return 0

    print(f"  python: {sys.version.split()[0]}")
    missing = []
    for module, package in (
        ("yaml", "PyYAML"),
        ("cryptography.hazmat.primitives.ciphers", "cryptography"),
        ("cryptography.hazmat.primitives.asymmetric.ed25519", "cryptography"),
    ):
        try:
            importlib.import_module(module)
        except (ImportError, OSError):
            if package not in missing:
                missing.append(package)
    if missing:
        print("  不能加载完整校验所需依赖：" + ", ".join(missing))
        return 1
    print("  可用模块：PyYAML、cryptography（含 Ed25519）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
