#!/usr/bin/env python3
"""Create the GitHub repository via API and push the local repository.

Used when the github.com/new web form fails -- GitHub's form carries a CSRF
token that expires, and a slow connection makes the submit fail with
"Something went wrong!".

Usage
-----
    python tools/github_setup.py <TOKEN> [repo_name]

The token needs the ``repo`` scope. It is used for the API calls only and is
never written to disk.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

DESCRIPTION = (
    "A static analysis toolkit for x64 PE images. Exact function boundaries "
    "from the exception directory, recursive-descent disassembly with a real "
    "CFG, reverse vtable lookup, base relocation parsing, and entropy mapping "
    "-- built around the questions a linear disassembly sweep gets wrong."
)

TOPICS = [
    "reverse-engineering",
    "pe",
    "x64",
    "static-analysis",
    "disassembler",
    "capstone",
    "vtable",
    "relocation",
    "entropy",
]


def api(method: str, url: str, token: str, payload: dict | None = None):
    """Call the GitHub API."""
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = resp.read().decode()
            return resp.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        try:
            return e.code, json.loads(body)
        except json.JSONDecodeError:
            return e.code, {"raw": body[:500]}
    except Exception as e:  # noqa: BLE001
        return 0, {"error": f"{type(e).__name__}: {e}"}


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 1

    token = sys.argv[1].strip()
    repo = sys.argv[2] if len(sys.argv) > 2 else "pe-lens"
    owner = "xianxingmin"

    print(f"════ 1. 验证 Token ════")
    status, me = api("GET", "https://api.github.com/user", token)
    if status != 200:
        print(f"  ✗ Token 无效 (HTTP {status}): {me}")
        return 1
    print(f"  ✓ 认证为 {me.get('login')}  (uid={me.get('id')})")

    print(f"\n════ 2. 检查仓库是否已存在 ════")
    status, existing = api(
        "GET", f"https://api.github.com/repos/{owner}/{repo}", token
    )
    if status == 200:
        print(f"  ✓ 仓库已存在: {existing.get('html_url')}")
    else:
        print(f"  仓库不存在 (HTTP {status})，开始创建")
        print(f"\n════ 3. 创建仓库 {owner}/{repo} ════")
        status, created = api(
            "POST",
            "https://api.github.com/user/repos",
            token,
            {
                "name": repo,
                "description": DESCRIPTION,
                "private": False,  # must be public for reviewers to open it
                "auto_init": False,  # local repo already has a README
                "has_issues": True,
                "has_wiki": False,
                "has_projects": False,
                "has_discussions": False,
            },
        )
        if status not in (201, 200):
            print(f"  ✗ 创建失败 (HTTP {status}): {created}")
            return 1
        print(f"  ✓ 已创建: {created.get('html_url')}")
        print(f"    可见性: {'Private' if created.get('private') else 'Public'}")

    print(f"\n════ 4. 设置 Description ════")
    status, _ = api(
        "PATCH",
        f"https://api.github.com/repos/{owner}/{repo}",
        token,
        {"description": DESCRIPTION},
    )
    print(f"  {'✓' if status == 200 else '✗'} HTTP {status}")

    print(f"\n════ 5. 设置 Topics ════")
    status, _ = api(
        "PUT",
        f"https://api.github.com/repos/{owner}/{repo}/topics",
        token,
        {"names": TOPICS},
    )
    print(f"  {'✓' if status == 200 else '✗'} HTTP {status}  ({len(TOPICS)} 个标签)")

    print(f"\n════ 6. 推送本地仓库 ════")
    env = dict(os.environ)
    env["GIT_SSH_COMMAND"] = "ssh -o StrictHostKeyChecking=no"
    # Use SSH for the transfer; the token is only for the API.
    ssh_url = f"git@github.com:{owner}/{repo}.git"
    subprocess.run(["git", "remote", "set-url", "origin", ssh_url], cwd=REPO_ROOT, check=False)
    result = subprocess.run(
        ["git", "push", "-u", "origin", "main"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
    )
    print(result.stdout[-1500:] if result.stdout else "")
    if result.stderr:
        print(result.stderr[-1500:])
    print(f"  {'✓ 推送成功' if result.returncode == 0 else '✗ 推送失败'}")

    print(f"\n════ 7. 验证远端内容 ════")
    status, info = api("GET", f"https://api.github.com/repos/{owner}/{repo}", token)
    if status == 200:
        print(f"  可见性     : {'Private' if info.get('private') else 'Public'}")
        print(f"  大小       : {info.get('size')} KB")
        print(f"  默认分支   : {info.get('default_branch')}")
        print(f"  主页       : {info.get('html_url')}")
        print(f"  Topics     : {', '.join(info.get('topics', []))}")
    status, tree = api(
        "GET", f"https://api.github.com/repos/{owner}/{repo}/git/trees/main?recursive=1", token
    )
    if status == 200:
        blobs = [t for t in tree.get("tree", []) if t["type"] == "blob"]
        print(f"  文件数     : {len(blobs)}")

    print(f"\n════ 剩余需你在网页完成 ════")
    print("  1. Profile 头像 / bio / 主邮箱")
    print("     https://github.com/settings/profile")
    print("  2. 把 pe-lens 置顶到 Pinned")
    print("     https://github.com/xianxingmin")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
