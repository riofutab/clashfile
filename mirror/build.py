"""把 riofutab_xboard.ini 引用的第三方规则列表镜像成一份小快照（rules-dist 分支），由 jsDelivr 分发。

不让 subconverter 直接拉上游：raw.githubusercontent.com 对 RackNerd 间歇返回 503；
jsDelivr 只收 50 MB 以内的仓库，blackmatrix7/ios_rule_script 有 4.5 GB，同一文件时而 200 时而 403。

ini 是唯一清单：里面的 .../riofutab/clashfile@rules-dist/<owner>/<repo>/<branch>/<path>
对应上游 raw.githubusercontent.com/<owner>/<repo>/<branch>/<path>。

用法: build.py <ini> <上一版目录> <输出目录>
"""
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

RAW = 'https://raw.githubusercontent.com/'
MIRROR_URL = re.compile(r'https://cdn\.jsdelivr\.net/gh/riofutab/clashfile@rules-dist/([^\s,`]+)')
ATTEMPTS = 3
WORKERS = 8


def mirror_paths(ini_text):
    lines = [line for line in ini_text.splitlines() if not line.startswith(';')]
    paths = sorted(set(MIRROR_URL.findall('\n'.join(lines))))
    unsafe = [p for p in paths if '..' in p.split('/')]
    if unsafe:
        raise ValueError(f'路径不能含 ..：{unsafe}')
    return paths


def fetch(path):
    for attempt in range(ATTEMPTS):
        try:
            with urllib.request.urlopen(RAW + path, timeout=30) as response:
                return response.read()
        except OSError:
            time.sleep(attempt + 1)
    return b''


def build(paths, previous, out, fetch=fetch):
    """拉不到或为空时沿用上一版；返回 (沿用上一版的, 两边都没有的)。"""
    stale, missing = [], []
    with ThreadPoolExecutor(WORKERS) as pool:
        bodies = list(pool.map(fetch, paths))
    for path, body in zip(paths, bodies):
        old = previous / path
        if not body.strip():
            if not old.is_file():
                missing.append(path)
                continue
            stale.append(path)
            body = old.read_bytes()
        target = out / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(body)
    return stale, missing


def main(ini, previous, out):
    paths = mirror_paths(Path(ini).read_text(encoding='utf-8'))
    if not paths:
        sys.exit('ini 里没有 rules-dist 地址')
    stale, missing = build(paths, Path(previous), Path(out))
    for path in stale:
        print(f'::warning::上游拉取失败，沿用上一版: {path}')
    print(f'共 {len(paths)} 个文件，沿用上一版 {len(stale)} 个，缺失 {len(missing)} 个')
    if missing:
        sys.exit('拉取失败且没有上一版：\n' + '\n'.join(missing))


if __name__ == '__main__':
    main(*sys.argv[1:])
