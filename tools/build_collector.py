#!/usr/bin/env python3
"""Build strayagent-collect for every system into dist/collector. The Mac one is a single file for both kinds of Mac.
Needs Go. Copyright (c) 2026 Alistair Lamb · MIT License"""
import json, os, struct, subprocess, tempfile
from pathlib import Path

root = Path(__file__).resolve().parent.parent
version = json.loads((root / 'package.json').read_text())['version']
out = root / 'dist' / 'collector'
out.mkdir(parents=True, exist_ok=True)

def build(goos, arch, to):
    subprocess.run(['go', 'build', '-trimpath', '-ldflags', f'-s -w -X main.version={version}', '-o', str(to), '.'],
                   cwd=root / 'collector', check=True, env={**os.environ, 'GOOS': goos, 'GOARCH': arch, 'CGO_ENABLED': '0'})

build('linux', 'amd64', out / 'strayagent-collect-linux-x64')
build('linux', 'arm64', out / 'strayagent-collect-linux-arm64')
build('windows', 'amd64', out / 'strayagent-collect-windows-x64.exe')
with tempfile.TemporaryDirectory() as t:   # what lipo does: a header, then each program at a 16 KB boundary
    parts = []
    for arch, cpu, sub in (('amd64', 0x01000007, 3), ('arm64', 0x0100000c, 0)):
        build('darwin', arch, Path(t) / arch)
        parts.append((cpu, sub, (Path(t) / arch).read_bytes()))
    head, body, at = struct.pack('>II', 0xcafebabe, len(parts)), b'', 1 << 14
    for cpu, sub, b in parts:
        head += struct.pack('>IIIII', cpu, sub, at + len(body), len(b), 14)
        body += b + b'\0' * (-len(b) % (1 << 14))
    mac = out / 'strayagent-collect-macos'
    mac.write_bytes(head.ljust(at, b'\0') + body)
    mac.chmod(0o755)
for f in sorted(out.iterdir()):
    print(f.relative_to(root), version, f'{f.stat().st_size / 1e6:.1f} MB')
