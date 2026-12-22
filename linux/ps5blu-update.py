import hashlib
import json
import os
import sys
import urllib.request

repo, dest = sys.argv[1], sys.argv[2]
asset_name = 'AniketosHEN.elf'
os.makedirs(dest, exist_ok=True)


def fetch(url):
    req = urllib.request.Request(url, headers={
        'User-Agent': 'ps5blu-daemon',
        'Accept': 'application/vnd.github+json',
    })
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


rel = json.loads(fetch(f'https://api.github.com/repos/{repo}/releases/latest'))
tag = rel['tag_name']
tag_file = os.path.join(dest, 'tag')
target = os.path.join(dest, asset_name)
if os.path.exists(target) and os.path.exists(tag_file):
    if open(tag_file).read().strip() == tag:
        print(f'payload up to date: {tag}')
        sys.exit(0)

assets = {a['name']: a['browser_download_url'] for a in rel['assets']}
if asset_name not in assets:
    raise SystemExit(f'asset {asset_name} not found in {tag}')

data = fetch(assets[asset_name])
if asset_name + '.sha256' in assets:
    expected = fetch(assets[asset_name + '.sha256']).decode().split()[0].strip()
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise SystemExit(f'sha256 mismatch: {actual} != {expected}')

tmp = target + '.tmp'
with open(tmp, 'wb') as f:
    f.write(data)
os.replace(tmp, target)
with open(tag_file, 'w') as f:
    f.write(tag + '\n')
print(f'payload updated: {tag} ({len(data)} bytes)')
