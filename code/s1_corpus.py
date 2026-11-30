"""Step 1: build corpus frame from awesome-colab-notebooks snapshot and download notebooks."""
import json, re, hashlib, urllib.parse, concurrent.futures as cf, urllib.request, time, csv, os, sys
SNAP = '../acn'
rows = []
for cat in ('research', 'tutorials', 'courses'):
    for item in json.load(open(f'{SNAP}/data/{cat}.json')):
        url = item.get('colab') or ''
        m = re.match(r'https?://colab\.research\.google\.com/github/([^/]+)/([^/]+)/blob/([^/]+)/(.+\.ipynb)', url)
        rows.append(dict(category=cat, name=item.get('name'), colab=url, ok=bool(m), update=item.get('update'),
                         raw=(f'https://raw.githubusercontent.com/{m[1]}/{m[2]}/{m[3]}/{m[4]}' if m else '')))
frame = len(rows)
gh = [r for r in rows if r['ok']]
seen, uniq = set(), []
for r in gh:
    if r['raw'] in seen: continue
    seen.add(r['raw']); uniq.append(r)
print('catalog entries', frame, '| github-hosted', len(gh), '| unique', len(uniq))
def get(r):
    fn = 'raw/' + hashlib.sha1(r['raw'].encode()).hexdigest()[:16] + '.ipynb'
    r['file'] = fn
    if os.path.exists(fn): r['status'] = 200; return r
    for a in range(3):
        try:
            with urllib.request.urlopen(r['raw'], timeout=40) as resp:
                data = resp.read()
            json.loads(data)  # valid notebook json
            open(fn, 'wb').write(data); r['status'] = 200; return r
        except urllib.error.HTTPError as e:
            r['status'] = e.code; return r
        except Exception as e:
            r['status'] = 'err:' + type(e).__name__; time.sleep(2)
    return r
with cf.ThreadPoolExecutor(8) as ex:
    res = list(ex.map(get, uniq))
from collections import Counter
print(Counter(str(r['status']) for r in res))
with open('corpus_frame.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=['category', 'name', 'colab', 'raw', 'update', 'status', 'file'])
    w.writeheader()
    for r in res: w.writerow({k: r.get(k) for k in w.fieldnames})
