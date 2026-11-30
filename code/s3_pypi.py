"""Step 3: check package/version existence on PyPI and known vulnerabilities (OSV data exposed via PyPI JSON API)."""
import csv, json, os, time, urllib.request, urllib.error, concurrent.futures as cf, datetime
from packaging.version import Version, InvalidVersion
os.makedirs('pypi_cache', exist_ok=True)
CHECK_DATE = datetime.date.today().isoformat()
reqs = list(csv.DictReader(open('requirements.csv')))
names = sorted({r['name'] for r in reqs if r['kind'] == 'pypi'})
pins = sorted({(r['name'], r['spec']) for r in reqs if r['kind'] == 'pypi' and r['pin'] == 'exact'})

def fetch(url, fn):
    path = 'pypi_cache/' + fn
    if os.path.exists(path):
        return json.load(open(path))
    for a in range(4):
        try:
            with urllib.request.urlopen(url, timeout=40) as resp:
                d = json.loads(resp.read())
            res = {'status': 200, 'data': d}; break
        except urllib.error.HTTPError as e:
            res = {'status': e.code, 'data': None}; break
        except Exception as e:
            res = {'status': 'err', 'data': None}; time.sleep(3)
    json.dump(res, open(path, 'w'))
    return res

def proj(name):
    r = fetch(f'https://pypi.org/pypi/{name}/json', f'proj_{name}.json')
    if r['status'] != 200:
        return name, {'exists': False, 'status': r['status']}
    d = r['data']
    rel = {}
    for v, files in d['releases'].items():
        up = min((f['upload_time'] for f in files), default=None)
        rel[v] = {'yanked': bool(files) and all(f.get('yanked') for f in files), 'upload': up, 'nfiles': len(files)}
    return name, {'exists': True, 'latest': d['info']['version'], 'releases': rel}

with cf.ThreadPoolExecutor(8) as ex:
    P = dict(ex.map(proj, names))

def norm_match(rel, ver):
    try:
        tv = Version(ver)
    except InvalidVersion:
        return None
    for v in rel:
        try:
            if Version(v) == tv: return v
        except InvalidVersion:
            pass
    return None

def vulns(pair):
    name, ver = pair
    p = P.get(name, {})
    if not p.get('exists'):
        return pair, {'ver_exists': False, 'reason': 'no_project'}
    m = norm_match(p['releases'], ver)
    if m is None:
        return pair, {'ver_exists': False, 'reason': 'no_version'}
    info = p['releases'][m]
    r = fetch(f'https://pypi.org/pypi/{name}/{m}/json', f'ver_{name}__{m}.json')
    vl = [v for v in (r['data'] or {}).get('vulnerabilities', []) if not v.get('withdrawn')]
    return pair, {'ver_exists': True, 'matched': m, 'yanked': info['yanked'], 'upload': info['upload'], 'has_files': info['nfiles'] > 0,
                  'n_vulns': len(vl), 'vuln_ids': [v['id'] for v in vl],
                  'aliases': sorted({a for v in vl for a in v.get('aliases', [])})}

with cf.ThreadPoolExecutor(8) as ex:
    V = dict(ex.map(vulns, pins))
json.dump({'check_date': CHECK_DATE, 'projects': {k: {kk: vv for kk, vv in v.items() if kk != 'releases'} | {'n_releases': len(v.get('releases', {}))} for k, v in P.items()},
           'pins': {f'{k[0]}=={k[1]}': v for k, v in V.items()}}, open('pypi_verdicts.json', 'w'), indent=1)
print('check date', CHECK_DATE)
print('projects', len(P), 'missing', sum(1 for v in P.values() if not v['exists']), 'errors', sum(1 for v in P.values() if v.get('status') == 'err'))
print('pins', len(V), 'version missing', sum(1 for v in V.values() if not v['ver_exists']), 'vulnerable', sum(1 for v in V.values() if v.get('n_vulns', 0) > 0))
