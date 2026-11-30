"""Step 4: notebook-level metrics, Wilson CIs, associations (chi2/Fisher + Holm)."""
import csv, json, datetime, statistics
from collections import Counter, defaultdict
from scipy.stats import chi2_contingency, fisher_exact, mannwhitneyu
from statsmodels.stats.proportion import proportion_confint
from statsmodels.stats.multitest import multipletests

def wilson(k, n):
    lo, hi = proportion_confint(k, n, alpha=0.05, method='wilson'); return round(100 * k / n, 1), round(100 * lo, 1), round(100 * hi, 1)

frame = list(csv.DictReader(open('corpus_frame.csv')))
nbs = {r['nb_id']: r for r in csv.DictReader(open('notebooks.csv'))}
reqs = list(csv.DictReader(open('requirements.csv')))
cmds = list(csv.DictReader(open('commands.csv')))
V = json.load(open('pypi_verdicts.json'))
proj, pins = V['projects'], V['pins']
check = datetime.date.fromisoformat(V['check_date'])
STUBS = {'tensorflow-gpu'}  # latest release on PyPI is a removal stub (summary: "Removed: please install tensorflow instead")

out = {}
out['frame'] = dict(catalog=669, github=515, downloaded=sum(r['status'] == '200' for r in frame), dead=sum(r['status'] == '404' for r in frame))
inst = [k for k, v in nbs.items() if int(v['n_cmds']) > 0]
N = len(inst)
out['frame'].update(parsed=len(nbs), with_install=N, commands=len(cmds))

per = defaultdict(lambda: dict(n_pypi=0, n_exact=0, n_unpinned=0, nonexist=False, stub=False, vuln=False, vcs=False, vcs_unpinned=False,
                               reqfile=False, local=False, redirect=False, malformed=False, has_exact=False, n_vuln_pins=0))
for r in reqs:
    p = per[r['nb_id']]
    if r['malformed'] == 'True':
        p['malformed'] = True; continue
    k = r['kind']
    if k == 'pypi':
        p['n_pypi'] += 1
        if r['shell_issue']: p['redirect'] = True
        if r['eff_pin'] == 'exact':
            p['n_exact'] += 1; p['has_exact'] = True
            v = pins.get(f"{r['name']}=={r['spec']}", {})
            if r['custom_index'] != 'True' and not v.get('ver_exists', True): p['nonexist'] = True
            if v.get('n_vulns', 0) > 0: p['vuln'] = True; p['n_vuln_pins'] += 1
        else:
            p['n_unpinned'] += 1
            if r['name'] in STUBS: p['stub'] = True
        if not proj.get(r['name'], {}).get('exists', True) and r['custom_index'] != 'True': p['nonexist'] = True
    elif k == 'vcs_or_url':
        p['vcs'] = True
        if r['token'].startswith(('git+', 'hg+')) and not __import__('re').search(r'@[0-9a-f]{7,40}\b|@v?\d', r['token']):
            p['vcs_unpinned'] = True
    elif k == 'reqfile': p['reqfile'] = True
    elif k == 'local_or_vcs': p['local'] = True

with_pypi = [n for n in inst if per[n]['n_pypi'] > 0]
NP = len(with_pypi)
M = {}
M['unpinned_any'] = wilson(sum(per[n]['n_unpinned'] > 0 for n in with_pypi), NP) + (sum(per[n]['n_unpinned'] > 0 for n in with_pypi), NP)
M['fully_pinned'] = wilson(sum(per[n]['n_unpinned'] == 0 for n in with_pypi), NP) + (sum(per[n]['n_unpinned'] == 0 for n in with_pypi), NP)
M['nonexist'] = wilson(sum(per[n]['nonexist'] for n in with_pypi), NP) + (sum(per[n]['nonexist'] for n in with_pypi), NP)
M['stub'] = wilson(sum(per[n]['stub'] for n in with_pypi), NP) + (sum(per[n]['stub'] for n in with_pypi), NP)
M['vuln'] = wilson(sum(per[n]['vuln'] for n in with_pypi), NP) + (sum(per[n]['vuln'] for n in with_pypi), NP)
ex = [n for n in with_pypi if per[n]['has_exact']]
M['vuln_among_pinning'] = wilson(sum(per[n]['vuln'] for n in ex), len(ex)) + (sum(per[n]['vuln'] for n in ex), len(ex))
M['redirect'] = wilson(sum(per[n]['redirect'] for n in inst), N) + (sum(per[n]['redirect'] for n in inst), N)
M['vcs'] = wilson(sum(per[n]['vcs'] for n in inst), N) + (sum(per[n]['vcs'] for n in inst), N)
M['vcs_unpinned'] = wilson(sum(per[n]['vcs_unpinned'] for n in inst), N) + (sum(per[n]['vcs_unpinned'] for n in inst), N)
M['reqfile'] = wilson(sum(per[n]['reqfile'] for n in inst), N) + (sum(per[n]['reqfile'] for n in inst), N)
M['malformed'] = (sum(per[n]['malformed'] for n in inst), N)
out['metrics'] = M
out['NP'] = NP

# requirement level
pr = [r for r in reqs if r['kind'] == 'pypi' and r['malformed'] != 'True']
out['req_level'] = dict(total=len(pr), eff=Counter(r['eff_pin'] for r in pr), declared=Counter(r['pin'] for r in pr),
                        redirect_tokens=sum(1 for r in pr if r['shell_issue']), distinct_names=len({r['name'] for r in pr}))
# unique pins
up = {k: v for k, v in pins.items()}
exist_pins = {k: v for k, v in up.items() if v.get('ver_exists')}
vp = {k: v for k, v in exist_pins.items() if v['n_vulns'] > 0}
ids = Counter(i for v in vp.values() for i in v['vuln_ids'])
cves = {a for v in vp.values() for a in v['aliases'] if a.startswith('CVE-')}
out['pins'] = dict(unique=len(up), exist=len(exist_pins), vulnerable=len(vp), vuln_share=wilson(len(vp), len(exist_pins)),
                   advisories=len(ids), cves=len(cves), yanked=sum(1 for v in exist_pins.values() if v.get('yanked')),
                   n_vulns_median=statistics.median([v['n_vulns'] for v in vp.values()]) if vp else 0,
                   n_vulns_max=max([v['n_vulns'] for v in vp.values()], default=0))
pkg = Counter(k.split('==')[0] for k in vp)
out['top_vuln_pkgs'] = pkg.most_common(10)
# age of pinned versions at check date
ages, ages_v, ages_nv = [], [], []
for k, v in exist_pins.items():
    if v.get('upload'):
        a = (check - datetime.date.fromisoformat(v['upload'][:10])).days / 365.25
        ages.append(a); (ages_v if v['n_vulns'] > 0 else ages_nv).append(a)
out['pin_age'] = dict(median=round(statistics.median(ages), 2), q1=round(statistics.quantiles(ages, n=4)[0], 2), q3=round(statistics.quantiles(ages, n=4)[2], 2),
                      median_vuln=round(statistics.median(ages_v), 2), median_nonvuln=round(statistics.median(ages_nv), 2),
                      mw_p=float(mannwhitneyu(ages_v, ages_nv).pvalue))
# outdated: pinned version != latest
out['pins']['not_latest'] = sum(1 for k, v in exist_pins.items() if v['matched'] != proj[k.split('==')[0]].get('latest'))

# associations with Holm correction
tests = []
cat = {n: nbs[n]['category'] for n in with_pypi}
for metric in ('unpinned_any', 'vuln', 'nonexist'):
    key = {'unpinned_any': lambda n: per[n]['n_unpinned'] > 0, 'vuln': lambda n: per[n]['vuln'], 'nonexist': lambda n: per[n]['nonexist']}[metric]
    tab = [[sum(1 for n in with_pypi if cat[n] == c and key(n)), sum(1 for n in with_pypi if cat[n] == c and not key(n))] for c in ('research', 'tutorials')]
    if min(min(r) for r in tab) < 5 or True:
        p = fisher_exact(tab).pvalue if min(min(r) for r in tab) < 5 else chi2_contingency(tab)[1]
    tests.append((f'category x {metric}', tab, p))
# unpinned_any x vuln (notebook level)
tab = [[sum(1 for n in with_pypi if per[n]['n_unpinned'] > 0 and per[n]['vuln']), sum(1 for n in with_pypi if per[n]['n_unpinned'] > 0 and not per[n]['vuln'])],
       [sum(1 for n in with_pypi if per[n]['n_unpinned'] == 0 and per[n]['vuln']), sum(1 for n in with_pypi if per[n]['n_unpinned'] == 0 and not per[n]['vuln'])]]
tests.append(('unpinned_any x vuln', tab, chi2_contingency(tab)[1] if min(min(r) for r in tab) >= 5 else fisher_exact(tab).pvalue))
# phi for 2x2
import math
def phi(t):
    a, b = t[0]; c, d = t[1]
    den = math.sqrt((a + b) * (c + d) * (a + c) * (b + d)); return round((a * d - b * c) / den, 3) if den else None
adj = multipletests([t[2] for t in tests], method='holm')[1]
out['tests'] = [dict(name=t[0], table=t[1], p=round(t[2], 4), p_holm=round(a, 4), phi=phi(t[1])) for t, a in zip(tests, adj)]
# category breakdown with CIs
br = {}
for c in ('research', 'tutorials'):
    ns = [n for n in with_pypi if cat[n] == c]
    br[c] = dict(n=len(ns), unpinned=wilson(sum(per[n]['n_unpinned'] > 0 for n in ns), len(ns)),
                 vuln=wilson(sum(per[n]['vuln'] for n in ns), len(ns)), fully=wilson(sum(per[n]['n_unpinned'] == 0 for n in ns), len(ns)))
out['by_category'] = br
out['frame_by_cat'] = dict(Counter(nbs[n]['category'] for n in nbs)), dict(Counter(nbs[n]['category'] for n in inst))
json.dump(out, open('results.json', 'w'), indent=1, default=str)
print(json.dumps(out, indent=1, default=str))
