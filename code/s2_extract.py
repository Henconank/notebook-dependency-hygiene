"""Step 2: extract requirements from all downloaded notebooks."""
import json, csv
from parse_pip import *
TOOLING = {'pip', 'setuptools', 'wheel'}
frame = [r for r in csv.DictReader(open('corpus_frame.csv')) if r['status'] == '200']
nbrows, reqrows, cmdrows = [], [], []
for idx, r in enumerate(frame):
    nb_id = f'NB{idx:04d}'
    try:
        nb = json.load(open(r['file']))
    except Exception:
        continue
    cmds = install_commands(nb)
    nbrows.append(dict(nb_id=nb_id, category=r['category'], name=r['name'], raw=r['raw'], n_cmds=len(cmds)))
    for ci, (raw, args) in enumerate(cmds):
        toks, fl = classify_args(args)
        malformed = any(k == 'unparseable' for _, k, _ in toks)
        cmdrows.append(dict(nb_id=nb_id, cmd_id=f'{nb_id}-{ci}', raw=raw, args=args, custom_index=fl.get('custom_index', False), malformed=malformed))
        for t, k, issue in toks:
            row = dict(nb_id=nb_id, cmd_id=f'{nb_id}-{ci}', token=t, kind=k, malformed=malformed, custom_index=fl.get('custom_index', False),
                       name='', pin='', spec='', shell_issue=issue, eff_pin='')
            if k == 'pypi':
                name, pin, spec = pin_status(t)
                eff = pin if not issue else ('none' if issue == 'gt_redirect' else 'cmd_fails')
                row.update(name=name, pin=pin, spec=spec or '', eff_pin=eff)
                if name in TOOLING: row['kind'] = 'tooling'
            reqrows.append(row)
for fn, rows in (('notebooks.csv', nbrows), ('requirements.csv', reqrows), ('commands.csv', cmdrows)):
    with open(fn, 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
from collections import Counter
print('notebooks parsed', len(nbrows), '| with install', sum(1 for n in nbrows if n['n_cmds']), '| commands', len(cmdrows), '| tokens', len(reqrows))
print(Counter(r['kind'] for r in reqrows))
print('declared', Counter(r['pin'] for r in reqrows if r['kind'] == 'pypi'))
print('effective', Counter(r['eff_pin'] for r in reqrows if r['kind'] == 'pypi'))
print('shell issues', Counter(r['shell_issue'] for r in reqrows if r['shell_issue']))
print('distinct pypi names', len({r['name'] for r in reqrows if r['kind']=='pypi'}), 'distinct exact pins', len({(r['name'], r['spec']) for r in reqrows if r['pin']=='exact'}))
