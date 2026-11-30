import json, csv, random
from parse_pip import *
rows = [r for r in csv.DictReader(open('corpus_frame.csv')) if r['status'] == '200']
random.seed(1); pilot = random.sample(rows, 80)
n_inst = 0
for r in pilot:
    nb = json.load(open(r['file']))
    cmds = install_commands(nb)
    if cmds: n_inst += 1
    for raw, args in cmds:
        toks, fl = classify_args(args)
        print(repr(raw[:110]), '->', [(t, k) for t, k in toks], fl if fl.get('custom_index') or fl.get('dynamic') else '')
print('pilot notebooks with install', n_inst, 'of', len(pilot))
