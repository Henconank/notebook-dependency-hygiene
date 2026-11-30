"""Extract pip install commands from notebook code cells and classify requirements."""
import json, re, shlex
from packaging.requirements import Requirement, InvalidRequirement
from packaging.utils import canonicalize_name

PIP_RE = re.compile(r'(?:^|[\s;&|(])(?:(?:python3?|\{sys\.executable\}|\$PYTHON|py)\s+-m\s+)?(?:uv\s+)?pip3?\s+install\b(.*)$')
ARG_FLAGS = {'-i', '--index-url', '--extra-index-url', '-f', '--find-links', '-c', '--constraint', '-r', '--requirement',
             '-t', '--target', '--progress-bar', '--upgrade-strategy', '--root-user-action', '--prefix', '--root',
             '--platform', '--python-version', '--implementation', '--abi', '--only-binary', '--no-binary', '--src',
             '--trusted-host', '--cache-dir', '--log', '--timeout', '--retries', '--config-settings', '-C', '--global-option',
             '--install-option', '--report', '--python'}

def cell_lines(nb):
    cells = nb.get('cells')
    if cells is None:  # nbformat 3
        cells = [c for ws in nb.get('worksheets', []) for c in ws.get('cells', [])]
    for c in cells:
        if c.get('cell_type') != 'code': continue
        src = c.get('source', c.get('input', ''))
        src = ''.join(src) if isinstance(src, list) else src
        shell_cell = bool(re.match(r'\s*%%(bash|sh|shell|capture\s*\n\s*%%bash)', src))
        # join backslash continuations
        src = re.sub(r'\\\s*\n', ' ', src)
        for ln in src.split('\n'):
            yield ln, shell_cell

def install_commands(nb):
    cmds = []
    for ln, shell_cell in cell_lines(nb):
        s = ln.strip()
        if not s or s.startswith('#'): continue
        if not (s.startswith('!') or s.startswith('%') or shell_cell): continue
        s = s.lstrip('!%').strip()
        # strip trailing inline comment (shell style)
        s = re.sub(r'\s+#.*$', '', s)
        for part in re.split(r'&&|\|\||;', s):
            m = PIP_RE.search(' ' + part.strip())
            if m: cmds.append((ln.strip(), m.group(1).strip()))
    return cmds

def classify_args(argstr):
    """Return list of (token, kind, shell_issue) and command-level flags.
    shell_issue: '' | 'gt_redirect' (unquoted '>' spec: shell redirects, constraint ignored) | 'lt_redirect' (unquoted '<': command fails)."""
    out, flags = [], {'custom_index': False}
    argstr = re.sub(r'\s*\|.*$', '', argstr)
    if re.search(r'\{[^}]*\}|\$\w+|\$\{', argstr):
        flags['dynamic'] = True
    try:
        raw_toks = shlex.split(argstr, posix=False)
    except ValueError:
        raw_toks = argstr.split()
    toks = []
    skip_next = False
    for rt in raw_toks:
        if skip_next:
            skip_next = False; continue
        if rt == '\\':
            continue
        quoted = rt[:1] in ('"', "'")
        t = rt.strip('"\'') if quoted else rt
        if not quoted and re.fullmatch(r'\d?>>?|&>|\d?<', t):
            skip_next = True; continue          # redirection operator + target
        if not quoted and re.match(r'^(\d?>>?|&>|\d>&\d)', t):
            continue                             # redirection glued to target, e.g. >/dev/null, 2>&1
        issue = ''
        if not quoted and re.match(r'^[A-Za-z0-9][\w.\-\[\],]*\s*[<>]', t):
            issue = 'gt_redirect' if re.match(r'^[^<>]*>', t) else 'lt_redirect'
        toks.append((t, issue))
    i = 0
    while i < len(toks):
        t, issue = toks[i]
        nxt = toks[i + 1][0] if i + 1 < len(toks) else ''
        if t in ('-r', '--requirement') or re.fullmatch(r'-[a-zA-Z]*r', t):
            out.append((nxt, 'reqfile', '')); i += 2; continue
        if t in ('-e', '--editable') or re.fullmatch(r'-[a-zA-Z]*e', t):
            out.append((nxt, 'local_or_vcs', '')); i += 2; continue
        if t in ('-i', '--index-url', '--extra-index-url', '-f', '--find-links'):
            flags['custom_index'] = True; i += 2; continue
        if t.split('=')[0] in ARG_FLAGS:
            if t.split('=')[0] in ('-i', '--index-url', '--extra-index-url', '-f', '--find-links'): flags['custom_index'] = True
            i += 1 if '=' in t else 2; continue
        if t.startswith('-'):
            i += 1; continue
        out.append((t, kind_of(t), issue)); i += 1
    return out, flags

def kind_of(t):
    if re.search(r'\{[^}]*\}|\$\w+', t): return 'dynamic'
    if re.match(r'^(git\+|hg\+|svn\+|bzr\+)', t) or ' @ ' in t or re.match(r'^[\w.\-\[\],]+\s*@\s*(git\+|https?:)', t):
        return 'vcs_or_url'
    if re.match(r'^https?://', t) or t.endswith(('.whl', '.tar.gz', '.zip')): return 'vcs_or_url'
    if t in ('.', '..') or t.startswith(('./', '../', '/', '~')) or ('/' in t and not re.match(r'^[A-Za-z0-9]', t)):
        return 'local_or_vcs'
    if '/' in t: return 'local_or_vcs'
    try:
        Requirement(t); return 'pypi'
    except InvalidRequirement:
        return 'unparseable'

def pin_status(t):
    r = Requirement(t)
    specs = list(r.specifier)
    if not specs: return canonicalize_name(r.name), 'none', None
    if len(specs) == 1 and specs[0].operator in ('==', '===') and '*' not in specs[0].version:
        return canonicalize_name(r.name), 'exact', specs[0].version
    return canonicalize_name(r.name), 'range', str(r.specifier)
