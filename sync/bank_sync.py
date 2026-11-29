#!/usr/bin/env python3
"""Marq-It bank sync: new transactions from Teller into the locked app files.

GitHub Actions runs this (see .github/workflows/bank-sync.yml). Everything personal stays locked: it unlocks
project.enc with the app's passcode, adds new posted transactions from Teller, rebuilds the app, and locks app.enc
and project.enc again. This repository is public, so its logs are too: the log shows counts and account codes only,
never amounts, names or numbers.

Environment
  MODE           run (default); dry = everything except publishing; probe = check Teller's sandbox, needs no secrets
  APP_PASSCODE   the app's passcode
  TELLER_CERT    contents of certificate.pem from teller.zip
  TELLER_KEY     contents of private_key.pem from teller.zip
  TELLER_TOKEN_* one per connected bank (the workflow lists the names it passes on)
  GITHUB_OUTPUT  where the workflow reads changed, message and problems
"""
import base64, collections, csv, datetime as dt, gzip, hashlib, io, json, os, re, shutil, ssl, struct, subprocess
import sys, tarfile, tempfile, time
from decimal import Decimal as D, InvalidOperation
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
API = 'https://api.teller.io'
MAGIC = b'MBA1'
PUBLISHED = ('app.enc', 'project.enc', 'index.html', 'sw.js', 'manifest.webmanifest')
SYNC_FIELDS = ['id', 'date', 'acct', 'amt', 'desc', 'rtype', 'rcat', 'extra', 'tid']
SANDBOX_TOKEN = 'test_token_ky6igyqi3qxa4'  # the token in Teller's API docs; sandbox data only
MATCH_DAYS = 5     # a transaction already in the exports may carry a date a few days off (purchase vs posting date)
LATE_DAYS = 3      # unmatched transactions this close to the end of the exports may have posted after the export
OVERLAP_DAYS = 14  # how far back into the exports the first sync looks
RESYNC_DAYS = 10   # later syncs look this far back, since a pending transaction's date can move when it posts
# The ledger's sign, from Mark's side: money out of checking or PayPal, and any card charge, is negative. When an
# account has no overlap with the exports to learn Teller's sign from, use this (set from the sandbox probe).
DEFAULT_SIGN = {'depository': 1, 'credit': 1}


def log(*a):
    print(*a, flush=True)


def output(**kv):
    path = os.environ.get('GITHUB_OUTPUT')
    if not path:
        return
    with open(path, 'a', encoding='utf-8') as fh:
        for k, v in kv.items():
            fh.write(f'{k}={str(v).replace(chr(10), " ")}\n')


def day(s):
    return dt.date.fromisoformat(s[:10])


# ------------------------------------------------------------------ the lock (same as standalone/build_site.py)
def norm(p):
    return re.sub(r'[^a-z0-9]', '', p.lower())


def unlock(blob, passcode):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if blob[:4] != MAGIC:
        raise ValueError('not a locked Marq-It file')
    rounds = struct.unpack('>I', blob[4:8])[0]
    key = hashlib.pbkdf2_hmac('sha256', norm(passcode).encode(), blob[8:24], rounds, 32)
    return AESGCM(key).decrypt(blob[24:36], blob[36:], None)


# ------------------------------------------------------------------ Teller
class TellerError(Exception):
    def __init__(self, status, code):
        super().__init__(f'HTTP {status} {code or ""}'.strip())
        self.status, self.code = status, code


def tls(cert, key, tmp):
    ctx = ssl.create_default_context()
    if cert and key:
        paths = []
        for name, text in (('cert.pem', cert), ('key.pem', key)):
            p = os.path.join(tmp, name)
            with open(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as fh:
                fh.write(text.strip() + '\n')
            paths.append(p)
        ctx.load_cert_chain(*paths)
    return ctx


def get(path, token, ctx, **params):
    url = API + path + ('?' + urlencode(params) if params else '')
    auth = base64.b64encode((token + ':').encode()).decode()
    req = Request(url, headers={'Authorization': 'Basic ' + auth, 'Accept': 'application/json',
                                'User-Agent': 'marq-it-bank-sync'})
    for attempt in range(3):
        try:
            with urlopen(req, context=ctx, timeout=60) as r:
                return json.loads(r.read().decode('utf-8'))
        except HTTPError as e:
            try:
                code = (json.loads(e.read().decode('utf-8', 'replace')).get('error') or {}).get('code')
            except Exception:
                code = None
            if e.code >= 500 and attempt < 2:
                time.sleep(8 * (attempt + 1))
                continue
            raise TellerError(e.code, code)
        except (URLError, TimeoutError, ssl.SSLError, ConnectionError) as e:
            if attempt < 2:
                time.sleep(8 * (attempt + 1))
                continue
            raise TellerError(0, type(e).__name__)


def transactions(acc_id, token, ctx, start):
    out, from_id = [], None
    for _ in range(40):
        params = {'start_date': start.isoformat(), 'count': 250}
        if from_id:
            params['from_id'] = from_id
        page = get(f'/accounts/{acc_id}/transactions', token, ctx, **params)
        out += page
        if len(page) < 250:
            break
        from_id = page[-1]['id']
    seen, uniq = set(), []
    for t in out:
        if t['id'] not in seen:
            seen.add(t['id'])
            uniq.append(t)
    return uniq


def tokens_from_secrets():
    return {k: v.strip() for k, v in sorted(os.environ.items()) if k.startswith('TELLER_TOKEN_') and v and v.strip()}


def explain(name, e):
    bank = name[len('TELLER_TOKEN_'):].replace('_', ' ').title()
    if e.code and e.code.startswith('enrollment.disconnected'):
        return f'{name}: {bank} needs connecting again ({e.code}). Connect it on connect.html and replace this secret.'
    if e.status in (401, 403, 404):
        return f'{name}: Teller turned the request down ({e}). The certificate or this code may be wrong or revoked.'
    return f'{name}: {bank} could not be read this time ({e}). The next sync tries again.'


# ------------------------------------------------------------------ the project
def open_project(passcode, tmp):
    blob = open(os.path.join(REPO, 'project.enc'), 'rb').read()
    raw = unlock(blob, passcode)
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as tar:
        for m in tar.getmembers():
            if m.name.startswith('/') or '..' in m.name.split('/') or not (m.isfile() or m.isdir()):
                raise ValueError('unexpected entry in project.enc')
        try:
            tar.extractall(tmp, filter='data')
        except TypeError:  # Python without extraction filters
            tar.extractall(tmp)
    root = os.path.join(tmp, 'finance')
    app = open(os.path.join(REPO, 'app.enc'), 'rb').read()
    unlock(app, passcode)  # the passcode must open the app too
    secret = {'passcode': passcode, 'salt': app[8:24].hex()}  # keep the salt so unlocked phones keep working
    sp = os.path.join(root, 'standalone', '.secret.json')
    with open(os.open(sp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as fh:
        json.dump(secret, fh)
    return root


def read_csv(path):
    if not os.path.exists(path):
        return []
    with open(path, newline='', encoding='utf-8') as fh:
        return list(csv.DictReader(fh))


def money(s):
    try:
        return D(str(s)).quantize(D('0.01'))
    except (InvalidOperation, TypeError):
        return None


def account_code(a, rules):
    last4 = re.sub(r'\D', '', a.get('last_four') or '')[-4:]
    if last4 and last4 in rules.get('last_four', {}):
        return rules['last_four'][last4]
    inst = ((a.get('institution') or {}).get('name') or '').lower()
    if not last4:
        for k, code in rules.get('institution', {}).items():
            if k in inst:
                return code
    return None


def learn_sign(code, posted, base, exports_end):
    """Teller's sign for this account, from transactions the exports already have."""
    lo = exports_end - dt.timedelta(days=OVERLAP_DAYS)
    rows = [r for r in base if r['acct'] == code and day(r['date']) >= lo]
    same = flip = 0
    for t in posted:
        td, x = day(t['date']), money(t['amount'])
        if not x or td > exports_end + dt.timedelta(days=MATCH_DAYS):
            continue
        near = [money(r['amt']) for r in rows if abs((day(r['date']) - td).days) <= MATCH_DAYS]
        if x in near and -x not in near:
            same += 1
        elif -x in near and x not in near:
            flip += 1
    if same + flip >= 3 and max(same, flip) >= 3 * min(same, flip):
        return (1 if same > flip else -1), f'overlap {same}/{flip}'
    return None, f'overlap {same}/{flip}'


def merge(root, fetched, state, rules):
    """Add Teller's posted transactions that the app does not have yet. Returns the new rows."""
    base = read_csv(os.path.join(root, 'ledger.csv'))
    synced = read_csv(os.path.join(root, 'data', 'synced.csv'))
    exports_end = day(rules.get('exports_end') or max(r['date'] for r in base))
    seen = state.setdefault('seen', {})
    claimed = set(seen.values())
    next_id = max(int(r['id']) for r in base + synced) + 1
    new, counts = [], collections.Counter()
    for acc in fetched:
        code, sign = acc['code'], acc['sign']
        todo = [t for t in acc['posted'] if t['id'] not in seen]
        # first, transactions the exports already have
        lo = exports_end - dt.timedelta(days=OVERLAP_DAYS)
        rows = [r for r in base if r['acct'] == code and day(r['date']) >= lo and int(r['id']) not in claimed]
        pairs = []
        for t in todo:
            td, x = day(t['date']), money(t['amount'])
            if x is None or td > exports_end + dt.timedelta(days=MATCH_DAYS):
                continue
            for r in rows:
                gap = abs((day(r['date']) - td).days)
                if gap <= MATCH_DAYS and money(r['amt']) == sign * x:
                    pairs.append((gap, t['id'], int(r['id'])))
        for gap, tid, rid in sorted(pairs):
            if tid not in seen and rid not in claimed:
                seen[tid] = rid
                claimed.add(rid)
                counts[code + ' matched'] += 1
        # then the new ones
        for t in todo:
            if t['id'] in seen:
                continue
            td, x = day(t['date']), money(t['amount'])
            if x is None:
                counts[code + ' skipped'] += 1
                continue
            if td < exports_end - dt.timedelta(days=LATE_DAYS):
                counts[code + ' older than the exports'] += 1  # most likely in the exports under another amount
                continue
            det = t.get('details') or {}
            new.append({'id': None, 'date': td.isoformat(), 'acct': code, 'amt': f'{sign * x:.2f}',
                        'desc': re.sub(r'\s+', ' ', t.get('description') or '').strip(),
                        'rtype': t.get('type') or '', 'rcat': det.get('category') or '', 'extra': 'teller',
                        'tid': t['id']})
            counts[code + ' new'] += 1
    new.sort(key=lambda r: (r['date'], r['acct'], D(r['amt']), r['tid']))
    for r in new:
        r['id'] = str(next_id)
        seen[r['tid']] = next_id
        next_id += 1
    if new:
        with open(os.path.join(root, 'data', 'synced.csv'), 'w', newline='', encoding='utf-8') as fh:
            w = csv.DictWriter(fh, fieldnames=SYNC_FIELDS)
            w.writeheader()
            for r in synced + new:
                w.writerow({k: r.get(k, '') for k in SYNC_FIELDS})
    return new, counts


def failing_frame(text):
    """Where a step failed, without its message (which may quote personal data)."""
    frames = re.findall(r'File "([^"]+)", line (\d+)', text or '')
    kind = re.findall(r'^(\w+(?:Error|Exception|Failed)\b)', text or '', re.M)
    where = f'{os.path.basename(frames[-1][0])}:{frames[-1][1]}' if frames else 'unknown place'
    return f'{kind[-1] if kind else "error"} at {where}'


def rebuild(root):
    sys.path.insert(0, os.path.join(root, 'scripts'))
    import rebuild as rb
    try:
        rb.main(quiet=True)
    except rb.StepFailed as e:
        raise SystemExit(f'Rebuild failed at the {e.step} step: {failing_frame(e.output)}')
    p = subprocess.run([sys.executable, '-I', 'standalone/build_site.py', '--no-icons'], cwd=root,
                       capture_output=True, text=True)
    if p.returncode:
        raise SystemExit(f'Building the site failed: {failing_frame(p.stdout + p.stderr)}')
    site = os.path.join(root, 'standalone', 'site')
    for name in PUBLISHED:
        shutil.copyfile(os.path.join(site, name), os.path.join(REPO, name))


# ------------------------------------------------------------------ modes
def probe():
    """Check Teller's sandbox: how its accounts and amounts look. Sandbox data is made up, so it can be printed.
    Teller does not answer without the certificate, so this needs TELLER_CERT and TELLER_KEY."""
    tmp = tempfile.mkdtemp()
    ctx = tls(os.environ.get('TELLER_CERT'), os.environ.get('TELLER_KEY'), tmp)
    log('certificate:', 'yes' if os.environ.get('TELLER_CERT') and os.environ.get('TELLER_KEY') else 'no')
    toks = {k: v for k, v in tokens_from_secrets().items() if v.startswith('test_')} or {'docs': SANDBOX_TOKEN}
    lines = []
    for name, tok in toks.items():
        log(f'{name}: asking Teller for accounts')
        try:
            accs = get('/accounts', tok, ctx)
        except TellerError as e:
            log(f'{name}: {e}')
            continue
        lines.append(f'{name}: {len(accs)} accounts')
        for a in accs:
            start = dt.date.today() - dt.timedelta(days=60)
            tx = transactions(a['id'], tok, ctx, start)
            by = collections.Counter()
            for t in tx:
                x = money(t['amount']) or D(0)
                by[(t.get('status'), t.get('type'), 'neg' if x < 0 else 'pos')] += 1
            bal = get(f"/accounts/{a['id']}/balances", tok, ctx)
            lines.append(f"  {a.get('institution', {}).get('name')} | {a.get('type')}/{a.get('subtype')} | "
                         f"last4={a.get('last_four')} | {len(tx)} tx | ledger={bal.get('ledger')} available={bal.get('available')}")
            for (st, ty, sg), n in sorted(by.items(), key=lambda kv: -kv[1])[:8]:
                lines.append(f'    {st} {ty} {sg}: {n}')
            for t in tx[:4]:
                lines.append(f"    e.g. {t.get('date')} {t.get('amount')} {t.get('type')} {t.get('status')} "
                             f"{(t.get('description') or '')[:40]!r} cat={(t.get('details') or {}).get('category')}")
    for ln in lines:
        log(ln)
    output(changed='false', message='', problems='')


def main():
    mode = (os.environ.get('MODE') or 'run').strip().lower()
    if mode == 'probe':
        return probe()
    toks = tokens_from_secrets()
    if not toks:
        log('No banks connected yet: add a TELLER_TOKEN_<BANK> secret for each bank on connect.html. Nothing to do.')
        return output(changed='false', message='', problems='')
    missing = [k for k in ('APP_PASSCODE', 'TELLER_CERT', 'TELLER_KEY') if not (os.environ.get(k) or '').strip()]
    if missing:
        raise SystemExit('Missing secrets: ' + ', '.join(missing))
    problems = []
    with tempfile.TemporaryDirectory() as tmp:
        try:
            root = open_project(os.environ['APP_PASSCODE'].strip(), tmp)
        except Exception as e:
            raise SystemExit(f'Could not open project.enc with APP_PASSCODE ({type(e).__name__}). Check the secret.')
        rules = json.load(open(os.path.join(root, 'data', 'accounts.json'), encoding='utf-8'))
        state_path = os.path.join(root, 'data', 'teller_state.json')
        state = json.load(open(state_path, encoding='utf-8'))
        before = json.dumps({k: state.get(k) for k in ('seen', 'accounts')}, sort_keys=True)
        base = read_csv(os.path.join(root, 'ledger.csv'))
        exports_end = day(rules.get('exports_end') or max(r['date'] for r in base))
        ctx = tls(os.environ['TELLER_CERT'], os.environ['TELLER_KEY'], tmp)
        last = state.get('last_run')
        start = exports_end - dt.timedelta(days=OVERLAP_DAYS)
        if last:
            start = max(start, day(last) - dt.timedelta(days=RESYNC_DAYS))
        pulled, unmapped = [], []
        for name, tok in toks.items():
            try:
                accs = get('/accounts', tok, ctx)
            except TellerError as e:
                problems.append(explain(name, e))
                continue
            for a in accs:
                if a.get('status') == 'closed':
                    continue
                code = account_code(a, rules)
                inst = (a.get('institution') or {}).get('name') or ''
                if not code:
                    unmapped.append({'secret': name, 'institution': inst, 'type': a.get('type'), 'subtype': a.get('subtype'),
                                     'name': a.get('name'), 'last_four': a.get('last_four')})
                    continue
                try:
                    tx = transactions(a['id'], tok, ctx, start)
                    bal = get(f"/accounts/{a['id']}/balances", tok, ctx)
                except TellerError as e:
                    problems.append(explain(name, e))
                    continue
                posted = [t for t in tx if t.get('status') == 'posted']
                state.setdefault('balances', {})[code] = {
                    'ledger': bal.get('ledger'), 'available': bal.get('available'),
                    'at': dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%MZ')}
                pulled.append({'tid': a['id'], 'type': a.get('type'), 'code': code, 'inst': inst, 'posted': posted,
                               'pending': len(tx) - len(posted)})
        # Teller's sign for each account: learned from the transactions it shares with the exports. An account with
        # too little overlap takes the sign the same kind of account showed, else the default.
        known = state.setdefault('accounts', {})
        votes = collections.defaultdict(set)
        for p in pulled:
            k = known.get(p['tid'])
            if k and k.get('code') == p['code'] and k.get('sign') in (1, -1) and 'default' not in k.get('how', ''):
                p['sign'], p['how'] = k['sign'], k['how']
            else:
                p['sign'], p['how'] = learn_sign(p['code'], p['posted'], base, exports_end)
            if p['sign']:
                votes[p['type']].add(p['sign'])
        for p in pulled:
            if p['sign'] is None:
                v = votes.get(p['type']) or set()
                if len(v) == 1:
                    p['sign'], p['how'] = next(iter(v)), p['how'] + f", same as the other {p['type']} accounts"
                else:
                    p['sign'], p['how'] = DEFAULT_SIGN.get(p['type'], 1), p['how'] + ', default'
            known[p['tid']] = {'code': p['code'], 'sign': p['sign'], 'how': p['how'], 'institution': p['inst']}
            log(f"{p['code']}: {len(p['posted'])} posted, {p['pending']} pending from Teller (sign: {p['how']})")
        fetched = pulled
        if unmapped:  # the details stay in the locked project (data/teller_state.json)
            log(f'{len(unmapped)} account(s) not matched to an app account: ' +
                ', '.join(sorted({str(u['subtype']) for u in unmapped})))
        state['unmapped'] = unmapped
        new, counts = merge(root, fetched, state, rules)
        for k in sorted(counts):
            log(f'  {k}: {counts[k]}')
        changed = bool(new) or json.dumps({k: state.get(k) for k in ('seen', 'accounts')}, sort_keys=True) != before
        state['last_run'] = dt.date.today().isoformat()
        with open(state_path, 'w', encoding='utf-8') as fh:
            json.dump(state, fh, indent=1, sort_keys=True)
        if changed and fetched:
            rebuild(root)
            msg = f'Bank sync: {len(new)} new transaction{"" if len(new) == 1 else "s"}'
            log(msg + (' (dry run, not published)' if mode == 'dry' else ''))
            output(changed='true' if mode != 'dry' else 'false', message=msg, problems=' | '.join(problems))
        else:
            log('Nothing new.')
            output(changed='false', message='', problems=' | '.join(problems))
    for p in problems:
        log('Problem: ' + p)


if __name__ == '__main__':
    main()
