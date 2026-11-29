#!/usr/bin/env python3
"""Marq-It bank sync: new transactions from Plaid into the locked app files.

GitHub Actions runs this (.github/workflows/bank-sync.yml and connect-bank.yml). Everything personal stays locked
with the app's passcode: project.enc (the pipeline and the bank exports), state.enc (Plaid connections and every
transaction the sync has added) and link.enc (the Plaid sign-in link for connect.html). This repository is public,
so its logs are too: the log shows counts and account codes only, never amounts, names or numbers.

MODE
  sync     (default) pull new transactions from every connected bank, rebuild the app, publish
  dry      the same without publishing
  connect  make a Plaid sign-in link, hand it to connect.html, wait for Mark to finish, save the new bank, sync
  fix      the same for a bank that needs signing in again (FIX names the bank)
  check    check the Plaid keys work; changes nothing

Environment: APP_PASSCODE, PLAID_CLIENT_ID, PLAID_SECRET, PLAID_ENV (production unless set to sandbox), FIX,
PUBLISH=1 to commit and push, GITHUB_TOKEN and GITHUB_REPOSITORY to ask Pages to rebuild, GITHUB_OUTPUT.
"""
import collections, csv, datetime as dt, gzip, hashlib, io, json, os, re, secrets, shutil, ssl, struct
import subprocess, sys, tarfile, tempfile, time
from decimal import Decimal as D, InvalidOperation
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SITE = 'https://novoama.github.io/Marq-It-Budget/'
PLAID_HOSTS = {'production': 'https://production.plaid.com', 'sandbox': 'https://sandbox.plaid.com'}
MAGIC = b'MBA1'
ROUNDS = 600_000
APP_FILES = ('app.enc', 'index.html', 'sw.js', 'manifest.webmanifest')
SYNC_FIELDS = ['id', 'date', 'acct', 'amt', 'desc', 'rtype', 'rcat', 'extra', 'tid']
MATCH_DAYS = 5     # a transaction already in the exports may carry a date a few days off (purchase vs posting date)
LATE_DAYS = 3      # unmatched transactions this close to the end of the exports may have posted after the export
OVERLAP_DAYS = 14  # how far back into the exports the overlap check looks
LINK_MINUTES = 30  # how long a Plaid sign-in link stays open
FIX_CODES = ('ITEM_LOGIN_REQUIRED', 'PENDING_EXPIRATION', 'PENDING_DISCONNECT', 'ACCESS_NOT_GRANTED', 'NO_ACCOUNTS',
             'OAUTH_CONSENT_EXPIRED', 'OAUTH_INVALID_TOKEN')
# The ledger's sign, from Mark's side: money out of checking or PayPal, and any card charge, is negative. Plaid's
# amounts are positive when money leaves an account, so the default flips them. Each account still checks this
# against the transactions it shares with the exports.
DEFAULT_SIGN = -1


def log(*a):
    print(*a, flush=True)


def output(**kv):
    path = os.environ.get('GITHUB_OUTPUT')
    if path:
        with open(path, 'a', encoding='utf-8') as fh:
            for k, v in kv.items():
                fh.write(f'{k}={str(v).replace(chr(10), " ")}\n')


def now():
    return dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def day(s):
    return dt.date.fromisoformat(str(s)[:10])


def money(s):
    try:
        return D(str(s)).quantize(D('0.01'))
    except (InvalidOperation, TypeError, ValueError):
        return None


# ------------------------------------------------------------------ the lock (same as standalone/build_site.py)
def norm(p):
    return re.sub(r'[^a-z0-9]', '', (p or '').lower())


class Lock:
    """AES-256-GCM with a key from PBKDF2-SHA256 over the passcode; file: MBA1, rounds, salt, nonce, sealed data."""

    def __init__(self, passcode, salt):
        self.passcode, self.salt, self._keys = passcode, salt, {}

    def key(self, salt, rounds):
        if (salt, rounds) not in self._keys:
            self._keys[(salt, rounds)] = hashlib.pbkdf2_hmac('sha256', norm(self.passcode).encode(), salt, rounds, 32)
        return self._keys[(salt, rounds)]

    def open(self, blob):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        if blob[:4] != MAGIC:
            raise ValueError('not a locked Marq-It file')
        rounds = struct.unpack('>I', blob[4:8])[0]
        return AESGCM(self.key(blob[8:24], rounds)).decrypt(blob[24:36], blob[36:], None)

    def seal(self, data):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        iv = secrets.token_bytes(12)
        return MAGIC + struct.pack('>I', ROUNDS) + self.salt + iv + AESGCM(self.key(self.salt, ROUNDS)).encrypt(iv, data, None)


# ------------------------------------------------------------------ Plaid
class PlaidError(Exception):
    def __init__(self, status, code, kind=None):
        super().__init__(f'{code or "HTTP " + str(status)}')
        self.status, self.code, self.kind = status, code, kind


def plaid(path, body=None):
    env = (os.environ.get('PLAID_ENV') or 'production').strip().lower()
    base = os.environ.get('PLAID_BASE') or PLAID_HOSTS.get(env, PLAID_HOSTS['production'])
    req = Request(base + path, data=json.dumps(body or {}).encode(), method='POST', headers={
        'Content-Type': 'application/json', 'Plaid-Version': '2020-09-14', 'User-Agent': 'marq-it-bank-sync',
        'PLAID-CLIENT-ID': os.environ.get('PLAID_CLIENT_ID', '').strip(),
        'PLAID-SECRET': os.environ.get('PLAID_SECRET', '').strip()})
    for attempt in range(3):
        try:
            with urlopen(req, timeout=60) as r:
                return json.loads(r.read().decode('utf-8'))
        except HTTPError as e:
            try:
                err = json.loads(e.read().decode('utf-8', 'replace'))
            except Exception:
                err = {}
            if (e.code >= 500 or err.get('error_type') == 'RATE_LIMIT_EXCEEDED') and attempt < 2:
                time.sleep(10 * (attempt + 1))
                continue
            raise PlaidError(e.code, err.get('error_code'), err.get('error_type'))
        except (URLError, TimeoutError, ssl.SSLError, ConnectionError) as e:
            if attempt < 2:
                time.sleep(10 * (attempt + 1))
                continue
            raise PlaidError(0, type(e).__name__)


def sync_item(item):
    """Every change since the item's cursor: (added, modified, removed, accounts, next cursor, update status)."""
    for _ in range(4):
        cur, added, modified, removed, accounts, status = item.get('cursor') or '', [], [], [], [], None
        try:
            for _ in range(200):
                r = plaid('/transactions/sync', {'access_token': item['access_token'], 'cursor': cur, 'count': 500,
                                                 'options': {'include_original_description': True}})
                added += r.get('added') or []
                modified += r.get('modified') or []
                removed += r.get('removed') or []
                accounts = r.get('accounts') or accounts
                status = r.get('transactions_update_status') or status
                cur = r.get('next_cursor') or cur
                if not r.get('has_more'):
                    break
            return added, modified, removed, accounts, cur, status
        except PlaidError as e:
            if e.code == 'TRANSACTIONS_SYNC_MUTATION_DURING_PAGINATION':
                time.sleep(3)
                continue  # start again from the saved cursor, as Plaid asks
            raise
    raise PlaidError(0, 'TRANSACTIONS_SYNC_MUTATION_DURING_PAGINATION')


def as_row_source(t, acct_type):
    """A Plaid transaction in the shape the merge uses. Cards use the purchase date, like the exports do."""
    date = (t.get('authorized_date') if acct_type == 'credit' else None) or t.get('date')
    pfc = t.get('personal_finance_category') or {}
    return {'id': t['transaction_id'], 'date': date, 'amount': t.get('amount'), 'account': t.get('account_id'),
            'description': t.get('original_description') or t.get('name') or t.get('merchant_name') or '',
            'type': t.get('payment_channel') or '', 'category': pfc.get('primary') or ''}


# ------------------------------------------------------------------ the project and its state
def read_csv(path):
    if not os.path.exists(path):
        return []
    with open(path, newline='', encoding='utf-8') as fh:
        return list(csv.DictReader(fh))


def write_csv(path, rows):
    with open(path, 'w', newline='', encoding='utf-8') as fh:
        w = csv.DictWriter(fh, fieldnames=SYNC_FIELDS)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, '') for k in SYNC_FIELDS})


def empty_state():
    return {'items': {}, 'seen': {}, 'balances': {}, 'unmapped': [], 'pending_links': [], 'last_run': None}


def open_all(passcode, tmp):
    """Unlock project.enc into tmp/finance and lay state.enc over it. Returns (root, lock, state)."""
    app = open(os.path.join(REPO, 'app.enc'), 'rb').read()
    lock = Lock(passcode, app[8:24])  # the app's salt, so phones that already unlocked keep working
    lock.open(app)  # the passcode must open the app
    raw = lock.open(open(os.path.join(REPO, 'project.enc'), 'rb').read())
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as tar:
        for m in tar.getmembers():
            if m.name.startswith('/') or '..' in m.name.split('/') or not (m.isfile() or m.isdir()):
                raise ValueError('unexpected entry in project.enc')
        try:
            tar.extractall(tmp, filter='data')
        except TypeError:  # Python without extraction filters
            tar.extractall(tmp)
    root = os.path.join(tmp, 'finance')
    sp = os.path.join(root, 'standalone', '.secret.json')
    with open(os.open(sp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as fh:
        json.dump({'passcode': passcode, 'salt': lock.salt.hex()}, fh)
    state = empty_state()
    sp = os.path.join(REPO, 'state.enc')
    if os.path.exists(sp):
        saved = json.loads(gzip.decompress(lock.open(open(sp, 'rb').read())))
        state.update(saved['state'])
        with open(os.path.join(root, 'data', 'synced.csv'), 'w', encoding='utf-8', newline='') as fh:
            fh.write(saved['synced'])
    return root, lock, state


def save_state(root, lock, state):
    synced = open(os.path.join(root, 'data', 'synced.csv'), encoding='utf-8').read()
    blob = gzip.compress(json.dumps({'v': 1, 'state': state, 'synced': synced}, separators=(',', ':')).encode(), 9, mtime=0)
    open(os.path.join(REPO, 'state.enc'), 'wb').write(lock.seal(blob))


def read_link(lock):
    p = os.path.join(REPO, 'link.enc')
    return json.loads(gzip.decompress(lock.open(open(p, 'rb').read()))) if os.path.exists(p) else {'v': 1}


def write_link(lock, info):
    info = dict(info, updated=now())
    open(os.path.join(REPO, 'link.enc'), 'wb').write(lock.seal(gzip.compress(json.dumps(info).encode(), 9, mtime=0)))


def account_code(a, rules, institution):
    last4 = re.sub(r'\D', '', a.get('mask') or '')[-4:]
    if last4 and last4 in rules.get('last_four', {}):
        return rules['last_four'][last4]
    if not last4:
        for k, code in rules.get('institution', {}).items():
            if k in (institution or '').lower():
                return code
    return None


def learn_sign(code, posted, base, exports_end):
    """Plaid's sign for this account, from transactions the exports already have."""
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
    """Add posted transactions the app does not have yet. fetched: [{code, sign, posted: [row sources]}]."""
    base = read_csv(os.path.join(root, 'ledger.csv'))
    synced = read_csv(os.path.join(root, 'data', 'synced.csv'))
    exports_end = day(rules.get('exports_end') or max(r['date'] for r in base))
    seen = state.setdefault('seen', {})
    claimed = set(seen.values())
    next_id = max(int(r['id']) for r in base + synced) + 1
    new, counts = [], collections.Counter()
    lo = exports_end - dt.timedelta(days=OVERLAP_DAYS)
    for acc in fetched:
        code, sign = acc['code'], acc['sign']
        todo = [t for t in acc['posted'] if t['id'] not in seen]
        # first, transactions the exports already have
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
                counts[code + ' already in the exports'] += 1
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
            new.append({'id': None, 'date': td.isoformat(), 'acct': code, 'amt': f'{sign * x:.2f}',
                        'desc': re.sub(r'\s+', ' ', t.get('description') or '').strip(), 'rtype': t.get('type') or '',
                        'rcat': t.get('category') or '', 'extra': 'plaid', 'tid': t['id']})
            counts[code + ' new'] += 1
    new.sort(key=lambda r: (r['date'], r['acct'], D(r['amt']), r['tid']))
    for r in new:
        r['id'] = str(next_id)
        seen[r['tid']] = next_id
        next_id += 1
    if new:
        write_csv(os.path.join(root, 'data', 'synced.csv'), synced + new)
    return new, counts


def apply_changes(root, state, modified, removed, signs):
    """Posted transactions the sync added before and Plaid has since changed or taken back."""
    path = os.path.join(root, 'data', 'synced.csv')
    rows = read_csv(path)
    by_tid = {r['tid']: r for r in rows if r.get('extra') == 'plaid'}
    changed = 0
    for t in modified:
        r, sign, x = by_tid.get(t['id']), signs.get(t.get('account')), money(t['amount'])
        if r and sign and x is not None:
            amt, date = f'{sign * x:.2f}', day(t['date']).isoformat()
            if (r['amt'], r['date']) != (amt, date):
                r['amt'], r['date'] = amt, date
                changed += 1
    gone = {x for x in removed if x in by_tid}
    if gone:
        rows = [r for r in rows if r.get('tid') not in gone]
        for x in gone:
            state['seen'].pop(x, None)
    if changed or gone:
        write_csv(path, rows)
    return changed, len(gone)


def failing_frame(text):
    """Where a step failed, without its message (which may quote personal data)."""
    frames = re.findall(r'File "([^"]+)", line (\d+)', text or '')
    kind = re.findall(r'^(\w+(?:Error|Exception|Failed)\b)', text or '', re.M)
    where = f'{os.path.basename(frames[-1][0])}:{frames[-1][1]}' if frames else 'unknown place'
    return f'{kind[-1] if kind else "error"} at {where}'


def rebuild(root):
    import importlib.util
    path = os.path.join(root, 'scripts', 'rebuild.py')
    spec = importlib.util.spec_from_file_location(f'rebuild_{abs(hash(root))}', path)  # this project's copy, fresh
    rb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rb)
    try:
        rb.main(quiet=True)
    except rb.StepFailed as e:
        raise SystemExit(f'Rebuild failed at the {e.step} step: {failing_frame(e.output)}')
    p = subprocess.run([sys.executable, '-I', 'standalone/build_site.py', '--no-icons'], cwd=root,
                       capture_output=True, text=True)
    if p.returncode:
        raise SystemExit(f'Building the site failed: {failing_frame(p.stdout + p.stderr)}')
    site = os.path.join(root, 'standalone', 'site')
    for name in APP_FILES:
        shutil.copyfile(os.path.join(site, name), os.path.join(REPO, name))


# ------------------------------------------------------------------ publishing
def git(*args, check=True):
    return subprocess.run(['git', *args], cwd=REPO, check=check, capture_output=True, text=True)


def publish(paths, message):
    """Commit and push these files, then ask Pages to rebuild. Only with PUBLISH=1 (the workflow sets it)."""
    if os.environ.get('PUBLISH') != '1':
        log('(not published: ' + message + ')')
        return False
    git('config', 'user.name', 'Marq-It bank sync')
    git('config', 'user.email', '41898282+github-actions[bot]@users.noreply.github.com')
    git('add', '--', *[p for p in paths if os.path.exists(os.path.join(REPO, p))])
    if git('diff', '--cached', '--quiet', check=False).returncode == 0:
        return False
    git('commit', '-q', '-m', message)
    for attempt in range(3):
        if git('push', '-q', check=False).returncode == 0:
            break
        git('pull', '--rebase', '-q', check=False)
    else:
        raise SystemExit('Could not push to GitHub.')
    tok, repo = os.environ.get('GITHUB_TOKEN'), os.environ.get('GITHUB_REPOSITORY')
    if tok and repo:
        try:
            urlopen(Request(f'https://api.github.com/repos/{repo}/pages/builds', data=b'', method='POST', headers={
                'Authorization': 'Bearer ' + tok, 'Accept': 'application/vnd.github+json'}), timeout=20).close()
        except Exception:
            pass  # Pages also picks the push up on its own
    return True


# ------------------------------------------------------------------ connecting banks
def bank_list(state):
    out = [{'name': it.get('institution') or 'Bank', 'accounts': sum(1 for a in (it.get('accounts') or {}).values() if a.get('code')),
            'ok': it.get('status', 'ok') == 'ok'} for it in state.get('items', {}).values()]
    return sorted(out, key=lambda b: b['name'])


def find_item(state, name):
    want = norm(name)
    hits = [(k, it) for k, it in state.get('items', {}).items() if want and want in norm(it.get('institution'))]
    return hits[0] if len(hits) == 1 else (None, None)


def finish_link(state, link, sessions):
    """Save the banks from a finished Plaid session. Returns their names, or None while nothing has finished."""
    for s in sessions:
        if not s.get('finished_at'):
            continue
        results = ((s.get('results') or {}).get('item_add_results') or [])
        if link['kind'] == 'fix':
            if s.get('on_success') or results:
                return [link.get('bank') or 'Bank']
            continue
        names = []
        for res in results:
            tok = plaid('/item/public_token/exchange', {'public_token': res['public_token']})
            inst = res.get('institution') or {}
            for k, it in list(state['items'].items()):  # the same bank connected again replaces the old connection
                if inst.get('institution_id') and it.get('institution_id') == inst.get('institution_id'):
                    try:
                        plaid('/item/remove', {'access_token': it['access_token']})
                    except PlaidError:
                        pass
                    del state['items'][k]
            state['items'][tok['item_id']] = {'access_token': tok['access_token'], 'institution': inst.get('name'),
                                              'institution_id': inst.get('institution_id'), 'cursor': '',
                                              'accounts': {}, 'status': 'ok', 'added': now()}
            names.append(inst.get('name') or 'Bank')
        if names:
            return names
    return None


def run_link(kind, fix_name, root, lock, state):
    body = {'client_name': 'Marq-It', 'language': 'en', 'country_codes': ['US'],
            'user': {'client_user_id': 'marq-it-owner'},
            'hosted_link': {'url_lifetime_seconds': LINK_MINUTES * 60, 'completion_redirect_uri': SITE + 'connect.html?done=1'}}
    bank = None
    if kind == 'fix':
        key, item = find_item(state, fix_name)
        if not item:
            raise SystemExit('Fix which bank? Type part of its name as connect.html lists it: '
                             + (', '.join(b['name'] for b in bank_list(state)) or 'no banks are connected yet'))
        body['access_token'], bank = item['access_token'], item.get('institution')
    else:
        body['products'] = ['transactions']
        body['transactions'] = {'days_requested': 90}
    tok = plaid('/link/token/create', body)
    link = {'v': 1, 'kind': kind, 'bank': bank, 'url': tok['hosted_link_url'], 'created': now(),
            'expires': tok.get('expiration'), 'status': 'waiting', 'run': os.environ.get('GITHUB_RUN_ID'),
            'banks': bank_list(state)}
    # Kept in the locked state too: if this run stops after Mark finishes, the next sync still collects the bank.
    state.setdefault('pending_links', []).append({'token': tok['link_token'], 'kind': kind, 'bank': bank, 'at': now()})
    save_state(root, lock, state)
    write_link(lock, link)
    publish(['link.enc', 'state.enc'], 'Bank sign-in link is ready' if kind == 'connect' else 'Sign-in link to fix a bank')
    log(f'The link is on connect.html for {LINK_MINUTES} minutes.')
    deadline = time.time() + LINK_MINUTES * 60 + 60
    names = None
    while time.time() < deadline:
        time.sleep(float(os.environ.get('LINK_POLL_SECONDS') or 10))
        try:
            got = plaid('/link/token/get', {'link_token': tok['link_token']})
        except PlaidError as e:
            log('Waiting: ' + str(e))
            continue
        names = finish_link(state, {'kind': kind, 'bank': bank}, got.get('link_sessions') or [])
        if names:
            break
    state['pending_links'] = [p for p in state.get('pending_links', []) if p['token'] != tok['link_token']]
    if not names:
        write_link(lock, dict(link, url=None, status='expired', banks=bank_list(state)))
        save_state(root, lock, state)
        publish(['link.enc', 'state.enc'], 'Bank sign-in link closed')
        log('The link closed before a bank was connected.')
        return []
    if kind == 'fix':
        find_item(state, fix_name)[1]['status'] = 'ok'
    log(f'{len(names)} bank(s) {"connected" if kind == "connect" else "fixed"}.')
    write_link(lock, dict(link, url=None, status='syncing', done=names, banks=bank_list(state)))
    save_state(root, lock, state)
    publish(['link.enc', 'state.enc'], 'Bank connected' if kind == 'connect' else 'Bank fixed')
    return names


def collect_pending(state):
    """Banks Mark finished connecting in a run that then stopped (Plaid keeps the result for six hours)."""
    keep, got = [], []
    for p in state.get('pending_links', []):
        at = dt.datetime.strptime(p['at'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.timezone.utc)
        age = dt.datetime.now(dt.timezone.utc) - at
        if age > dt.timedelta(hours=6):
            continue
        try:
            sessions = plaid('/link/token/get', {'link_token': p['token']}).get('link_sessions') or []
            names = finish_link(state, p, sessions) if p['kind'] == 'connect' else None
        except PlaidError:
            names = None
        if names:
            got += names
        elif age < dt.timedelta(minutes=LINK_MINUTES + 5):
            keep.append(p)
    state['pending_links'] = keep
    return got


# ------------------------------------------------------------------ syncing
def sync_all(root, state, rules, wait_ready=False):
    """Pull every connected bank and merge. Returns (new rows, problems, whether old rows changed)."""
    base = read_csv(os.path.join(root, 'ledger.csv'))
    exports_end = day(rules.get('exports_end') or max(r['date'] for r in base))
    problems, fetched, unmapped, modified_all, removed_all, signs = [], [], [], [], [], {}
    for item_id, item in state.get('items', {}).items():
        name = item.get('institution') or 'A bank'
        tries = 12 if wait_ready else 1
        added = None
        for attempt in range(tries):
            try:
                added, modified, removed, accounts, cursor, status = sync_item(item)
            except PlaidError as e:
                if e.code in FIX_CODES:
                    item['status'] = 'needs fixing'
                    problems.append(f'{name} needs signing in again ({e.code}). On GitHub, run "Connect a bank" '
                                    f'with fix set to {name}, then open connect.html.')
                else:
                    problems.append(f'{name} could not be read this time ({e}). The next sync tries again.')
                added = None
                break
            if status != 'NOT_READY' or attempt == tries - 1:
                break
            time.sleep(float(os.environ.get('READY_POLL_SECONDS') or 20))  # Plaid is still pulling the first transactions
        if added is None:
            continue
        if status == 'NOT_READY':
            log(f'{name}: Plaid is still pulling its first transactions; the next sync gets them.')
            continue
        item['status'], item['cursor'] = 'ok', cursor
        meta = item.setdefault('accounts', {})
        for a in accounts:
            m = meta.setdefault(a['account_id'], {})
            m.update({'mask': a.get('mask'), 'name': a.get('name'), 'type': a.get('type'), 'subtype': a.get('subtype')})
            code = account_code(a, rules, name)
            if code:
                m['code'] = code
                bal = a.get('balances') or {}
                state.setdefault('balances', {})[code] = {'current': bal.get('current'), 'available': bal.get('available'),
                                                          'limit': bal.get('limit'), 'at': now()}
            else:
                unmapped.append({'institution': name, 'type': a.get('type'), 'subtype': a.get('subtype'),
                                 'name': a.get('name'), 'mask': a.get('mask')})
        by_acct = collections.defaultdict(list)
        for t in added + modified:
            m = meta.get(t.get('account_id')) or {}
            if not t.get('pending') and m.get('code'):
                by_acct[t.get('account_id')].append(as_row_source(t, m.get('type')))
        for aid, posted in by_acct.items():
            m = meta[aid]
            if m.get('sign') not in (1, -1) or 'default' in m.get('how', ''):
                sign, how = learn_sign(m['code'], posted, base, exports_end)
                m['sign'], m['how'] = (sign, how) if sign else (DEFAULT_SIGN, how + ', default')
            signs[aid] = m['sign']
            fetched.append({'code': m['code'], 'sign': m['sign'], 'posted': posted})
            log(f"{m['code']}: {len(posted)} posted from Plaid (sign: {m['how']})")
        modified_all += [as_row_source(t, (meta.get(t.get('account_id')) or {}).get('type'))
                         for t in modified if not t.get('pending')]
        removed_all += [x.get('transaction_id') for x in removed]
    if unmapped:  # the details stay in the locked state
        log(f'{len(unmapped)} account(s) not matched to an app account: ' + ', '.join(sorted({str(u['subtype']) for u in unmapped})))
    state['unmapped'] = unmapped
    new, counts = merge(root, fetched, state, rules)
    changed, gone = apply_changes(root, state, modified_all, removed_all, signs)
    for k in sorted(counts):
        log(f'  {k}: {counts[k]}')
    if changed or gone:
        log(f'  updated {changed}, taken back {gone}')
    return new, problems, bool(changed or gone)


def main():
    mode = (os.environ.get('MODE') or 'sync').strip().lower()
    for k in ('PLAID_CLIENT_ID', 'PLAID_SECRET'):
        if not (os.environ.get(k) or '').strip():
            if mode == 'sync':
                log('Plaid is not set up yet (PLAID_CLIENT_ID and PLAID_SECRET). Nothing to do.')
                return output(changed='false', problems='')
            raise SystemExit(f'Missing secret: {k}')
    if mode == 'check':
        r = plaid('/institutions/search', {'query': 'Chase', 'products': ['transactions'], 'country_codes': ['US']})
        log(f"Plaid keys work ({(os.environ.get('PLAID_ENV') or 'production').strip()}): "
            f"{len(r.get('institutions') or [])} matches for a test search.")
        return output(changed='false', problems='')
    if not (os.environ.get('APP_PASSCODE') or '').strip():
        raise SystemExit('Missing secret: APP_PASSCODE')
    problems = []
    with tempfile.TemporaryDirectory() as tmp:
        try:
            root, lock, state = open_all(os.environ['APP_PASSCODE'].strip(), tmp)
        except Exception as e:
            raise SystemExit(f'APP_PASSCODE does not open the app files ({type(e).__name__}). Check the secret.')
        rules = json.load(open(os.path.join(root, 'data', 'accounts.json'), encoding='utf-8'))
        before = json.dumps({k: state.get(k) for k in ('seen', 'items')}, sort_keys=True)
        names = []
        if mode in ('connect', 'fix'):
            names = run_link(mode, os.environ.get('FIX'), root, lock, state)
            if not names:
                return output(changed='false', problems='')
        else:
            names = collect_pending(state)
            if names:
                log(f'{len(names)} bank(s) collected from an earlier sign-in.')
        if not state.get('items'):
            log('No banks connected yet: run "Connect a bank" on GitHub. Nothing to do.')
            return output(changed='false', problems='')
        new, problems, edited = sync_all(root, state, rules, wait_ready=bool(names))
        changed = bool(new) or edited or bool(names) or \
            json.dumps({k: state.get(k) for k in ('seen', 'items')}, sort_keys=True) != before
        state['last_run'] = now()
        msg = f'Bank sync: {len(new)} new transaction{"" if len(new) == 1 else "s"}'
        if changed and mode != 'dry':
            rebuild(root)
            save_state(root, lock, state)
            # link.enc also carries the list of banks connect.html shows, with any that need fixing
            info = read_link(lock)
            if names:
                info = dict(info, url=None, status='done', done=names, added=len(new), finished=now())
            write_link(lock, dict(info, banks=bank_list(state)))
            publish(['state.enc', 'link.enc', *APP_FILES], msg)
            log(msg)
        elif changed:
            rebuild(root)
            log(msg + ' (dry run, not published)')
        else:
            log('Nothing new.')
        output(changed='true' if changed else 'false', problems=' | '.join(problems))
    for p in problems:
        log('Problem: ' + p)


if __name__ == '__main__':
    main()
