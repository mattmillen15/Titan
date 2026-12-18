#!/usr/bin/env python3
"""Shared utilities for titan — binary discovery, dotnet env, auth, subprocess."""

import argparse
import csv
import io
import json
import os
import re
import subprocess
import sys


# ── Titanis binary discovery ──────────────────────────────────────────────────

def find_titanis_root() -> str:
    """Return path to the linux-x64 directory containing Titanis binaries.

    Resolution order:
      1. TITANIS_PATH env var (points to the linux-x64 dir directly)
      2. ~/tools/titanis/linux-x64  (standard install location)
      3. Sibling of the titan package directory
    """
    env_path = os.environ.get('TITANIS_PATH', '')
    if env_path and os.path.isdir(env_path):
        return env_path

    candidates = [
        os.path.expanduser('~/tools/titanis/linux-x64'),
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     'linux-x64'),
    ]
    for c in candidates:
        if os.path.isdir(c):
            return c
    return candidates[0]


def find_binary(name: str):
    """Return full path to a Titanis binary, or None if not found."""
    root = find_titanis_root()
    path = os.path.join(root, name, name)
    return path if os.path.isfile(path) else None


# ── .NET runtime environment ──────────────────────────────────────────────────

def _has_dotnet8(root: str) -> bool:
    try:
        d = os.path.join(root, 'shared', 'Microsoft.NETCore.App')
        return any(v.startswith('8.') for v in os.listdir(d))
    except OSError:
        return False


def _kdc_from_dns(domain: str) -> str:
    """_ldap._tcp.dc._msdcs.<domain> SRV -> A record, like impacket's DC discovery. '' when unknown."""
    domain = (domain or '').strip().rstrip('.')
    if not domain:
        return ''
    try:
        import dns.resolver
        srv = next(iter(dns.resolver.resolve(f'_ldap._tcp.dc._msdcs.{domain}', 'SRV')))
        host = str(srv.target).rstrip('.')
        return str(next(iter(dns.resolver.resolve(host, 'A'))))
    except Exception:
        return ''


_KERBEROS_RUN = {'on': False}


def make_env() -> dict:
    """Build an environment dict with DOTNET_ROOT set to a .NET 8 installation."""
    env = os.environ.copy()
    if not _KERBEROS_RUN['on']:
        # Titanis imports KRB5CCNAME as its ticket cache on its own; a stale ticket must not turn a
        # password run into a half-Kerberos one
        env.pop('KRB5CCNAME', None)
    dotnet_root = env.get('DOTNET_ROOT', '')

    # Re-search if DOTNET_ROOT is missing, invalid, or doesn't have .NET 8.
    # This self-heals wrappers written by an older install.sh that picked a
    # .NET 6 installation (e.g. /usr/share/dotnet) when .NET 8 wasn't yet present.
    if not dotnet_root or not _has_dotnet8(dotnet_root):
        candidates = [
            os.path.expanduser('~/.dotnet'),
            '/usr/share/dotnet',
            '/usr/local/share/dotnet',
        ]
        loc_file = '/etc/dotnet/install_location'
        if os.path.isfile(loc_file):
            try:
                loc = open(loc_file).read().strip()
                if loc:
                    candidates.insert(0, loc)
            except Exception:
                pass

        # Prefer a root that has .NET 8
        for path in candidates:
            if path and _has_dotnet8(path):
                dotnet_root = path
                break
        else:
            # Fall back to any root with a shared/ dir
            for path in candidates:
                if path and os.path.isdir(os.path.join(path, 'shared')):
                    dotnet_root = path
                    break

    if dotnet_root:
        env['DOTNET_ROOT'] = dotnet_root
        if dotnet_root not in env.get('PATH', ''):
            env['PATH'] = dotnet_root + os.pathsep + env.get('PATH', '')
    return env


# ── Subprocess runner ─────────────────────────────────────────────────────────

def run(binary: str, subcmd: str, auth: list, extra: list,
        verbose: bool = False, timeout: int = 90, with_stderr: bool = False):
    """Run a Titanis binary subcommand, return (stdout, returncode[, stderr])."""
    def _ret(out, rc, err=''):
        return (out, rc, err) if with_stderr else (out, rc)
    if binary is None:
        print(
            f'  [!] Titanis binary not found for "{subcmd}" — '
            'run install.sh with TITANIS_PATH set to the linux-x64 directory.',
            file=sys.stderr,
        )
        return _ret('', 127)
    cmd = [binary, subcmd] + auth + extra
    if verbose:
        print(f'  >> {" ".join(cmd)}', file=sys.stderr)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, env=make_env())
        if verbose and r.stderr:
            for line in r.stderr.splitlines():
                print(f'  [!] {line.strip()}', file=sys.stderr)
        # Titanis tools exit 0 on most failures (access denied, connection refused): the
        # reason is only ever in stderr, so callers that diagnose a miss ask for it.
        return _ret(r.stdout, r.returncode, r.stderr)
    except subprocess.TimeoutExpired:
        print(f'  [!] Timeout: {os.path.basename(binary)} {subcmd}', file=sys.stderr)
        return _ret('', 1, 'timeout')
    except FileNotFoundError:
        print(f'  [!] Binary not found: {binary}', file=sys.stderr)
        return _ret('', 127, 'binary not found')
    except Exception as e:
        print(f'  [!] Error running {os.path.basename(binary)} {subcmd}: {e}',
              file=sys.stderr)
        return _ret('', 1, str(e))


# ── Argument helpers ──────────────────────────────────────────────────────────

def add_auth_args(parser):
    """Add standard authentication argument groups to an argparse parser."""
    auth = parser.add_argument_group('Authentication')
    auth.add_argument('-u', '--username', metavar='USER')
    auth.add_argument('-d', '--domain', metavar='DOMAIN', default='',
                      help='Active Directory domain (optional for local accounts)')

    cred = auth.add_mutually_exclusive_group()
    cred.add_argument('-p', '--password', metavar='PASS')
    cred.add_argument('--hash', '-hashes', metavar='[LM:]NT', dest='ntlm_hash',
                      help='NTLM hash for pass-the-hash (LM:NT or just NT). '
                           '-hashes is the impacket-style alias.')
    cred.add_argument('--no-pass', '-no-pass', action='store_true', dest='no_pass',
                      help='No password / empty credential. '
                           'Use with proxychains for ntlmrelayx --socks relay sessions.')

    kerb = parser.add_argument_group('Kerberos')
    kerb.add_argument('-k', '--kerberos', action='store_true',
                      help='Use Kerberos. Ticket cache from KRB5CCNAME or --ccache; '
                           'a TGT needs -dc-ip, service tickets do not.')
    kerb.add_argument('-K', '--kdc', '-dc-ip', '--dc-ip', dest='kdc', metavar='HOST[:PORT]',
                      help='Domain controller IP/FQDN (impacket-style -dc-ip). Needed with -k when '
                           'the ccache holds only a TGT; looked up via DNS SRV when not given.')
    kerb.add_argument('--aes-key', '-aes-key', '-aesKey', metavar='HEX',
                      help='AES-128/256 key for pass-the-key (impacket-style -aesKey)')
    kerb.add_argument('--ccache', '--ticket-cache', metavar='FILE', dest='ticket_cache',
                      help='ccache from getTGT.py/getST.py (overrides KRB5CCNAME)')
    kerb.add_argument('--tgt', metavar='FILE',
                      help='TGT ccache/kirbi file (legacy — prefer --ccache)')


def ccache_info(args):
    """Load ccache, fill missing username/domain from principal, print ticket validity."""
    path = getattr(args, 'ticket_cache', None) or getattr(args, 'tgt', None)
    if not path:
        return
    try:
        from impacket.krb5.ccache import CCache
        from datetime import datetime, timezone
        cc = CCache.loadFile(path)
        principal = cc.principal
        if not getattr(args, 'username', None) and principal.components:
            args.username = principal.components[0]['data'].decode()
        if not getattr(args, 'domain', None) and principal.realm:
            args.domain = principal.realm['data'].decode()
        print(f'[*] ccache principal: {args.username}@{args.domain}', file=sys.stderr)
        if cc.credentials:
            t = cc.credentials[0]['time']
            start_ts = t['starttime'] or t['authtime']
            end_ts   = t['endtime']
            now      = datetime.now(tz=timezone.utc)
            if start_ts:
                start_dt = datetime.fromtimestamp(start_ts, tz=timezone.utc)
                print(f'[*] ticket issued:  {start_dt.strftime("%Y-%m-%d %H:%M:%S UTC")}',
                      file=sys.stderr)
            if end_ts:
                end_dt  = datetime.fromtimestamp(end_ts, tz=timezone.utc)
                ttl     = end_dt - now
                expired = ttl.total_seconds() < 0
                ttl_str = ('EXPIRED' if expired
                           else f'expires in {int(ttl.total_seconds() // 3600)}h'
                                f'{int((ttl.total_seconds() % 3600) // 60)}m')
                print(f'[*] ticket expiry:  {end_dt.strftime("%Y-%m-%d %H:%M:%S UTC")} ({ttl_str})',
                      file=sys.stderr)
    except Exception:
        pass


def auth_args(args) -> list:
    """Build the Titanis binary auth flag list from parsed args."""
    a = ['-UserName', getattr(args, 'username', None) or '']
    domain = getattr(args, 'domain', '')
    if domain:
        a += ['-UserDomain', domain]
    elif not getattr(args, 'kerberos', False):
        # No domain + no Kerberos = local account. Pass '.' so Titanis stays in
        # NTLM and doesn't attempt Kerberos against the target's DNS suffix
        # (which fails for local accounts when target is a FQDN).
        a += ['-UserDomain', '.']
    ntlm_hash = getattr(args, 'ntlm_hash', None)
    if ntlm_hash:
        nt = ntlm_hash.split(':', 1)[1] if ':' in ntlm_hash else ntlm_hash
        a += ['-NtlmHash', nt]
    elif getattr(args, 'password', None):
        a += ['-Password', args.password]
    elif getattr(args, 'no_pass', False):
        a += ['-NtlmHash', '31d6cfe0d16ae931b73c59d7e0c089c0']  # PtH forces NTLM-only; relay ignores hash
    if getattr(args, 'kdc', None):          a += ['-Kdc',        args.kdc]
    if getattr(args, 'aes_key', None):      a += ['-AesKey',     args.aes_key]
    if getattr(args, 'tgt', None):          a += ['-Tgt',        args.tgt]
    if getattr(args, 'ticket_cache', None): a += ['-TicketCache', args.ticket_cache]
    return a


def apply_target_string(args, host_attr: str = 'target'):
    """Parse an impacket-style [[domain/]user[:pass]@]host target string into args.

    The host portion is stored as-is (no DNS resolution).  Use resolve_host()
    explicitly if you need a FQDN for Kerberos SPN matching.
    """
    ts = getattr(args, 'target_string', None)
    if not ts:
        return
    at = ts.rfind('@')
    if at >= 0:
        host   = ts[at + 1:]
        prefix = ts[:at]
        m = re.match(r'^(?:(?P<d>[^/]+)/)?(?P<u>[^:]+)(?::(?P<p>.*))?$', prefix)
        if m:
            if m.group('d') and not getattr(args, 'domain', ''):
                args.domain = m.group('d')
            if m.group('u') and not getattr(args, 'username', None):
                args.username = m.group('u')
            pw = m.group('p')
            if pw is not None and not getattr(args, 'password', None) \
                    and not getattr(args, 'ntlm_hash', None):
                args.password = pw
            if host and not getattr(args, host_attr, None):
                setattr(args, host_attr, host)
            return
    # No @ — if the string looks like credentials (has / or :) treat it as
    # domain/user:pass with the host coming from -t or -f.
    # Otherwise treat the whole string as the host (bare hostname shorthand).
    if '/' in ts or ':' in ts:
        m = re.match(r'^(?:(?P<d>[^/]+)/)?(?P<u>[^:]+)(?::(?P<p>.*))?$', ts)
        if m:
            if m.group('d') and not getattr(args, 'domain', ''):
                args.domain = m.group('d')
            if m.group('u') and not getattr(args, 'username', None):
                args.username = m.group('u')
            pw = m.group('p')
            if pw is not None and not getattr(args, 'password', None) \
                    and not getattr(args, 'ntlm_hash', None):
                args.password = pw
            return
    if not getattr(args, host_attr, None):
        setattr(args, host_attr, ts)


def validate_auth(args, parser, require_cred: bool = True):
    """Validate auth state; auto-fill ticket_cache from KRB5CCNAME when -k used."""
    if getattr(args, 'aes_key', None) and not getattr(args, 'kerberos', False):
        args.kerberos = True

    if getattr(args, 'kerberos', False) and not getattr(args, 'ticket_cache', None) \
            and not getattr(args, 'tgt', None):
        if getattr(args, 'aes_key', None):
            pass
        else:
            env_ccache = os.environ.get('KRB5CCNAME', '')
            if env_ccache:
                args.ticket_cache = env_ccache
                print(f'[*] KRB5CCNAME → {env_ccache}', file=sys.stderr)
            else:
                parser.error('-k/--kerberos requires KRB5CCNAME, --ccache, or --aes-key')

    if getattr(args, 'ticket_cache', None) or getattr(args, 'tgt', None):
        ccache_info(args)

    _KERBEROS_RUN['on'] = bool(getattr(args, 'kerberos', False) or getattr(args, 'ticket_cache', None)
                               or getattr(args, 'tgt', None))
    if _KERBEROS_RUN['on'] and not getattr(args, 'kdc', None):
        # Titanis has its own Kerberos client: with a TGT it still needs the KDC to get service tickets
        # (impacket's -dc-ip). Find it through DNS SRV like impacket would, or say what is missing.
        kdc = _kdc_from_dns(getattr(args, 'domain', ''))
        if kdc:
            args.kdc = kdc
            print(f'[*] KDC via DNS SRV: {kdc} (pass --dc-ip to override)', file=sys.stderr)
        else:
            print('[!] Kerberos without --dc-ip/-K: if the ccache holds only a TGT, Titanis cannot get '
                  'service tickets ("No credential is available for server"). Pass --dc-ip <DC>.',
                  file=sys.stderr)

    has_ccache = bool(getattr(args, 'ticket_cache', None) or getattr(args, 'tgt', None))
    if not getattr(args, 'username', None) and not getattr(args, 'kerberos', False) \
            and not has_ccache:
        parser.error('username is required (-u or target string)')

    if require_cred:
        has_cred = any([getattr(args, 'password', None),
                        getattr(args, 'ntlm_hash', None),
                        getattr(args, 'aes_key', None),
                        getattr(args, 'tgt', None),
                        getattr(args, 'ticket_cache', None),
                        getattr(args, 'no_pass', False)])
        if not has_cred:
            parser.error('credential required: -p, --hash/-hashes, --aes-key, '
                         '--ccache/--tgt, --no-pass, or -k (uses KRB5CCNAME)')


def resolve_host(host: str) -> str:
    """Return FQDN for a bare IP; pass hostnames through unchanged.

    NOTE: this is available for explicit use but is NOT called automatically
    by apply_target_string().  Auto-resolution caused silent connection
    failures when reverse DNS returned a name that didn't forward-resolve
    to the same IP, or returned an AAAA-only name that Titanis couldn't
    connect to.  Callers that need a hostname for Kerberos SPN matching
    should call this explicitly and handle the failure case.
    """
    import socket
    if not re.match(r'^[\d.]+$', host) and ':' not in host:
        return host
    try:
        return socket.gethostbyaddr(host)[0]
    except socket.herror:
        return host


def parse_titanis_json(raw: str) -> list:
    """Parse JSON array output from Titanis, handling common edge cases.

    Titanis sometimes emits error text before/after JSON, truncates the
    trailing ']', or produces empty output.  This extracts whatever valid
    JSON objects it can find.
    """
    if not raw or not raw.strip():
        return []
    text = raw.strip()
    # Fast path: well-formed JSON array
    if text.startswith('['):
        # Fix missing trailing bracket
        if not text.endswith(']'):
            text = text.rstrip().rstrip(',') + ']'
        try:
            result = json.loads(text)
            return result if isinstance(result, list) else [result]
        except (json.JSONDecodeError, ValueError):
            pass
    # Slow path: extract individual JSON objects from mixed output
    objects = []
    depth, start = 0, None
    for i, c in enumerate(text):
        if c == '{':
            if depth == 0:
                start = i
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0 and start is not None:
                try:
                    objects.append(json.loads(text[start:i + 1]))
                except (json.JSONDecodeError, ValueError):
                    pass
                start = None
    return objects
