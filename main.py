#!/usr/bin/env python3
import argparse
import collections
import csv
import dataclasses
import datetime
import http.server
import io
import ipaddress
import json
import os
import pathlib
import re
import shutil
import socket
import sys
import tempfile
import time

VERSION = '4.0.0'
STATES = dict(zip(
    range(1, 13),
    (
        'ESTABLISHED',
        'SYN_SENT',
        'SYN_RECV',
        'FIN_WAIT1',
        'FIN_WAIT2',
        'TIME_WAIT',
        'CLOSE',
        'CLOSE_WAIT',
        'LAST_ACK',
        'LISTEN',
        'CLOSING',
        'NEW_SYN_RECV'
    )
))


def clean(value):
    return ''.join(c if c.isprintable() else '?' for c in str(value))


def address(value, family):
    raw = bytes.fromhex(value)
    if len(raw) != (4 if family == 4 else 16):
        raise ValueError('invalid address length')
    if sys.byteorder == 'little':
        raw = b''.join(raw[i:i+4][::-1] for i in range(0, len(raw), 4))
    return str(ipaddress.ip_address(raw))


def endpoint(value, family):
    host, port = value.split(':')
    port = int(port, 16)
    if not 0 <= port <= 65535:
        raise ValueError('invalid port')
    return address(host, family), port


@dataclasses.dataclass
class Connection:
    family: int
    protocol: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str
    tx_queue: int
    rx_queue: int
    timer: int
    timer_ticks: int
    retransmits: int
    uid: int
    inode: int
    owners: list = dataclasses.field(default_factory=list)

    def identity(self):
        return (self.family, self.protocol, self.local_ip, self.local_port,
                self.remote_ip, self.remote_port, self.inode)


def parse_socket(line, family, protocol):
    f = line.split()
    local, lp = endpoint(f[1], family)
    remote, rp = endpoint(f[2], family)
    code = int(f[3], 16)
    state = STATES.get(code, f'UNKNOWN-{code:02X}')
    if protocol == 'UDP' and code == 7:
        state = 'UNCONNECTED'
    tx, rx = (int(x, 16) for x in f[4].split(':'))
    timer, ticks = (int(x, 16) for x in f[5].split(':'))
    return Connection(family, protocol, local, lp, remote, rp, state, tx, rx,
                      timer, ticks, int(f[6], 16), int(f[7]), int(f[9]))


class Collector:
    def __init__(self, args):
        self.args = args
        self.root = pathlib.Path(args.proc)
        self.issues = []
        self.sources = {}

    def lines(self, name):
        path = self.root / name
        total = 0
        self.sources[name] = 'complete'
        try:
            with path.open(encoding='ascii', errors='strict') as stream:
                for line in stream:
                    total += len(line)
                    if total > self.args.max_bytes:
                        raise ValueError('byte budget exceeded')
                    yield line.strip()
        except (OSError, ValueError) as exc:
            self.problem(name, exc)

    def problem(self, name, exc):
        self.sources[name] = 'incomplete'
        if len(self.issues) < 100:
            self.issues.append(f'{name}: {clean(exc)}')

    def sockets(self):
        result = []
        for protocol in ('TCP', 'UDP'):
            if self.args.protocol and protocol != self.args.protocol:
                continue
            for family in (4, 6):
                if self.args.ipv4 and family != 4 or self.args.ipv6 and family != 6:
                    continue
                name = 'net/' + protocol.lower() + ('6' if family == 6 else '')
                lines = self.lines(name)
                next(lines, None)
                for line in lines:
                    if len(result) >= self.args.max_connections:
                        self.problem(name, 'socket budget exceeded')
                        break
                    try:
                        result.append(parse_socket(line, family, protocol))
                    except (ValueError, IndexError) as exc:
                        self.problem(name, exc)
        return result

    def owners(self, connections):
        targets = {c.inode for c in connections if c.inode}
        found = collections.defaultdict(list)
        deadline = time.monotonic() + self.args.scan_seconds
        denied = 0
        self.sources['owners'] = 'complete'
        try:
            with os.scandir(self.root) as processes:
                for entry in processes:
                    if time.monotonic() > deadline:
                        self.problem('owners', 'time budget exceeded')
                        break
                    if not entry.name.isdecimal():
                        continue
                    path = pathlib.Path(entry.path)
                    try:
                        before = (path / 'stat').read_text().rsplit(')', 1)[1].split()[19]
                        name = clean((path / 'comm').read_text().strip())
                        matches = set()
                        with os.scandir(path / 'fd') as descriptors:
                            for index, fd in enumerate(descriptors):
                                if index >= self.args.max_fds or time.monotonic() > deadline:
                                    self.problem(
                                        'owners',
                                        'descriptor or time budget exceeded'
                                    )
                                    break
                                try:
                                    match = re.fullmatch(r'socket:\[(\d+)\]', os.readlink(fd.path))
                                    if match and int(match[1]) in targets:
                                        matches.add(int(match[1]))
                                except FileNotFoundError:
                                    continue
                        after = (path / 'stat').read_text().rsplit(')', 1)[1].split()[19]
                        if before == after:
                            for inode in matches:
                                found[inode].append({
                                    'pid': int(entry.name),
                                    'name': name,
                                    'start_ticks': int(before)
                                })
                    except PermissionError:
                        denied += 1
                    except (OSError, ValueError, IndexError):
                        continue
        except OSError as exc:
            self.problem('owners', exc)
        if denied:
            self.problem('owners', f'{denied} inaccessible processes')
        for conn in connections:
            conn.owners = found.get(conn.inode, [])

    def routes(self):
        result = []
        lines = self.lines('net/route')
        next(lines, None)
        for line in lines:
            try:
                f = line.split()
                network = ipaddress.IPv4Network(
                    (address(f[1], 4), address(f[7], 4)),
                    strict=False
                )
                result.append(dict(
                    family=4,
                    interface=f[0],
                    destination=str(network),
                    gateway=address(f[2], 4),
                    metric=int(f[6]),
                    flags=int(f[3], 16)
                ))
            except (ValueError, IndexError) as exc:
                self.problem('net/route', exc)
        for line in self.lines('net/ipv6_route'):
            try:
                f = line.split()
                network = ipaddress.IPv6Network(
                    (str(ipaddress.IPv6Address(bytes.fromhex(f[0]))), int(f[1], 16)),
                    strict=False
                )
                result.append(dict(
                    family=6,
                    interface=f[9],
                    destination=str(network),
                    gateway=str(ipaddress.IPv6Address(bytes.fromhex(f[4]))),
                    metric=int(f[5], 16),
                    flags=int(f[8], 16),
                    source=str(ipaddress.IPv6Network(
                        (
                            str(ipaddress.IPv6Address(bytes.fromhex(f[2]))),
                            int(f[3], 16)
                        ),
                        strict=False
                    ))
                ))
            except (ValueError, IndexError) as exc:
                self.problem('net/ipv6_route', exc)
        return result

    def interfaces(self):
        result = {}
        lines = self.lines('net/dev')
        next(lines, None)
        next(lines, None)
        keys = (
            'bytes',
            'packets',
            'errors',
            'drops',
            'fifo',
            'frame',
            'compressed',
            'multicast'
        )
        txkeys = (
            'bytes',
            'packets',
            'errors',
            'drops',
            'fifo',
            'collisions',
            'carrier',
            'compressed'
        )
        for line in lines:
            try:
                name, data = line.rsplit(':', 1)
                values = list(map(int, data.split()))
                if len(values) != 16:
                    raise ValueError('invalid interface counters')
                result[name.strip()] = dict(zip(('rx_' + k for k in keys), values[:8]))
                result[name.strip()].update(zip(('tx_' + k for k in txkeys), values[8:]))
            except ValueError as exc:
                self.problem('net/dev', exc)
        return result

    def counters(self):
        result = {}
        for name in ('net/snmp', 'net/netstat'):
            lines = iter(self.lines(name))
            for header in lines:
                values = next(lines, '').split()
                keys = header.split()
                try:
                    if not keys or len(keys) != len(values) or keys[0] != values[0]:
                        raise ValueError('counter header mismatch')
                    result.update(
                        (keys[0].rstrip(':') + '.' + k, int(v)) for k,
                        v in zip(keys[1:], values[1:])
                    )
                except ValueError as exc:
                    self.problem(name, exc)
        for line in self.lines('net/snmp6'):
            try:
                key, value = line.split()
                result[key] = int(value)
            except ValueError as exc:
                self.problem('net/snmp6', exc)
        for name in ('net/sockstat', 'net/sockstat6'):
            for line in self.lines(name):
                fields = line.split()
                try:
                    if len(fields) % 2 != 1:
                        raise ValueError('invalid socket counters')
                    result.update(
                        (fields[0].rstrip(':') + '.' + k, int(v)) for k,
                        v in zip(fields[1::2], fields[2::2])
                    )
                except ValueError as exc:
                    self.problem(name, exc)
        return result

    def collect(self):
        start = time.monotonic()
        connections = self.sockets()
        if self.args.processes:
            self.owners(connections)
        connections = [c for c in connections if matches(c, self.args)]
        routes = self.routes()
        interfaces = self.interfaces()
        counters = self.counters()
        try:
            namespace = os.readlink(self.root / 'self/ns/net')
        except OSError:
            namespace = None
        return dict(
            version=VERSION,
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            namespace=namespace,
            duration=time.monotonic()-start,
            connections=connections,
            routes=routes,
            interfaces=interfaces,
            counters=counters,
            sources=self.sources,
            issues=self.issues,
            complete=all(v == 'complete' for v in self.sources.values())
        )


def matches(c, args):
    if args.port is not None and args.port not in (c.local_port, c.remote_port):
        return False
    if args.states and c.state not in args.states:
        return False
    for value, network in ((c.local_ip, args.local_ip), (c.remote_ip, args.remote_ip)):
        if network is not None and ipaddress.ip_address(value) not in network:
            return False
    return True


class History:
    def __init__(self):
        self.previous = None
        self.interfaces = None
        self.timestamp = None

    def update(self, snapshot):
        now = time.monotonic()
        current = collections.Counter((c.identity(), c.state) for c in snapshot['connections'])
        events = dict(added=None, removed=None, transitions=None)
        socket_complete = all(
            v == 'complete' for k,
            v in snapshot['sources'].items() if k.startswith(('net/tcp', 'net/udp'))
        )
        if socket_complete:
            if self.previous is not None:
                added = current - self.previous
                removed = self.previous - current
                a = collections.Counter()
                r = collections.Counter()
                for (identity, state), count in added.items():
                    a[identity] += count
                for (identity, state), count in removed.items():
                    r[identity] += count
                transitions = sum((a & r).values())
                events = dict(
                    added=sum(added.values())-transitions,
                    removed=sum(removed.values())-transitions,
                    transitions=transitions
                )
            self.previous = current
        else:
            self.previous = None
        rates = {}
        if snapshot['sources'].get('net/dev') == 'complete':
            if self.interfaces is not None and now > self.timestamp:
                for name, counters in snapshot['interfaces'].items():
                    old = self.interfaces.get(name, {})
                    rates[name] = {
                        k: (v-old[k])/(now-self.timestamp) for k,
                        v in counters.items() if k in old and v >= old[k]
                    }
            self.interfaces = snapshot['interfaces']
            self.timestamp = now
        else:
            self.interfaces = None
        snapshot['changes'] = events
        snapshot['rates'] = rates


def summary(snapshot):
    return collections.Counter(c.state for c in snapshot['connections'])


def render(snapshot, args):
    if args.json:
        return json.dumps(snapshot, default=dataclasses.asdict, indent=2)
    if args.csv:
        out = io.StringIO()
        writer = csv.DictWriter(
            out,
            fieldnames=[f.name for f in dataclasses.fields(Connection)]
        )
        writer.writeheader()
        for c in snapshot['connections']:
            row = dataclasses.asdict(c)
            row['owners'] = json.dumps(row['owners'])
            writer.writerow(row)
        return out.getvalue()
    if args.prometheus:
        return metrics(snapshot)
    color = sys.stdout.isatty() and not args.no_color and not args.output
    def paint(text, code):
        return f'\033[{code}m{text}\033[0m' if color else text
    width = min(150, max(60, shutil.get_terminal_size((100, 24)).columns))
    def heading(text):
        return paint(text, '1;36') + '\n' + paint('─' * width, '90')
    states = summary(snapshot)
    lines = [
        heading('PYTHON ROUTES / ' + VERSION),
        f"{snapshot['namespace'] or 'namespace unknown'}  |  {snapshot['duration']*1000:.1f} ms  |  " + paint(
            'COMPLETE' if snapshot['complete'] else 'INCOMPLETE',
            '32' if snapshot['complete'] else '33'
        ),
        f"Sockets: {len(snapshot['connections'])}  |  Routes: {len(snapshot['routes'])}  |  Interfaces: {len(snapshot['interfaces'])}"
    ]
    for state, count in states.most_common():
        bar = '━' * max(1, round(24*count/max(states.values())))
        lines.append(f'{state:<16} {paint(bar, "36")} {count:>6}')
    if not args.count:
        lines.append(heading('SOCKETS'))
        for c in sorted(
            snapshot['connections'],
            key=lambda c: (c.protocol, c.local_port, c.local_ip)
        )[:args.limit]:
            local = f'[{c.local_ip}]:{c.local_port}' if c.family == 6 else f'{c.local_ip}:{c.local_port}'
            remote = f'[{c.remote_ip}]:{c.remote_port}' if c.family == 6 else f'{c.remote_ip}:{c.remote_port}'
            lines.append(f'{c.protocol}{c.family} {paint(
                c.state.ljust(15),
                "32" if c.state == "LISTEN" else "36"
            )} {local} → {remote}  q={c.rx_queue}/{c.tx_queue}')
            if c.owners:
                lines.append('    ' + ', '.join(f"{o['name']}:{o['pid']}" for o in c.owners))
        if len(snapshot['connections']) > args.limit:
            lines.append(f'  {len(snapshot["connections"])-args.limit} additional sockets omitted from display')
        lines.append(heading('ROUTING TABLES'))
        for r in snapshot['routes'][:args.limit]:
            lines.append(f"{clean(r['interface']):<12} {r['destination']} via {r['gateway']} metric {r['metric']}")
        lines.append(heading('INTERFACES'))
        for name, data in snapshot['interfaces'].items():
            rate = snapshot.get('rates', {}).get(name, {})
            lines.append(f"{clean(name):<12} RX {data['rx_bytes']:>14,} B  TX {data['tx_bytes']:>14,} B  drops {data['rx_drops']+data['tx_drops']}")
            if rate:
                lines.append(f"    RX {rate.get('rx_bytes',0)/1024:.2f} KiB/s  TX {rate.get('tx_bytes',0)/1024:.2f} KiB/s")
        if args.stats:
            lines.append(heading('KERNEL COUNTERS'))
            lines.extend(
                f'{k:<40} {v:>16,}' for k,
                v in sorted(snapshot['counters'].items())
            )
    if snapshot.get('changes'):
        lines.append('Changes: ' + ', '.join(
            f'{k}={v if v is not None else "unknown"}' for k,
            v in snapshot['changes'].items()
        ))
    lines.extend(paint(clean(issue), '33') for issue in snapshot['issues'])
    return '\n'.join(lines)


def metrics(snapshot):
    lines = [
        '# TYPE python_routes_collection_complete gauge',
        f'python_routes_collection_complete {int(snapshot["complete"])}'
    ]
    for name, status in snapshot['sources'].items():
        lines.append(f'python_routes_source_complete{{source="{name}"}} {int(status == "complete")}')
    if all(
        v == 'complete' for k,
        v in snapshot['sources'].items() if k.startswith(('net/tcp','net/udp'))
    ):
        lines.append(f'python_routes_sockets {len(snapshot["connections"])}')
        for state,count in summary(snapshot).items():
            lines.append(f'python_routes_socket_state{{state="{state}"}} {count}')
    return '\n'.join(lines)+'\n'


def atomic_write(path, content):
    path = pathlib.Path(path)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix='.'+path.name+'.')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError('must be positive')
    return number


def arguments(argv=None):
    p = argparse.ArgumentParser(description='Linux network observability and socket diagnostics')
    fmt = p.add_mutually_exclusive_group()
    for name in ('json','csv','prometheus'):
        fmt.add_argument('--'+name, action='store_true')
    family = p.add_mutually_exclusive_group()
    family.add_argument('--ipv4', action='store_true')
    family.add_argument('--ipv6', action='store_true')
    p.add_argument('--protocol', choices=('TCP','UDP'), type=str.upper)
    p.add_argument('--port', type=int, choices=range(1,65536), metavar='PORT')
    for name in ('local-ip','remote-ip'):
        p.add_argument('--'+name, type=lambda s: ipaddress.ip_network(s, strict=False))
    p.add_argument(
        '--state',
        action='append',
        default=[],
        choices=sorted(set(STATES.values()) | {'UNCONNECTED'})
    )
    for flag in (
        'listen',
        'established',
        'timewait',
        'closewait',
        'finwait',
        'count',
        'stats',
        'processes',
        'no-color'
    ):
        p.add_argument('--'+flag, action='store_true')
    p.add_argument('--no-processes', action='store_false', dest='processes')
    p.set_defaults(processes=False)
    p.add_argument('--watch', nargs='?', const=2, type=positive)
    p.add_argument('--output')
    p.add_argument('--proc', default='/proc')
    p.add_argument('--max-connections', type=positive, default=50000)
    p.add_argument('--max-bytes', type=positive, default=10485760)
    p.add_argument('--max-fds', type=positive, default=4096)
    p.add_argument('--scan-seconds', type=positive, default=3)
    p.add_argument('--limit', type=positive, default=30)
    p.add_argument('--prometheus-export', type=positive, metavar='PORT')
    p.add_argument('--prometheus-host', default='127.0.0.1')
    p.add_argument('--version', action='version', version=VERSION)
    p.add_argument('--baseline')
    p.add_argument('--details', action='store_true')
    p.add_argument('--sys', default='/sys')
    p.add_argument('--catalog', nargs='?', const='')
    p.add_argument('--observatory', action='store_true')
    p.add_argument('--theme', choices=tuple(THEMES), default='nocturnal')
    p.add_argument('--history-size', type=positive, default=120)
    p.add_argument('--destination', type=ipaddress.ip_address)
    p.add_argument('--namespaces', action='store_true')
    p.add_argument('--namespace-limit', type=positive, default=4096)
    p.add_argument('--frames', type=positive)
    args = p.parse_args(argv)
    if args.history_size > 3600:
        p.error('--history-size must not exceed 3600')
    if args.prometheus_export and args.prometheus_export > 65535:
        p.error('invalid exporter port')
    if args.baseline and (args.protocol or args.ipv4 or args.ipv6 or args.port or args.local_ip or args.remote_ip or args.state or args.listen or args.established or args.timewait or args.closewait or args.finwait):
        p.error('--baseline requires unfiltered socket collection')
    args.states = set(args.state)
    for flag, states in [
        ('listen',['LISTEN']),
        ('established',['ESTABLISHED']),
        ('timewait',['TIME_WAIT']),
        ('closewait',['CLOSE_WAIT']),
        ('finwait',['FIN_WAIT1','FIN_WAIT2'])
    ]:
        if getattr(args, flag):
            args.states.update(states)
    return args


def serve(args):
    class Handler(http.server.BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def do_GET(self):
            if self.path != '/metrics':
                self.send_error(404)
                return
            body = metrics(ExtendedCollector(args).collect()).encode()
            self.send_response(200)
            self.send_header('Content-Type','text/plain; version=0.0.4')
            self.send_header('Content-Length',str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    with http.server.HTTPServer(
        (args.prometheus_host,args.prometheus_export),
        Handler
    ) as server:
        server.serve_forever()


def main(argv=None):
    args = arguments(argv)
    if args.catalog is not None:
        print(catalog_report(args.catalog))
        return 0
    history = ObservatoryHistory(args.history_size)
    frames = 0
    try:
        baseline = read_baseline(args.baseline, args.max_bytes) if args.baseline else None
        if args.prometheus_export:
            serve(args)
            return 0
        while True:
            snapshot = enrich(ExtendedCollector(args).collect(), args)
            history.update(snapshot)
            if baseline is not None:
                snapshot["drift"] = compare_inventory(baseline, snapshot)
            content = Observatory(args).render(snapshot) if args.observatory and not (args.json or args.csv or args.prometheus) else render(snapshot,args)
            if not (args.json or args.csv or args.prometheus):
                details = render_details(snapshot, args)
                if "drift" in snapshot:
                    details += "\n" + render_drift(snapshot["drift"])
                if details:
                    content += "\n" + details
            frames += 1
            if args.output:
                atomic_write(args.output,content+'\n')
            else:
                if args.watch and sys.stdout.isatty() and not (args.json or args.csv or args.prometheus):
                    print('\033[2J\033[H',end='')
                print(content,flush=True)
            if not snapshot['complete'] and (args.csv or args.json):
                for issue in snapshot['issues']:
                    print(issue,file=sys.stderr)
            if not args.watch or (args.frames and frames >= args.frames):
                return 0 if snapshot['complete'] else 2
            time.sleep(args.watch)
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(clean(exc),file=sys.stderr)
        return 1



@dataclasses.dataclass(frozen=True)
class CounterSpec:
    title: str
    group: str
    kind: str
    unit: str
    concern: bool = False


COUNTER_SPECS = {
    'Tcp.ActiveOpens': CounterSpec(
        title='Locally initiated connections',
        group='TCP',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'Tcp.PassiveOpens': CounterSpec(
        title='Passively opened connections',
        group='TCP',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'Tcp.AttemptFails': CounterSpec(
        title='Failed connection attempts',
        group='TCP',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'Tcp.EstabResets': CounterSpec(
        title='Established connection resets',
        group='TCP',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'Tcp.InSegs': CounterSpec(
        title='Received TCP segments',
        group='TCP',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'Tcp.OutSegs': CounterSpec(
        title='Transmitted TCP segments',
        group='TCP',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'Tcp.RetransSegs': CounterSpec(
        title='Retransmitted TCP segments',
        group='TCP',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'Tcp.InErrs': CounterSpec(
        title='Received erroneous TCP segments',
        group='TCP',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'Tcp.OutRsts': CounterSpec(
        title='Transmitted reset segments',
        group='TCP',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'Tcp.InCsumErrors': CounterSpec(
        title='TCP checksum errors',
        group='TCP',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'Tcp.CurrEstab': CounterSpec(
        title='Currently established or close-wait sockets',
        group='TCP',
        kind='gauge',
        unit='sockets',
        concern=False,
    ),
    'TCP.inuse': CounterSpec(
        title='TCP sockets in use',
        group='TCP',
        kind='gauge',
        unit='sockets',
        concern=False,
    ),
    'TCP.orphan': CounterSpec(
        title='Orphan TCP sockets',
        group='TCP',
        kind='gauge',
        unit='sockets',
        concern=False,
    ),
    'TCP.tw': CounterSpec(
        title='Time-wait sockets',
        group='TCP',
        kind='gauge',
        unit='sockets',
        concern=False,
    ),
    'TCP.alloc': CounterSpec(
        title='Allocated TCP sockets',
        group='TCP',
        kind='gauge',
        unit='sockets',
        concern=False,
    ),
    'TCP6.inuse': CounterSpec(
        title='IPv6 TCP sockets in use',
        group='TCP',
        kind='gauge',
        unit='sockets',
        concern=False,
    ),
    'TCP.mem': CounterSpec(
        title='TCP memory pages',
        group='TCP',
        kind='gauge',
        unit='pages',
        concern=False,
    ),
    'Udp.InDatagrams': CounterSpec(
        title='Delivered UDP datagrams',
        group='UDP',
        kind='counter',
        unit='datagrams',
        concern=False,
    ),
    'Udp.OutDatagrams': CounterSpec(
        title='Transmitted UDP datagrams',
        group='UDP',
        kind='counter',
        unit='datagrams',
        concern=False,
    ),
    'Udp6InDatagrams': CounterSpec(
        title='Delivered IPv6 UDP datagrams',
        group='UDP',
        kind='counter',
        unit='datagrams',
        concern=False,
    ),
    'Udp6OutDatagrams': CounterSpec(
        title='Transmitted IPv6 UDP datagrams',
        group='UDP',
        kind='counter',
        unit='datagrams',
        concern=False,
    ),
    'Udp.NoPorts': CounterSpec(
        title='Datagrams addressed to absent ports',
        group='UDP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Udp.InErrors': CounterSpec(
        title='UDP receive errors',
        group='UDP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Udp.RcvbufErrors': CounterSpec(
        title='UDP receive buffer errors',
        group='UDP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Udp.SndbufErrors': CounterSpec(
        title='UDP send buffer errors',
        group='UDP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Udp.InCsumErrors': CounterSpec(
        title='UDP checksum errors',
        group='UDP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Udp6NoPorts': CounterSpec(
        title='IPv6 datagrams addressed to absent ports',
        group='UDP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Udp6InErrors': CounterSpec(
        title='IPv6 UDP receive errors',
        group='UDP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Udp6RcvbufErrors': CounterSpec(
        title='IPv6 UDP receive buffer errors',
        group='UDP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Udp6SndbufErrors': CounterSpec(
        title='IPv6 UDP send buffer errors',
        group='UDP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Udp6InCsumErrors': CounterSpec(
        title='IPv6 UDP checksum errors',
        group='UDP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'UDP.inuse': CounterSpec(
        title='UDP sockets in use',
        group='UDP',
        kind='gauge',
        unit='sockets',
        concern=False,
    ),
    'UDP6.inuse': CounterSpec(
        title='IPv6 UDP sockets in use',
        group='UDP',
        kind='gauge',
        unit='sockets',
        concern=False,
    ),
    'UDPLITE.inuse': CounterSpec(
        title='UDP-Lite sockets in use',
        group='UDP',
        kind='gauge',
        unit='sockets',
        concern=False,
    ),
    'UDPLITE6.inuse': CounterSpec(
        title='IPv6 UDP-Lite sockets in use',
        group='UDP',
        kind='gauge',
        unit='sockets',
        concern=False,
    ),
    'UDP.mem': CounterSpec(
        title='UDP memory pages',
        group='UDP',
        kind='gauge',
        unit='pages',
        concern=False,
    ),
    'TcpExt.ListenOverflows': CounterSpec(
        title='Listen queue overflows',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.ListenDrops': CounterSpec(
        title='Listen queue drops',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.TCPTimeouts': CounterSpec(
        title='TCP retransmission timeouts',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.TCPAbortOnMemory': CounterSpec(
        title='TCP aborts due to memory pressure',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.TCPAbortOnTimeout': CounterSpec(
        title='TCP aborts on timeout',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.TCPMemoryPressures': CounterSpec(
        title='TCP memory pressure events',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.TCPBacklogDrop': CounterSpec(
        title='TCP backlog drops',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.TCPRcvQDrop': CounterSpec(
        title='TCP receive queue drops',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.TCPZeroWindowDrop': CounterSpec(
        title='TCP zero-window drops',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.TCPReqQFullDrop': CounterSpec(
        title='Full request queue drops',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.TCPFastOpenListenOverflow': CounterSpec(
        title='Fast Open listen overflows',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.TCPAbortOnData': CounterSpec(
        title='TCP aborts with pending data',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.TCPAbortOnClose': CounterSpec(
        title='TCP aborts on close',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.TCPAbortFailed': CounterSpec(
        title='Failed TCP aborts',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.TCPMinTTLDrop': CounterSpec(
        title='TCP minimum TTL drops',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.TCPDeferAcceptDrop': CounterSpec(
        title='Deferred accept drops',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.PAWSEstab': CounterSpec(
        title='Established PAWS rejections',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'TcpExt.SyncookiesSent': CounterSpec(
        title='SYN cookies sent',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.SyncookiesRecv': CounterSpec(
        title='SYN cookies received',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.SyncookiesFailed': CounterSpec(
        title='Invalid SYN cookies',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPFastRetrans': CounterSpec(
        title='Fast retransmissions',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPSlowStartRetrans': CounterSpec(
        title='Slow start retransmissions',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPLostRetransmit': CounterSpec(
        title='Lost retransmissions',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPSackRecovery': CounterSpec(
        title='SACK recovery events',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPRenoRecovery': CounterSpec(
        title='Reno recovery events',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPDSACKRecv': CounterSpec(
        title='Received duplicate SACKs',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPDSACKOldSent': CounterSpec(
        title='Duplicate SACKs for old data',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPDSACKOfoSent': CounterSpec(
        title='Duplicate SACKs for out-of-order data',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPOFOQueue': CounterSpec(
        title='Out-of-order queue insertions',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPOFODrop': CounterSpec(
        title='Out-of-order queue drops',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPOFOMerge': CounterSpec(
        title='Out-of-order queue merges',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPRcvCoalesce': CounterSpec(
        title='Receive coalescing events',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPAutoCorking': CounterSpec(
        title='Automatic corking events',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPOrigDataSent': CounterSpec(
        title='Original data segments sent',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPDelivered': CounterSpec(
        title='Delivered packets',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPDeliveredCE': CounterSpec(
        title='Delivered congestion-marked packets',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPKeepAlive': CounterSpec(
        title='Keepalive probes',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPWinProbe': CounterSpec(
        title='Window probes',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPWantZeroWindowAdv': CounterSpec(
        title='Requested zero-window advertisements',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPToZeroWindowAdv': CounterSpec(
        title='Transitions to zero-window advertisements',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPFromZeroWindowAdv': CounterSpec(
        title='Transitions from zero-window advertisements',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPSpuriousRTOs': CounterSpec(
        title='Spurious retransmission timeouts',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPFastOpenActive': CounterSpec(
        title='Active Fast Open successes',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPFastOpenPassive': CounterSpec(
        title='Passive Fast Open successes',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPFastOpenActiveFail': CounterSpec(
        title='Active Fast Open failures',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPFastOpenPassiveFail': CounterSpec(
        title='Passive Fast Open failures',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.TCPChallengeACK': CounterSpec(
        title='Challenge acknowledgements',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.DelayedACKs': CounterSpec(
        title='Delayed acknowledgements',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.DelayedACKLost': CounterSpec(
        title='Lost delayed acknowledgements',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'TcpExt.DelayedACKLocked': CounterSpec(
        title='Delayed acknowledgements while locked',
        group='TCP extensions',
        kind='counter',
        unit='events',
        concern=False,
    ),
    'Ip.InReceives': CounterSpec(
        title='Received IPv4 packets',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip.InDelivers': CounterSpec(
        title='Locally delivered IPv4 packets',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip.ForwDatagrams': CounterSpec(
        title='Forwarded IPv4 datagrams',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip.OutRequests': CounterSpec(
        title='IPv4 output requests',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip.ReasmReqds': CounterSpec(
        title='IPv4 reassembly requests',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip.ReasmOKs': CounterSpec(
        title='Successful IPv4 reassemblies',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip.FragOKs': CounterSpec(
        title='Successful IPv4 fragmentations',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip.FragCreates': CounterSpec(
        title='Created IPv4 fragments',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip6InReceives': CounterSpec(
        title='Received IPv6 packets',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip6InDelivers': CounterSpec(
        title='Locally delivered IPv6 packets',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip6OutForwDatagrams': CounterSpec(
        title='Forwarded IPv6 datagrams',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip6OutRequests': CounterSpec(
        title='IPv6 output requests',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip6ReasmReqds': CounterSpec(
        title='IPv6 reassembly requests',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip6ReasmOKs': CounterSpec(
        title='Successful IPv6 reassemblies',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip6FragOKs': CounterSpec(
        title='Successful IPv6 fragmentations',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip6FragCreates': CounterSpec(
        title='Created IPv6 fragments',
        group='IP',
        kind='counter',
        unit='packets',
        concern=False,
    ),
    'Ip.InHdrErrors': CounterSpec(
        title='IPv4 header errors',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip.InAddrErrors': CounterSpec(
        title='IPv4 address errors',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip.InUnknownProtos': CounterSpec(
        title='Unknown IPv4 protocols',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip.InDiscards': CounterSpec(
        title='Discarded IPv4 input',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip.OutDiscards': CounterSpec(
        title='Discarded IPv4 output',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip.OutNoRoutes': CounterSpec(
        title='IPv4 output without route',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip.ReasmFails': CounterSpec(
        title='IPv4 reassembly failures',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip.FragFails': CounterSpec(
        title='IPv4 fragmentation failures',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip6InHdrErrors': CounterSpec(
        title='IPv6 header errors',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip6InAddrErrors': CounterSpec(
        title='IPv6 address errors',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip6InUnknownProtos': CounterSpec(
        title='Unknown IPv6 protocols',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip6InDiscards': CounterSpec(
        title='Discarded IPv6 input',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip6OutDiscards': CounterSpec(
        title='Discarded IPv6 output',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip6OutNoRoutes': CounterSpec(
        title='IPv6 output without route',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip6ReasmFails': CounterSpec(
        title='IPv6 reassembly failures',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip6FragFails': CounterSpec(
        title='IPv6 fragmentation failures',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip6InTooBigErrors': CounterSpec(
        title='Oversized IPv6 input',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Ip6InTruncatedPkts': CounterSpec(
        title='Truncated IPv6 packets',
        group='IP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'IpExt.InOctets': CounterSpec(
        title='IPv4 input octets',
        group='IP',
        kind='counter',
        unit='bytes',
        concern=False,
    ),
    'IpExt.OutOctets': CounterSpec(
        title='IPv4 output octets',
        group='IP',
        kind='counter',
        unit='bytes',
        concern=False,
    ),
    'IpExt.InMcastOctets': CounterSpec(
        title='IPv4 multicast input octets',
        group='IP',
        kind='counter',
        unit='bytes',
        concern=False,
    ),
    'IpExt.OutMcastOctets': CounterSpec(
        title='IPv4 multicast output octets',
        group='IP',
        kind='counter',
        unit='bytes',
        concern=False,
    ),
    'IpExt.InBcastOctets': CounterSpec(
        title='IPv4 broadcast input octets',
        group='IP',
        kind='counter',
        unit='bytes',
        concern=False,
    ),
    'IpExt.OutBcastOctets': CounterSpec(
        title='IPv4 broadcast output octets',
        group='IP',
        kind='counter',
        unit='bytes',
        concern=False,
    ),
    'Ip6InOctets': CounterSpec(
        title='IPv6 input octets',
        group='IP',
        kind='counter',
        unit='bytes',
        concern=False,
    ),
    'Ip6OutOctets': CounterSpec(
        title='IPv6 output octets',
        group='IP',
        kind='counter',
        unit='bytes',
        concern=False,
    ),
    'Ip6InMcastOctets': CounterSpec(
        title='IPv6 multicast input octets',
        group='IP',
        kind='counter',
        unit='bytes',
        concern=False,
    ),
    'Ip6OutMcastOctets': CounterSpec(
        title='IPv6 multicast output octets',
        group='IP',
        kind='counter',
        unit='bytes',
        concern=False,
    ),
    'Icmp.InMsgs': CounterSpec(
        title='Received ICMP messages',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp.OutMsgs': CounterSpec(
        title='Transmitted ICMP messages',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp.InDestUnreachs': CounterSpec(
        title='Received destination unreachable messages',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp.OutDestUnreachs': CounterSpec(
        title='Sent destination unreachable messages',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp.InEchos': CounterSpec(
        title='Received echo requests',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp.OutEchos': CounterSpec(
        title='Sent echo requests',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp.InEchoReps': CounterSpec(
        title='Received echo replies',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp.OutEchoReps': CounterSpec(
        title='Sent echo replies',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp.InTimeExcds': CounterSpec(
        title='Received time exceeded messages',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp.OutTimeExcds': CounterSpec(
        title='Sent time exceeded messages',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp6InMsgs': CounterSpec(
        title='Received ICMPv6 messages',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp6OutMsgs': CounterSpec(
        title='Transmitted ICMPv6 messages',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp6InDestUnreachs': CounterSpec(
        title='Received IPv6 destination unreachable messages',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp6OutDestUnreachs': CounterSpec(
        title='Sent IPv6 destination unreachable messages',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp6InEchos': CounterSpec(
        title='Received IPv6 echo requests',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp6OutEchos': CounterSpec(
        title='Sent IPv6 echo requests',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp6InEchoReplies': CounterSpec(
        title='Received IPv6 echo replies',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp6OutEchoReplies': CounterSpec(
        title='Sent IPv6 echo replies',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp6InNeighborSolicits': CounterSpec(
        title='Received neighbor solicitations',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp6OutNeighborSolicits': CounterSpec(
        title='Sent neighbor solicitations',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp6InNeighborAdvertisements': CounterSpec(
        title='Received neighbor advertisements',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp6OutNeighborAdvertisements': CounterSpec(
        title='Sent neighbor advertisements',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp6InRouterAdvertisements': CounterSpec(
        title='Received router advertisements',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp6OutRouterSolicits': CounterSpec(
        title='Sent router solicitations',
        group='ICMP',
        kind='counter',
        unit='messages',
        concern=False,
    ),
    'Icmp.InErrors': CounterSpec(
        title='ICMP input errors',
        group='ICMP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Icmp.OutErrors': CounterSpec(
        title='ICMP output errors',
        group='ICMP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Icmp.InCsumErrors': CounterSpec(
        title='ICMP checksum errors',
        group='ICMP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Icmp6InErrors': CounterSpec(
        title='ICMPv6 input errors',
        group='ICMP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Icmp6OutErrors': CounterSpec(
        title='ICMPv6 output errors',
        group='ICMP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'Icmp6InCsumErrors': CounterSpec(
        title='ICMPv6 checksum errors',
        group='ICMP',
        kind='counter',
        unit='events',
        concern=True,
    ),
    'sockets.used': CounterSpec(
        title='Allocated socket structures',
        group='Socket pressure',
        kind='gauge',
        unit='sockets',
        concern=False,
    ),
    'RAW.inuse': CounterSpec(
        title='Raw IPv4 sockets',
        group='Socket pressure',
        kind='gauge',
        unit='sockets',
        concern=False,
    ),
    'RAW6.inuse': CounterSpec(
        title='Raw IPv6 sockets',
        group='Socket pressure',
        kind='gauge',
        unit='sockets',
        concern=False,
    ),
    'FRAG.inuse': CounterSpec(
        title='IPv4 fragment queues',
        group='Socket pressure',
        kind='gauge',
        unit='sockets',
        concern=False,
    ),
    'FRAG6.inuse': CounterSpec(
        title='IPv6 fragment queues',
        group='Socket pressure',
        kind='gauge',
        unit='sockets',
        concern=False,
    ),
    'FRAG.memory': CounterSpec(
        title='IPv4 fragment memory',
        group='Socket pressure',
        kind='gauge',
        unit='bytes',
        concern=False,
    ),
    'FRAG6.memory': CounterSpec(
        title='IPv6 fragment memory',
        group='Socket pressure',
        kind='gauge',
        unit='bytes',
        concern=False,
    ),
}

THEMES = {
    'nocturnal': {
        'accent': '67e8f9',
        'muted': '64748b',
        'good': '86efac',
        'warn': 'fbbf24',
        'bad': 'fb7185',
        'text': 'e2e8f0',
        'rx': '22d3ee',
        'tx': 'c4b5fd'
    },
    'forest': {
        'accent': 'a7f3d0',
        'muted': '647c69',
        'good': 'bef264',
        'warn': 'fde68a',
        'bad': 'fca5a5',
        'text': 'e2f5e9',
        'rx': '34d399',
        'tx': 'a3e635'
    },
    'amber': {
        'accent': 'fcd34d',
        'muted': '92764e',
        'good': 'd9f99d',
        'warn': 'fb923c',
        'bad': 'f87171',
        'text': 'fef3c7',
        'rx': 'fbbf24',
        'tx': 'fdba74'
    },
    'moon': {
        'accent': 'c7d2fe',
        'muted': '64748b',
        'good': 'a5f3fc',
        'warn': 'fde68a',
        'bad': 'fda4af',
        'text': 'f1f5f9',
        'rx': '93c5fd',
        'tx': 'ddd6fe'
    },
}


def counter_source(key):
    if key.startswith(('TcpExt.', 'IpExt.', 'MPTcpExt.')):
        return 'net/netstat'
    if key.startswith(('TCP6.', 'UDP6.', 'RAW6.', 'FRAG6.', 'UDPLITE6.')):
        return 'net/sockstat6'
    if key.startswith(('TCP.', 'UDP.', 'RAW.', 'FRAG.', 'UDPLITE.', 'sockets.')):
        return 'net/sockstat'
    if '.' not in key:
        return 'net/snmp6'
    return 'net/snmp'


def counter_delta(previous, current, elapsed):
    result = {}
    if elapsed <= 0:
        return result
    for key, value in current.items():
        spec = COUNTER_SPECS.get(key)
        if spec is None or spec.kind != 'counter':
            continue
        old = previous.get(key)
        if old is None or old < 0 or value < old:
            continue
        delta = value - old
        result[key] = {'delta': delta, 'rate': delta / elapsed}
    return result


def scope_of(value):
    ip = ipaddress.ip_address(value)
    if ip.is_unspecified:
        return 'wildcard'
    if ip.is_loopback:
        return 'loopback'
    if ip.is_multicast:
        return 'multicast'
    if ip.is_link_local:
        return 'link-local'
    if ip.is_global:
        return 'global'
    if ip.is_private:
        return 'private/reserved'
    return 'other'


def listener_inventory(connections):
    result = []
    for conn in connections:
        if conn.state != 'LISTEN' and not (conn.protocol == 'UDP' and conn.remote_port == 0):
            continue
        result.append({
            'protocol': conn.protocol,
            'family': conn.family,
            'address': conn.local_ip,
            'port': conn.local_port,
            'scope': scope_of(conn.local_ip),
            'owners': conn.owners,
            'inode': conn.inode,
        })
    return sorted(result, key=lambda row: (row['scope'], row['port'], row['family']))


def route_inventory(routes):
    groups = collections.defaultdict(list)
    for route in routes:
        groups[route['interface']].append(route)
    result = []
    for name, entries in sorted(groups.items()):
        defaults = [r for r in entries if ipaddress.ip_network(r['destination']).prefixlen == 0 and r['flags'] & 1 and not r['flags'] & 0x200]
        gateways = sorted({r['gateway'] for r in entries if not ipaddress.ip_address(r['gateway']).is_unspecified})
        result.append({
            'interface': name,
            'routes': len(entries),
            'defaults': defaults,
            'gateways': gateways
        })
    return result


def route_candidates(routes, destination):
    target = ipaddress.ip_address(destination)
    result = []
    for route in routes:
        network = ipaddress.ip_network(route['destination'])
        if not route['flags'] & 1 or route['flags'] & 0x200:
            continue
        if target.version != network.version or target not in network:
            continue
        result.append(route)
    return sorted(
        result,
        key=lambda r: (-ipaddress.ip_network(r['destination']).prefixlen, r['metric'])
    )


def namespace_inventory(root, limit, seconds):
    groups = collections.defaultdict(list)
    denied = 0
    scanned = 0
    truncated = False
    deadline = time.monotonic() + seconds
    with os.scandir(root) as entries:
        for entry in entries:
            if not entry.name.isdecimal():
                continue
            if scanned >= limit or time.monotonic() >= deadline:
                truncated = True
                break
            scanned += 1
            try:
                namespace = os.readlink(pathlib.Path(entry.path) / 'ns/net')
            except PermissionError:
                denied += 1
                continue
            except OSError:
                continue
            groups[namespace].append(int(entry.name))
    return {
        'groups': [
            {'namespace': name, 'pids': sorted(pids)} for name,
            pids in sorted(groups.items())
        ],
        'scanned': scanned,
        'denied': denied,
        'truncated': truncated
    }


def top_endpoints(connections, limit):
    counts = collections.Counter((c.remote_ip, c.remote_port) for c in connections if c.remote_port)
    return [
        {'address': host, 'port': port, 'count': count} for (host, port),
        count in counts.most_common(limit)
    ]


def socket_analytics(connections, limit):
    queues = sorted(connections, key=lambda c: c.rx_queue + c.tx_queue, reverse=True)
    return {
        'protocols': dict(collections.Counter(f'{c.protocol}{c.family}' for c in connections)),
        'scopes': dict(collections.Counter(scope_of(c.local_ip) for c in connections)),
        'listeners': listener_inventory(connections),
        'endpoints': top_endpoints(connections, limit),
        'queues': [{
            'inode': c.inode,
            'address': c.local_ip,
            'port': c.local_port,
            'rx': c.rx_queue,
            'tx': c.tx_queue,
            'state': c.state
        } for c in queues[:limit] if c.rx_queue or c.tx_queue],
    }


class ObservatoryHistory(History):
    def __init__(self, capacity):
        super().__init__()
        self.capacity = capacity
        self.samples = collections.deque(maxlen=capacity)
        self.previous_counters = {}
        self.counter_time = None
        self.previous_namespace = None
        self.previous_states = {}

    def update(self, snapshot):
        if snapshot['namespace'] != self.previous_namespace:
            self.previous = None
            self.interfaces = None
            self.previous_counters = {}
            self.previous_states = {}
            self.samples.clear()
        self.previous_namespace = snapshot['namespace']
        super().update(snapshot)
        now = time.monotonic()
        valid = {
            key: value for key,
            value in snapshot['counters'].items() if snapshot['sources'].get(counter_source(key)) == 'complete'
        }
        delta = counter_delta(
            self.previous_counters,
            valid,
            now - self.counter_time
        ) if self.counter_time is not None else {}
        self.previous_counters = valid
        self.counter_time = now
        snapshot['counter_deltas'] = delta
        snapshot['signals'] = [
            {'counter': key, 'title': COUNTER_SPECS[key].title, **value} for key,
            value in delta.items() if COUNTER_SPECS[key].concern and value['delta'] > 0
        ]
        complete = all(
            v == 'complete' for k,
            v in snapshot['sources'].items() if k.startswith(('net/tcp', 'net/udp'))
        )
        current = collections.defaultdict(set)
        if complete:
            for conn in snapshot['connections']:
                if conn.inode:
                    current[conn.identity()].add(conn.state)
        transitions = collections.Counter()
        for identity in current.keys() & self.previous_states.keys():
            before = self.previous_states[identity]
            after = current[identity]
            if len(before) == len(after) == 1 and before != after:
                transitions[(next(iter(before)), next(iter(after)))] += 1
        self.previous_states = current
        snapshot['transition_matrix'] = [
            {'from': a, 'to': b, 'count': count} for (a, b),
            count in transitions.most_common()
        ]
        rates = snapshot['rates']
        sample = {
            'sockets': len(snapshot['connections']) if complete else None,
            'rx': sum(v['rx_bytes'] for v in rates.values()) if rates and all('rx_bytes' in v for v in rates.values()) else None,
            'tx': sum(v['tx_bytes'] for v in rates.values()) if rates and all('tx_bytes' in v for v in rates.values()) else None
        }
        self.samples.append(sample)
        snapshot['history'] = list(self.samples)


def sparkline(values, width):
    values = list(values)[-width:]
    peak = max((v for v in values if v is not None), default=0)
    glyphs = '▁▂▃▄▅▆▇█'
    return ''.join('·' if v is None else glyphs[min(7, int(7 * v / peak))] if peak else glyphs[0] for v in values)


def human_rate(value):
    if value is None:
        return 'unknown'
    for unit in ('B/s', 'KiB/s', 'MiB/s', 'GiB/s', 'TiB/s'):
        if value < 1024 or unit == 'TiB/s':
            return f'{value:,.1f} {unit}'
        value /= 1024


class Palette:
    def __init__(self, theme, enabled):
        self.colors = THEMES[theme]
        self.enabled = enabled

    def paint(self, value, role):
        value = clean(value)
        if not self.enabled:
            return value
        color = self.colors[role]
        rgb = tuple(int(color[i:i + 2], 16) for i in (0, 2, 4))
        return f'\033[38;2;{rgb[0]};{rgb[1]};{rgb[2]}m{value}\033[0m'


class Observatory:
    def __init__(self, args):
        self.args = args
        self.width = min(220, max(30, shutil.get_terminal_size((100, 30)).columns))
        self.height = max(10, shutil.get_terminal_size((100, 30)).lines)
        self.palette = Palette(
            args.theme,
            sys.stdout.isatty() and not args.no_color and not args.output
        )
        self.lines = []

    def line(self, text='', role='text'):
        self.lines.append(self.palette.paint(clean(text)[:self.width], role))

    def section(self, title):
        self.line()
        self.line(title.upper(), 'accent')
        self.line('─' * self.width, 'muted')

    def bar(self, label, value, maximum, role):
        width = max(1, min(48, self.width - 30))
        filled = round(width * value / maximum) if maximum else 0
        self.line(f'{label:<16} {"━" * filled}{"·" * (width-filled)} {value:>6}', role)

    def traffic(self, snapshot):
        self.section('Traffic observatory')
        history = snapshot.get('history', [])
        for key, label in [('rx', 'Ingress'), ('tx', 'Egress'), ('sockets', 'Sockets')]:
            values = [sample[key] for sample in history]
            latest = values[-1] if values else None
            label_value = human_rate(latest) if key != 'sockets' else str(latest) if latest is not None else 'unknown'
            self.line(
                f'{label:<9} {sparkline(values, max(1,self.width-30)):<12} {label_value}',
                key if key != 'sockets' else 'accent'
            )
        if len(history) > 1:
            canvas = TrafficCanvas(min(self.width - 4, 100), 4)
            for row in canvas.plot([sample['rx'] for sample in history]):
                self.line(row, 'rx')
        for name, rates in sorted(snapshot.get('rates', {}).items()):
            self.line(f'{name:<12} RX {human_rate(rates.get("rx_bytes")):<18} TX {human_rate(rates.get("tx_bytes"))}')

    def states(self, snapshot):
        self.section('Socket constellation')
        counts = summary(snapshot)
        for state, count in counts.most_common():
            self.bar(
                state,
                count,
                max(counts.values()),
                'good' if state == 'LISTEN' else 'warn' if state == 'CLOSE_WAIT' else 'accent'
            )
        if not counts:
            self.line('No matching sockets observed', 'muted')
        for row in snapshot.get('transition_matrix', []):
            self.line(f'{row["from"]} → {row["to"]}  {row["count"]}', 'muted')

    def topology(self, snapshot):
        self.section('Routing topology')
        for row in snapshot['topology'][:self.args.limit]:
            self.line(f'┌─ {row["interface"]}  ·  {row["routes"]} routes', 'accent')
            for gateway in row['gateways'][:self.args.limit]:
                self.line(f'├── gateway {gateway}')
            for route in row['defaults'][:self.args.limit]:
                self.line(
                    f'└── {route["destination"]} via {route["gateway"]} metric {route["metric"]}',
                    'muted'
                )

    def exposure(self, snapshot):
        self.section('Listener bindings')
        for row in snapshot['analytics']['listeners'][:self.args.limit]:
            host = f'[{row["address"]}]' if row['family'] == 6 else row['address']
            self.line(
                f'{row["protocol"]}{row["family"]} {host}:{row["port"]}  {row["scope"]}',
                'warn' if row['scope'] == 'wildcard' else 'text'
            )
        self.line('Binding scope is not a firewall or reachability test.', 'muted')

    def signals(self, snapshot):
        self.section('Kernel signals')
        for signal in snapshot.get('signals', [])[:self.args.limit]:
            self.line(
                f'{signal["title"]}: +{signal["delta"]} ({signal["rate"]:.2f}/s)',
                'warn'
            )
        if not snapshot.get('signals'):
            self.line(
                'No monitored counter increases detected; baseline may be absent.',
                'muted'
            )

    def render(self, snapshot):
        self.line('P Y T H O N   R O U T E S   /   ' + VERSION, 'accent')
        self.line('N O C T U R N A L   N E T W O R K   O B S E R V A T O R Y', 'muted')
        self.line(
            f'{snapshot["namespace"] or "namespace unknown"}  ·  {snapshot["duration"]*1000:.1f} ms  ·  {"COMPLETE" if snapshot["complete"] else "INCOMPLETE"}',
            'good' if snapshot['complete'] else 'warn'
        )
        self.traffic(snapshot)
        self.states(snapshot)
        self.topology(snapshot)
        self.exposure(snapshot)
        self.signals(snapshot)
        for issue in snapshot['issues']:
            self.line(issue, 'warn')
        return '\n'.join(self.lines)


def enrich(snapshot, args):
    snapshot['socket_filters'] = bool(args.protocol or args.ipv4 or args.ipv6 or args.port or args.local_ip or args.remote_ip or args.states)
    snapshot['analytics'] = socket_analytics(snapshot['connections'], args.limit)
    snapshot['topology'] = route_inventory(snapshot['routes'])
    if args.destination:
        snapshot['route_candidates'] = route_candidates(snapshot['routes'], args.destination)
    if args.namespaces:
        try:
            snapshot['namespaces'] = namespace_inventory(
                args.proc,
                args.namespace_limit,
                args.scan_seconds
            )
        except OSError as exc:
            snapshot['namespaces'] = {'error': clean(exc)}
    return snapshot



@dataclasses.dataclass(frozen=True)
class InterfaceAddress:
    interface: str
    address: str
    prefix: int
    scope: int
    flags: int


@dataclasses.dataclass(frozen=True)
class Neighbor:
    address: str
    interface: str
    hardware: str
    flags: int
    hardware_type: int


@dataclasses.dataclass(frozen=True)
class UnixSocket:
    inode: int
    kind: int
    state: int
    flags: int
    references: int
    path: str


def parse_ipv6_interface(line):
    fields = line.split()
    if len(fields) != 6:
        raise ValueError('invalid IPv6 interface row')
    address = str(ipaddress.IPv6Address(bytes.fromhex(fields[0])))
    prefix = int(fields[2], 16)
    if not 0 <= prefix <= 128:
        raise ValueError('invalid prefix length')
    return InterfaceAddress(
        fields[5],
        address,
        prefix,
        int(fields[3], 16),
        int(fields[4], 16)
    )


def parse_neighbor(line):
    fields = line.split()
    if len(fields) != 6:
        raise ValueError('invalid ARP row')
    address = str(ipaddress.IPv4Address(fields[0]))
    return Neighbor(
        address,
        fields[5],
        fields[3],
        int(fields[2], 16),
        int(fields[1], 16)
    )


def parse_unix_socket(line):
    fields = line.split(maxsplit=7)
    if len(fields) < 7:
        raise ValueError('invalid UNIX socket row')
    return UnixSocket(
        int(fields[6]),
        int(fields[4], 16),
        int(fields[5], 16),
        int(fields[3], 16),
        int(fields[1], 16),
        fields[7] if len(fields) == 8 else ''
    )


class ExtendedCollector(Collector):
    def parsed_rows(self, source, parser, header=False):
        rows = self.lines(source)
        if header:
            next(rows, None)
        result = []
        for row in rows:
            if len(result) >= self.args.max_connections:
                self.problem(source, 'row budget exceeded')
                break
            try:
                result.append(parser(row))
            except (ValueError, IndexError) as exc:
                self.problem(source, exc)
        return result

    def collect(self):
        snapshot = super().collect()
        if self.args.details:
            snapshot['ipv6_addresses'] = self.parsed_rows('net/if_inet6', parse_ipv6_interface)
            snapshot['neighbors'] = self.parsed_rows('net/arp', parse_neighbor, True)
            snapshot['unix_sockets'] = self.parsed_rows('net/unix', parse_unix_socket, True)
            snapshot['link_details'] = self.link_details(snapshot['interfaces'])
        snapshot['complete'] = all(v == 'complete' for v in self.sources.values())
        return snapshot

    def link_details(self, interfaces):
        result = {}
        root = pathlib.Path(self.args.sys) / 'class/net'
        for name in interfaces:
            if name in ('.', '..') or '/' in name:
                continue
            fields = {}
            for field in (
                'operstate',
                'mtu',
                'ifindex',
                'type',
                'carrier',
                'speed',
                'duplex',
                'address'
            ):
                try:
                    with (root / name / field).open() as stream:
                        value = stream.read(256).strip()
                    fields[field] = clean(value)
                except OSError:
                    fields[field] = None
            result[name] = fields
        return result


class TrafficCanvas:
    def __init__(self, width, height):
        self.width = max(8, width)
        self.height = max(3, height)

    def plot(self, values):
        values = list(values)[-self.width:]
        maximum = max((value for value in values if value is not None), default=0)
        grid = [[' ' for _ in values] for _ in range(self.height)]
        for x, value in enumerate(values):
            if value is None:
                grid[-1][x] = '·'
                continue
            level = round((self.height - 1) * value / maximum) if maximum else 0
            for y in range(self.height - level, self.height):
                grid[y][x] = '│'
            grid[self.height - 1 - level][x] = '●'
        return [''.join(row) for row in grid]


def render_details(snapshot, args):
    lines = []
    if args.destination:
        lines.append('ROUTE CANDIDATES (not policy routing lookup)')
        for route in snapshot.get('route_candidates', [])[:args.limit]:
            lines.append(f'{route["destination"]} via {route["gateway"]} dev {clean(route["interface"])} metric {route["metric"]}')
    if args.namespaces:
        lines.append('VISIBLE NETWORK NAMESPACES (inventory only)')
        inventory = snapshot.get('namespaces', {})
        if 'error' in inventory:
            lines.append(inventory['error'])
        else:
            lines.append(f'Scanned {inventory["scanned"]}; denied {inventory["denied"]}; truncated {inventory["truncated"]}')
            for group in inventory.get('groups', [])[:args.limit]:
                lines.append(f'{clean(group["namespace"])}  {len(group["pids"])} visible processes')
    if args.details:
        lines.append('LINK DETAILS')
        for name, fields in snapshot.get('link_details', {}).items():
            lines.append(f'{clean(name)}  ' + '  '.join(
                f'{key}={value if value is not None else "unknown"}' for key,
                value in fields.items()
            ))
        lines.append('IPV6 INTERFACE ADDRESSES')
        for row in snapshot.get('ipv6_addresses', [])[:args.limit]:
            lines.append(f'{clean(row.interface)} {row.address}/{row.prefix} scope={row.scope:x}')
        lines.append('ARP NEIGHBORS')
        for row in snapshot.get('neighbors', [])[:args.limit]:
            lines.append(f'{row.address} {clean(row.interface)} {clean(row.hardware)} flags={row.flags:x}')
        lines.append('UNIX SOCKETS')
        for row in snapshot.get('unix_sockets', [])[:args.limit]:
            lines.append(f'{row.inode} type={row.kind} state={row.state} {clean(row.path)}')
    return '\n'.join(lines)


def catalog_report(group=None):
    lines = ['KERNEL COUNTER CATALOG', 'Counter names are kernel-version dependent.']
    for key, spec in sorted(
        COUNTER_SPECS.items(),
        key=lambda item: (item[1].group, item[0])
    ):
        if group and group.casefold() not in spec.group.casefold():
            continue
        lines.append(f'{key:<38} {spec.kind:<8} {spec.unit:<10} {spec.title}')
    return '\n'.join(lines)




def route_identity(route):
    return (
        route['family'],
        route['interface'],
        route['destination'],
        route['gateway'],
        route['metric'],
        route['flags'],
        route.get('source', ''),
    )


def listener_identity(row):
    return (
        row['family'],
        row['protocol'],
        row['address'],
        row['port'],
    )


def inventory_difference(previous, current, identity):
    old = {identity(row): row for row in previous}
    new = {identity(row): row for row in current}
    return {
        'added': [new[key] for key in sorted(new.keys() - old.keys())],
        'removed': [old[key] for key in sorted(old.keys() - new.keys())],
    }


def read_baseline(path, budget):
    with open(path, 'rb') as stream:
        data = stream.read(budget + 1)
    if len(data) > budget:
        raise ValueError('baseline exceeds byte budget')
    baseline = json.loads(data)
    if not isinstance(baseline, dict):
        raise ValueError('baseline must be a JSON object')
    if baseline.get('version') != VERSION:
        raise ValueError('baseline must use the current snapshot version')
    for key in ('routes', 'analytics', 'sources', 'namespace'):
        if key not in baseline:
            raise ValueError(f'baseline missing {key}')
    return baseline


def compare_inventory(previous, current):
    result = {}
    if not current['namespace'] or previous['namespace'] != current['namespace']:
        return {'status': 'unavailable', 'reason': 'network namespace mismatch or unknown'}
    for name, sources, old_rows, new_rows, identity in (
        (
            'routes',
            ('net/route', 'net/ipv6_route'),
            previous['routes'],
            current['routes'],
            route_identity,
        ),
        (
            'listeners',
            ('net/tcp', 'net/tcp6', 'net/udp', 'net/udp6'),
            previous['analytics']['listeners'],
            current['analytics']['listeners'],
            listener_identity,
        ),
    ):
        complete = all(
            snapshot['sources'].get(source) == 'complete'
            for snapshot in (previous, current)
            for source in sources
        )
        if name == 'listeners' and (previous.get('socket_filters', True) or current.get('socket_filters', True)):
            complete = False
        if complete:
            result[name] = inventory_difference(old_rows, new_rows, identity)
        else:
            result[name] = {'status': 'unavailable', 'reason': 'incomplete source coverage'}
    return result


def render_drift(drift):
    lines = ['INVENTORY DRIFT']
    if drift.get('status') == 'unavailable':
        lines.append(drift['reason'])
        return '\n'.join(lines)
    for name, changes in drift.items():
        if changes.get('status') == 'unavailable':
            lines.append(f'{name}: {changes["reason"]}')
            continue
        for direction in ('added', 'removed'):
            rows = changes[direction]
            lines.append(f'{name} {direction}: {len(rows)}')
            for row in rows[:20]:
                if name == 'routes':
                    label = f'{row["destination"]} via {row["gateway"]} dev {row["interface"]}'
                else:
                    label = f'{row["protocol"]}{row["family"]} {row["address"]}:{row["port"]}'
                lines.append('  ' + clean(label))
    return '\n'.join(lines)


if __name__ == '__main__':
    sys.exit(main())
