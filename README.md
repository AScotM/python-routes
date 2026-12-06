# Python Routes 4.0 — Nocturnal Network Observatory

Read-only Linux network diagnostics and terminal art-technology. GPLv3. Python 3.12+ target, standard library only.

## Run

```sh
python3 main.py
python3 main.py --observatory --watch 2
python3 main.py --observatory --watch 1 --theme moon --frames 30
sudo python3 main.py --listen --processes
python3 main.py --details --namespaces
python3 main.py --destination 192.0.2.1
python3 main.py --catalog TCP
python3 main.py --json --output baseline.json
python3 main.py --baseline baseline.json
python3 main.py --csv --output sockets.csv
python3 main.py --prometheus
python3 main.py --prometheus-export 9090
python3 -m unittest -v
```

## Design

The original v3 collector and CLI remain the foundation. The observatory adds four truecolor themes (nocturnal, forest, amber, moon), state bars, traffic sparklines and a scrolling history plot refreshed on each sample. Graphs represent measured telemetry, not generated traffic. The first rate sample is unknown. Use a larger terminal for the full report; the report can scroll vertically. `--no-color` disables ANSI colors. `--frames` limits watch iterations. `--history-size` bounds retained aggregate samples (default 120, maximum 3600).

Socket identities, process ownership, routes, interface counters and protocol statistics are read from procfs. Process scanning is opt-in. The extended `--details` view includes IPv6 interface addresses, ARP entries, UNIX sockets and available sysfs link attributes. `--namespaces` inventories visible network namespace IDs and PIDs; it does not enter other namespaces. `--destination` lists candidate routes by prefix length and metric, not the result of a policy-routing lookup. Binding scope does not establish firewall exposure or reachability.

The 167-entry typed counter catalog distinguishes counters from gauges. Rates are computed only for known monotonic counters from complete sources, and decreases are suppressed. Signals indicate observed counter increases, not a diagnosis of attack or failure. Socket history retains the previous identity set and bounded aggregate samples, not full historical snapshots. Inventory drift compares route and listener sets against a version 4 JSON baseline in the same reported namespace; use unfiltered snapshots. Namespace IDs alone do not prove host or boot identity, so compare snapshots from the same running host. Duplicate listener bindings are collapsed in drift comparisons.

## Operational notes

Filters apply to sockets only. Both TCP and UDP are collected by default. Collection is best effort, not an atomic kernel snapshot. `--max-connections`, `--max-bytes`, `--max-fds`, `--scan-seconds` and `--namespace-limit` bound collection; deadlines are cooperative, not hard I/O timeouts. `--limit` limits displayed rows and selected analytics. `--proc` and `--sys` permit fixture roots; sysfs attributes may not correspond to a custom procfs root. Missing optional sysfs attributes are null. Incomplete one-shot collections return 2; runtime errors return 1. JSON exports contain collection status; CSV contains socket records only. Output files are replaced atomically. Watch mode overwrites output files with the latest sample. The HTTP exporter is single-threaded, loopback by default, unauthenticated and without TLS; do not expose to untrusted networks. It exports collection status and socket counts, not every analytical field. Each scrape collects fresh data.

## Verification

19 regression tests and live procfs smoke tests on Python 3.13.5. Python 3.12 syntax compatibility checked by AST parsing; deployment on CentOS Stream 10, long-running performance and exporter HTTP behavior are not independently validated. `preview.txt` contains two actual local samples; local addresses and ports are environment-specific.
