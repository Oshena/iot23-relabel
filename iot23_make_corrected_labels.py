#!/usr/bin/env python3
"""
Regenerate the corrected IoT-23 labels from the original files
================================================================
Applies the pre-specified scan signature of the audit described in the paper and
relabels as malicious every BENIGN flow that carries it. All other labels are
left unchanged.

Scan signature (all must hold):
  1. sent by the capture's infected host (the host that originates most
     malicious-labeled flows in that capture)
  2. proto == tcp and conn_state == S0
  3. zero payload in both directions (orig_bytes and resp_bytes are 0 or '-')
  4. its destination port is horizontally scanned in that capture: the infected
     host sent flows satisfying 1-3 to at least --min-dests distinct destination
     IPs on that port (default 1,000)

Two passes per capture file: pass 1 finds the infected host and the scanned
ports; pass 2 writes the output.

Output modes (--mode)
  uids  (default) one gzip-compressed CSV per capture listing the Zeek uid of
        every relabeled flow: relabeled_<capture>.csv.gz  (columns: uid,port)
  full  a corrected copy of each conn.log.labeled with the label set to
        'Malicious', the detailed-label set to 'PartOfAHorizontalPortScan', and
        an extra last column 'audit_relabeled' (1 = changed by this script,
        0 = original label). Needs as much disk space as the input.

Only the Python standard library is used; files are streamed line by line.

Usage
  python iot23_make_corrected_labels.py --root C:\\data\\IoT-23 --out corrected
  python iot23_make_corrected_labels.py --root C:\\data\\IoT-23 --out corrected --mode full
"""

import argparse
import csv
import gzip
import os
import sys
from collections import Counter, defaultdict

LOG_NAME = "conn.log.labeled"
NEEDED = ("uid", "id.orig_h", "id.resp_h", "id.resp_p", "proto", "conn_state",
          "orig_bytes", "resp_bytes", "label")


def split_row(line, n):
    """IoT-23 separates its last three columns with spaces instead of tabs."""
    parts = line.rstrip("\n").split("\t")
    if len(parts) < n:
        parts = parts[:-1] + parts[-1].split()
    return parts


def capture_name(path):
    parent = os.path.basename(os.path.dirname(path))
    return os.path.basename(os.path.dirname(os.path.dirname(path))) if parent.lower() == "bro" else parent


def zero(v):
    return v in ("-", "0", "")


def rows(path):
    """Yield (fields, index, parts, raw_line); header lines give parts=None."""
    fields, ix = None, None
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("#"):
                if line.startswith("#fields"):
                    fields = line.split()[1:]
                    ix = {f: fields.index(f) for f in NEEDED}
                yield fields, ix, None, line
                continue
            if fields is None:
                yield fields, ix, None, line
                continue
            p = split_row(line, len(fields))
            yield fields, ix, (p if len(p) == len(fields) else None), line


def is_candidate(p, ix, host):
    return (p[ix["id.orig_h"]] == host and p[ix["proto"]] == "tcp" and p[ix["conn_state"]] == "S0"
            and zero(p[ix["orig_bytes"]]) and zero(p[ix["resp_bytes"]]))


def first_pass(path, min_dests):
    mal_hosts = Counter()
    for _, ix, p, _ in rows(path):
        if p is not None and p[ix["label"]].strip().lower() == "malicious":
            mal_hosts[p[ix["id.orig_h"]]] += 1
    if not mal_hosts:
        return None, set()
    host = mal_hosts.most_common(1)[0][0]
    dests = defaultdict(set)
    for _, ix, p, _ in rows(path):
        if p is not None and is_candidate(p, ix, host):
            s = dests[p[ix["id.resp_p"]]]
            if len(s) < min_dests:
                s.add(p[ix["id.resp_h"]])
    return host, {port for port, s in dests.items() if len(s) >= min_dests}


def write_uids(path, host, scanned, out_file):
    n = 0
    with gzip.open(out_file, "wt", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["uid", "port"])
        for _, ix, p, _ in rows(path):
            if (p is not None and p[ix["label"]].strip().lower() == "benign"
                    and is_candidate(p, ix, host) and p[ix["id.resp_p"]] in scanned):
                w.writerow([p[ix["uid"]], p[ix["id.resp_p"]]])
                n += 1
    return n


def write_full(path, host, scanned, out_file):
    n = 0
    with open(out_file, "w", encoding="utf-8", newline="\n") as out:
        for fields, ix, p, line in rows(path):
            if p is None:
                if line.startswith("#fields") or line.startswith("#types"):
                    line = line.rstrip("\n") + ("\taudit_relabeled\n" if line.startswith("#fields") else "\tcount\n")
                out.write(line)
                continue
            changed = (p[ix["label"]].strip().lower() == "benign" and is_candidate(p, ix, host)
                       and p[ix["id.resp_p"]] in scanned)
            if changed:
                p[ix["label"]] = "Malicious"
                if "detailed-label" in fields:
                    p[fields.index("detailed-label")] = "PartOfAHorizontalPortScan"
                n += 1
            out.write("\t".join(p) + ("\t1\n" if changed else "\t0\n"))
    return n


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", required=True, help="IoT-23 root directory")
    ap.add_argument("--out", default="corrected_labels")
    ap.add_argument("--mode", choices=("uids", "full"), default="uids")
    ap.add_argument("--min-dests", type=int, default=1000)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    paths = sorted(os.path.join(d, f) for d, _, fs in os.walk(args.root) for f in fs if f == LOG_NAME)
    if not paths:
        sys.exit(f"No '{LOG_NAME}' files under {args.root}")
    summary = []
    for path in paths:
        name = capture_name(path)
        if "malware" not in name.lower():
            continue
        host, scanned = first_pass(path, args.min_dests)
        if host is None:
            summary.append((name, "-", "", 0))
            continue
        if args.mode == "uids":
            n = write_uids(path, host, scanned, os.path.join(args.out, f"relabeled_{name}.csv.gz"))
        else:
            n = write_full(path, host, scanned, os.path.join(args.out, f"{name}.conn.log.labeled"))
        summary.append((name, host, " ".join(sorted(scanned)), n))
        print(f"  {name}: infected host {host}, scanned ports [{' '.join(sorted(scanned))}], "
              f"relabeled {n:,}", file=sys.stderr)

    with open(os.path.join(args.out, "relabel_summary.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["capture", "infected_host", "scanned_ports", "relabeled_flows"])
        w.writerows(summary)
    total = sum(r[3] for r in summary)
    print(f"\nTotal relabeled benign -> malicious: {total:,}")


if __name__ == "__main__":
    main()
