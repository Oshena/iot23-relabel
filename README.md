# iot23-relabel

Regenerates the corrected labels of the IoT-23 dataset described in:

R. J. Atwah, "Hidden in the Benign Class: A Packet-Verified Audit of Label Errors in the IoT-23 Dataset and Their Impact on Machine-Learning Intrusion Detection," submitted to *IEEE Access*, 2026.

In the malware captures of IoT-23, 30.2 million benign-labeled flows (97.8% of benign flows in those captures) are horizontal scans from the infected host. This script finds them with the paper's pre-specified scan signature and relabels them as malicious. All other labels are unchanged.

This repository contains **code only**. It does not contain or redistribute any IoT-23 data. Download IoT-23 from its creators (Stratosphere Laboratory, CTU Prague; Zenodo record 10.5281/zenodo.4743746, CC BY 4.0) and cite their dataset.

## Scan signature

A benign-labeled flow is relabeled if all of the following hold:

1. it is sent by the capture's infected host (the host that originates most malicious-labeled flows in that capture);
2. `proto == tcp` and `conn_state == S0` (the connection attempt was never answered);
3. zero payload in both directions (`orig_bytes` and `resp_bytes` are 0 or `-`);
4. its destination port is horizontally scanned in that capture: the infected host sent flows meeting 1–3 to at least 1,000 distinct destination IPs on that port (`--min-dests`).

## Requirements

Python 3.8 or later. Only the standard library is used.

## Usage

```
python iot23_make_corrected_labels.py --root C:\data\IoT-23 --out corrected
```

`--root` is the folder that contains the IoT-23 capture folders (with their `conn.log.labeled` files).

Output modes (`--mode`):

- `uids` (default): one file per capture, `relabeled_<capture>.csv.gz`, listing the Zeek `uid` of every relabeled flow.
- `full`: a corrected copy of each `conn.log.labeled`, with the label set to `Malicious`, the detailed label set to `PartOfAHorizontalPortScan`, and an extra last column `audit_relabeled` (1 = changed by this script, 0 = original label). Needs as much free disk space as the input.

Files are read line by line, so memory use stays small.

## Other analysis scripts

The other analysis scripts used in the paper are available from the author on reasonable request (rjatwah@uj.edu.sa).

## License

MIT (code only). IoT-23 itself is distributed by its creators under CC BY 4.0.
