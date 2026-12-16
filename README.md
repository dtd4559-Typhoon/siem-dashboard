# SIEM Dashboard

**SOC lab 03 / 03** · Python 3.10+ and JavaScript · Offline · Synthetic data

Two alerts both contain five failed SSH sign-ins. One includes an accepted password. The other starts after the last packet in the capture. This dashboard joins the evidence and lets an analyst decide which case to escalate.

![Sequence of the fifth failure, the next connection and an accepted password](evidence.svg)

## Try the dashboard

Download [demo.html](demo.html) using GitHub’s **Download raw file** button, then open the saved file in a browser. The sample runs locally with no server, accounts or third-party libraries.

To rebuild it from the included JSON reports, run these commands in this folder.

```sh
python dashboard.py
python -m unittest discover -v
```

Open `output/index.html`. The same cases are available in `output/incidents.json`.

1. Select **SSH-008** and switch between **Auth log** and **Network**. The sixth connection starts from port 54106. Match it to line 9 of the SSH log.
2. Select **SSH-015**. The last selected packet precedes the first backup failure. The capture cannot tell you whether those connections occurred.
3. Select **Review decision**. Choose a disposition, cite evidence, and name a fact you still need. **Save and export** downloads a JSON handoff containing the decision, notes, UTC review time, timeline, source fingerprints and rule settings. Decisions in the page clear on reload. Nothing is sent.

## Example analyst handoff

| Case | Supported finding | Suggested decision and next check |
| --- | --- | --- |
| SSH-008 · High | Five failures for `deploy` on `jump-01`, then an accepted password from 203.0.113.42. Frames 31 and 34 support the connection. Line 9 establishes the outcome. | **Escalate for verification.** Check the deployment owner, approved maintenance window and post-login activity. Authorization is unresolved. |
| SSH-015 · Medium | Five failures for invalid account `backup` on `files-02`. The last selected packet is at 09:14:59 UTC. These failures begin at 09:16:31. | **Monitor and request coverage.** Look for a stale scheduled job and obtain a later capture or firewall logs. |

## How correlation works

[`dashboard.py`](dashboard.py) checks the report versions and indexes client-initiated TCP connections to port 22 by source IP, source port and destination IP. [The asset map](sample-assets.json) translates the log hostname to the destination address. For each authentication event it picks the closest preceding connection start within 15 seconds, including both boundaries. Matching frames appear once in each case. A successful login on the same alert determines priority even if the capture is missing.

Run `python dashboard.py --lookback 1 --out output/narrow`. The high-priority case loses all six flow matches. The SSH login evidence remains intact. A short match window, clock drift, address translation or an incomplete packet capture can all reduce the number of matches.

## Run the three labs together

With all three repositories side by side, run these commands **from this repository**. Replace `python` with `py` if needed on Windows.

```sh
python ../ssh-brute-force-detector/detect.py --out output/ssh.json
python ../network-traffic-analyzer/analyze.py --out output/traffic.json
python dashboard.py --ssh output/ssh.json --traffic output/traffic.json --assets sample-assets.json
```

The dashboard reads [sample-ssh.json](sample-ssh.json) and [sample-traffic.json](sample-traffic.json) by default. They are the unfiltered outputs of the companion labs. Use a matching asset map when supplying your own reports. Keep original logs private. Generated pages and handoffs can contain account names and IP addresses.

This small batch exercise has no live collection, persistent case database or automated containment. Matching a connection supports a timeline. It cannot identify the human behind the keyboard.

## Project notes

Part of a three-lab security operations study. The project idea comes from [CarterPerez-dev’s Cybersecurity Projects](https://github.com/CarterPerez-dev/Cybersecurity-Projects#projects). This implementation, its synthetic evidence and its tests were developed with OpenAI Codex. No upstream source code or production records are included.

[SSH detection](https://github.com/dtd4559-Typhoon/ssh-brute-force-detector) · [Packet analysis](https://github.com/dtd4559-Typhoon/network-traffic-analyzer) · [SIEM dashboard](https://github.com/dtd4559-Typhoon/siem-dashboard)
