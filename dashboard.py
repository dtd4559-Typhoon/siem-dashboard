"""Build a standalone HTML incident queue from SSH and network evidence."""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
from ipaddress import ip_address
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def utc(value):
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("timestamps must include a UTC offset")
    return stamp.astimezone(timezone.utc)


def flow_index(flows):
    """Only match client-initiated TCP/22 with a captured first SYN."""
    index = defaultdict(list)
    for flow in flows:
        if flow["protocol"] != "TCP" or flow["dport"] != 22 or not flow["initial_syn"]:
            continue
        key = str(ip_address(flow["src"])), flow["sport"], str(ip_address(flow["dst"]))
        index[key].append((utc(flow["first"]), flow))
    return index


def correlate(auth, net, assets, tolerance=15):
    if auth["schema"] != "ssh.v1" or net["schema"] != "traffic.v1":
        raise ValueError("expected ssh.v1 and traffic.v1 reports")
    if tolerance < 0:
        raise ValueError("lookback must be zero or greater")
    hosts = {name.lower(): str(ip_address(ip)) for name, ip in assets.items()}
    events = {e["line"]: e for e in auth["events"]}
    if len(events) != len(auth["events"]):
        raise ValueError("duplicate authentication line number")
    index = flow_index(net["flows"])
    # The latest selected packet marks a coverage limit, even without a matching flow.
    last_packet = max((utc(f["last"]) for f in net["flows"]), default=None)
    cases = []
    for alert in auth["alerts"]:
        host, user, src = alert["host"], alert["user"], alert["src"]
        target = hosts.get(host.lower())
        failures = alert["failure_lines"]
        success = alert["accepted_line"]
        references = failures + ([success] if success is not None else [])
        if not failures or alert["trigger_line"] not in failures or len(set(references)) != len(references):
            raise ValueError("inconsistent alert references")
        timeline, matched = [], set()
        previous = None
        for line in references:
            row = events[line]
            result = "accepted" if line == success else "failed"
            if (row["host"], row["src"], row["user"], row["result"]) != (host, src, user, result):
                raise ValueError(f"alert does not match line {line}")
            when = utc(row["time"])
            if previous and when < previous:
                raise ValueError("authentication events out of order")
            previous = when
            candidates = index.get((str(ip_address(src)), row["port"], target), [])
            nearby = [(start, f) for start, f in candidates if 0 <= (when - start).total_seconds() <= tolerance]
            if nearby:
                start, flow = max(nearby, key=lambda pair: pair[0])
                frame = flow["first_frame"]
                if frame not in matched:
                    matched.add(frame)
                    timeline.append({
                        "type": "network", "time": start.isoformat(), "ref": frame,
                        "port": row["port"], "banner": flow["banner_frame"],
                        "packets": flow["packets"],
                    })
            timeline.append({
                "type": result, "time": when.isoformat(), "ref": line,
                "port": row["port"], "method": row["method"], "invalid": row["invalid_user"],
                "trigger": line == alert["trigger_line"],
            })
        timeline.sort(key=lambda item: utc(item["time"]))
        lag = None
        if success is not None:
            lag = (utc(events[success]["time"]) - utc(events[failures[-1]]["time"])).total_seconds()
        cases.append({
            "id": f"SSH-{alert['trigger_line']:03d}",
            "priority": "high" if success is not None else "medium",
            "host": host, "user": user, "src": src, "target": target,
            "trigger": alert["trigger_line"], "failures": len(failures),
            "accepted": success, "lag": lag, "matches": len(matched),
            "timeline": timeline,
            "after_capture": bool(last_packet and utc(events[failures[0]]["time"]) > last_packet),
        })
    cases.sort(key=lambda c: (c["priority"] != "high", c["trigger"]))
    return {
        "schema": "incidents.v1", "cases": cases, "auth_count": len(events),
        "flow_count": len(net["flows"]), "frame_count": net["frames"],
        "hashes": {"auth": auth["sha256"], "capture": net["sha256"]},
        "last_packet": last_packet.isoformat() if last_packet else None,
        "rule": auth["rule"], "lookback": tolerance, "filters": net["filters"],
        "rejected_lines": auth["rejected_lines"], "skipped_frames": net["skipped"],
    }


def render(report):
    # Prevent a data string from closing the HTML script element.
    data = json.dumps(report, ensure_ascii=True).replace("<", "\\u003c")
    return (HERE / "template.html").read_text(encoding="utf-8").replace("/*REPORT*/", data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh", type=Path, default=HERE / "sample-ssh.json")
    parser.add_argument("--traffic", type=Path, default=HERE / "sample-traffic.json")
    parser.add_argument("--assets", type=Path, default=HERE / "sample-assets.json")
    parser.add_argument("--lookback", type=int, default=15, help="seconds before authentication")
    parser.add_argument("--out", type=Path, default=Path("output"))
    args = parser.parse_args()
    try:
        sources = [args.ssh, args.traffic, args.assets]
        report = correlate(*(read_json(p) for p in sources), args.lookback)
        html = args.out / "index.html"
        data = args.out / "incidents.json"
        if {html.resolve(), data.resolve()} & {p.resolve() for p in sources}:
            raise ValueError("choose an output directory separate from the input files")
        page = render(report)
        args.out.mkdir(parents=True, exist_ok=True)
        html.write_text(page, encoding="utf-8")
        data.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (OSError, KeyError, ValueError, TypeError, AttributeError) as error:
        parser.error(f"check report format and paths ({error})")
    for case in report["cases"]:
        print(f"{case['id']}  {case['priority'].upper():6}  {case['user']}@{case['host']}  "
              f"{case['matches']} matching flows")
    print(f"Open {html.resolve()}")


if __name__ == "__main__":
    main()
