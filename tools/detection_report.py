"""Summarize Android release test outputs without copying any message content.

Run ReleaseGateTest first, then run this from the project root. The optional path
lets you report on a separate directory of saved test outputs.
"""
import re
import sys
from collections import Counter
from pathlib import Path

CHANNEL = re.compile(
    r"^GATE (\w+): caught (\d+) of (\d+) \([\d.]+%\), genuine listed (\d+) of (\d+)",
    re.MULTILINE,
)


def collect(directory):
    channels = {}
    alarms = 0
    for name, size in (("exam", 200), ("exam2", 150)):
        report = (directory / f"release-gate-{name}.txt").read_text(encoding="utf8")
        header = re.search(r"^GATE scams caught (\d+) of (\d+)", report, re.MULTILINE)
        benign = re.search(
            r"^GATE genuine that set off an alarm (\d+) of (\d+).*?genuine listed as suspicious (\d+) of (\d+)",
            report, re.MULTILINE,
        )
        if not header or not benign:
            raise ValueError(f"Incomplete {name} results")
        hits, scams = map(int, header.groups())
        high, checked, flagged, normal = map(int, benign.groups())
        if not (scams == checked == normal == size and 0 <= high <= flagged <= normal):
            raise ValueError(f"Unexpected {name} totals")
        subtotal = Counter()
        for channel, tp, positives, fp, negatives in CHANNEL.findall(report):
            counts = Counter(tp=int(tp), scams=int(positives), fp=int(fp), normal=int(negatives))
            if counts['tp'] > counts['scams'] or counts['fp'] > counts['normal']:
                raise ValueError(f"Invalid counts for {channel}")
            channels.setdefault(channel, Counter()).update(counts)
            subtotal.update(counts)
        if subtotal != Counter(tp=hits, scams=scams, fp=flagged, normal=normal):
            raise ValueError(f"Per-channel results do not match totals in {name}")
        alarms += high
    channels["Overall"] = sum(channels.values(), Counter())
    return channels, alarms


def ratio(n, d):
    return f"{n}/{d} ({n/d:.1%})" if d else "N/A"


def summarize(directory):
    channels, alarms = collect(directory)
    print("| Channel | Scams detected | Ordinary messages flagged | Correct decisions |")
    print("|---|---:|---:|---:|")
    for key, counts in channels.items():
        label = {"sms": "SMS", "page": "Web page"}.get(key, key.capitalize())
        tp, pos, fp, neg = (counts[k] for k in ("tp", "scams", "fp", "normal"))
        print(f"| {label} | {ratio(tp,pos)} | {ratio(fp,neg)} | {ratio(tp + neg - fp, pos + neg)} |")
    print()
    print(f"High-risk alerts on ordinary messages occurred in {ratio(alarms, channels['Overall']['normal'])} cases.")


if __name__ == "__main__":
    summarize(Path(sys.argv[1]) if len(sys.argv) > 1 else Path("app/build"))
