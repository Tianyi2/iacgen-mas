import argparse
import re
from pathlib import Path

import pandas as pd

ACCOUNT_RE = re.compile(r"\b\d{12}\b")
USER_RE = re.compile(r"(:user/)[\w+=,.@-]+")
FILE_RE = re.compile(r"conversation_row(\d+)_(True|False)_(\d{8}_\d{6})\.txt$")
AUTO_PREFIXES = ("Based on the evaluation",)


def parse(path):
    text = path.read_text(errors="replace")
    parts = re.split(r"Role: (system|user|assistant)\n-{40}\n", text)
    msgs = []
    for k in range(1, len(parts) - 1, 2):
        body = re.split(r"\n=+\n", parts[k + 1])[0].strip()
        msgs.append((parts[k], body))
    feedback = [b for r, b in msgs if r == "user"][1:]
    rows = []
    for it, b in enumerate(feedback, start=1):
        m = re.search(r"Given feedback:\s*(.*?)\s*Please generate an improved version", b, re.S)
        fb = m.group(1).strip() if m else b.strip()
        human = bool(fb) and not fb.startswith(AUTO_PREFIXES)
        rows.append({"after_iteration": it, "human": human, "feedback": USER_RE.sub(r"\1redacted", ACCOUNT_RE.sub("000000000000", fb))})
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--conversations", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    out = []
    for p in sorted(Path(a.conversations).glob("conversation_row*.txt")):
        m = FILE_RE.search(p.name)
        if not m:
            continue
        for r in parse(p):
            out.append({"row_number": int(m.group(1)), "success": m.group(2) == "True", "file_stamp": m.group(3), **r})
    df = pd.DataFrame(out)
    df.to_csv(a.out, index=False)
    print(len(df), "feedback turns,", int(df.human.sum()), "human,", df[df.human].row_number.nunique(), "scenarios")


if __name__ == "__main__":
    main()
