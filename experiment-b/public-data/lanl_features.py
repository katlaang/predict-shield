"""One streaming pass over LANL auth.txt (days 1 to 30) producing one feature row per user-day.

No labels are read here. Features for each event use only events that came before it.

  gunzip -c auth.txt.gz | python lanl_features.py --out features.csv

Eligible events: the source user is a de-identified person account (U followed by digits).
Computer accounts (ending in $), ANONYMOUS LOGON and built-in service accounts are skipped.

Per user-day columns
  n_events, n_fail, n_dst, n_src, n_auth_types, n_logon_types   volume (no history)
  frac_offhours                                                  share of events in hours 0 to 5 of the day index
  new_user_dst, new_user_src, new_src_dst                        edges never seen before this event
  max_rarity                                                     request-only: -log frequency of
                                                                 (auth type, logon type, orientation, outcome)
                                                                 among all earlier eligible events
  days_active_before, dst_ratio_hist                             the user's own history
"""
from __future__ import annotations

import argparse
import math
import sys

MAX_DAY = 30
DAY = 86400
COLUMNS = ["day", "user", "n_events", "n_fail", "n_dst", "n_src", "n_auth_types", "n_logon_types",
           "frac_offhours", "new_user_dst", "new_user_src", "new_src_dst", "max_rarity",
           "days_active_before", "dst_ratio_hist"]


def eligible(user: str) -> bool:
    return len(user) > 1 and user[0] == "U" and user[1].isdigit()


def day_of(t: int) -> int:
    return (t - 1) // DAY + 1


class Extractor:
    def __init__(self, out):
        self.out = out
        self.seen_ud, self.seen_us, self.seen_sd = set(), set(), set()
        self.req_counts: dict[tuple, int] = {}
        self.req_total = 0
        self.hist_days: dict[str, int] = {}
        self.hist_dst_sum: dict[str, int] = {}
        self.cur_day = None
        self.acc: dict[str, list] = {}
        self.rows = 0
        out.write(",".join(COLUMNS) + "\n")

    def flush(self):
        for user in sorted(self.acc):
            a = self.acc[user]
            n, nfail, dsts, srcs, auths, logons, nud, nus, nsd, noff, rmax = a
            prev_days = self.hist_days.get(user, 0)
            prev_mean = self.hist_dst_sum.get(user, 0) / prev_days if prev_days else 0.0
            ratio = len(dsts) / (1.0 + prev_mean)
            self.out.write(f"{self.cur_day},{user},{n},{nfail},{len(dsts)},{len(srcs)},{len(auths)},{len(logons)},"
                           f"{noff / n:.6f},{nud},{nus},{nsd},{rmax:.6f},{prev_days},{ratio:.6f}\n")
            self.hist_days[user] = prev_days + 1
            self.hist_dst_sum[user] = self.hist_dst_sum.get(user, 0) + len(dsts)
            self.rows += 1
        self.acc = {}

    def event(self, line: str) -> bool:
        f = line.rstrip("\n").split(",")
        if len(f) != 9:
            return True
        t = int(f[0])
        d = day_of(t)
        if d > MAX_DAY:
            return False
        if d != self.cur_day:
            if self.cur_day is not None:
                self.flush()
            self.cur_day = d
        user, src, dst = f[1], f[3], f[4]
        if not eligible(user):
            return True
        key = (f[5], f[6], f[7], f[8])
        c = self.req_counts.get(key, 0)
        rarity = -math.log((c + 1) / (self.req_total + 1))
        self.req_counts[key] = c + 1
        self.req_total += 1
        ud, us, sd = user + "|" + dst, user + "|" + src, src + "|" + dst
        nud = ud not in self.seen_ud
        nus = us not in self.seen_us
        nsd = sd not in self.seen_sd
        if nud:
            self.seen_ud.add(ud)
        if nus:
            self.seen_us.add(us)
        if nsd:
            self.seen_sd.add(sd)
        a = self.acc.get(user)
        if a is None:
            a = [0, 0, set(), set(), set(), set(), 0, 0, 0, 0, 0.0]
            self.acc[user] = a
        a[0] += 1
        a[1] += f[8] != "Success"
        a[2].add(dst)
        a[3].add(src)
        a[4].add(f[5])
        a[5].add(f[6])
        a[6] += nud
        a[7] += nus
        a[8] += nsd
        a[9] += ((t - 1) % DAY) // 3600 < 6
        if rarity > a[10]:
            a[10] = rarity
        return True

    def close(self):
        if self.acc:
            self.flush()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    n = 0
    with open(a.out, "w") as out:
        ex = Extractor(out)
        for line in sys.stdin:
            n += 1
            if not ex.event(line):
                break
            if n % 50_000_000 == 0:
                print(f"{n} lines, day {ex.cur_day}", file=sys.stderr, flush=True)
        ex.close()
    print(f"read {n} lines; wrote {ex.rows} user-day rows", file=sys.stderr)


if __name__ == "__main__":
    main()
