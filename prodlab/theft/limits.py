"""How much should a bookkeeper be able to enter alone? What each limit costs, on both sides.

    python prodlab/theft/limits.py

No source publishes a limit for a bookkeeper's day. Published are the size of ordinary bills (median 690 dollars, half of them between
230 and 2,100: Billbooks) and the amount from which firms ask for a second signature (5,000: three universities; call-back
at 25,000: Carolina Beach). So the bills here are drawn from those sizes, and each limit is held against two numbers:
what a thief with the bookkeeper's login can have in one day, and how many honest bills have to wait for a person.
The bills are drawn, not real, and very large ones are rarer here than in some trades.
"""
from __future__ import annotations

import math
import random

MEDIAN, LOW, HIGH = 690, 230, 2_100
SPREAD = (math.log(HIGH) - math.log(LOW)) / (2 * 0.6745)  # the distance between the quarters of a normal curve


def day(r: random.Random, n: int) -> list[float]:
    return [r.lognormvariate(math.log(MEDIAN), SPREAD) for _ in range(n)]


def waits(bills: list[float], one: float, total: float) -> int:
    left, asked = total, 0
    for b in bills:
        if b > one or b > left:
            asked += 1
        else:
            left -= b
    return asked


def main() -> None:
    print("one bill   a day     a thief's day   honest bills a day that wait for a person")
    print("                                      10 a day       46 a day       46 a day, share of days with none")
    for one, total in ((1_000, 2_000), (2_500, 10_000), (5_000, 10_000), (5_000, 25_000), (5_000, 50_000), (10_000, 50_000), (25_000, 100_000)):
        r = random.Random(1)
        few, many = ([waits(day(r, n), one, total) for _ in range(4_000)] for n in (10, 46))
        print(f"{one:>7,}  {total:>7,}   {total:>10,}      {sum(few) / 4_000:>6.1f} ({sum(few) / 400:.0f}%)    {sum(many) / 4_000:>6.1f} ({sum(many) / 1840:.0f}%)    {sum(not x for x in many) / 40:>5.0f}%")


if __name__ == "__main__":
    main()
