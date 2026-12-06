import { describe, expect, it } from "vitest";
import { weeklyShare, type TrackerEntry } from "../src/lib/tracker";

const week = 7 * 86400000;
const now = Date.UTC(2027, 0, 31);
const entry = (scans: [number, string][]) => ({ scans: scans.map(([w, grade]) => ({ at: now - w * week, grade })) }) as unknown as TrackerEntry;

describe("weekly trend", () => {
  it("counts the share not weak today at the end of each week, carrying the last grade forward", () => {
    const list = [entry([[2, "D"], [0, "C"]]), entry([[2, "C"]]), entry([[1, "?"]])];
    //two weeks back: one D, one C; last week the same; this week both C; the "?" project is never counted
    expect(weeklyShare(list, now, 3)).toEqual([50, 50, 100]);
  });

  it("starts at the first week with a scan", () => {
    expect(weeklyShare([entry([[0, "C"]])], now, 12)).toEqual([100]);
  });
});
