import { describe, expect, it } from "vitest";
import shared from "../../testdata/grade/cases.json";
import { countFindings, emptyCounts, euAgreed, gradeOf, levelFor, nextStep, nistApproved, parseProfile, purposeNote, purposeOf, worstGrade, type Counts, type Level, type Profile } from "../src/lib/grade";

describe("grade (shared cases with the scanner)", () => {
  it("names NIST standardized post-quantum algorithms like the scanner", () => {
    for (const a of shared.algorithms.nistApproved) expect(nistApproved(a), a).toBe(true);
    for (const a of shared.algorithms.notNistApproved) expect(nistApproved(a), a).toBe(false);
  });

  it("names the post-quantum mechanisms of the ECCG ACM like the scanner", () => {
    for (const a of shared.algorithms.euAgreed) expect(euAgreed(a), a).toBe(true);
    for (const a of shared.algorithms.notEuAgreed) expect(euAgreed(a), a).toBe(false);
  });

  for (const tc of shared.cases) {
    it(tc.name, () => {
      const profile = tc.profile as Profile;
      const fs = tc.findings.map((f: { level: string; algorithm: string; endpoint?: string; suppressed?: boolean; waitingOn?: string }) => ({
        level: levelFor(profile, f.level as Level, f.algorithm),
        endpoint: f.endpoint ?? "",
        suppressed: f.suppressed ?? false,
        waitingOn: f.waitingOn ?? "",
      }));
      const counts = countFindings(fs);
      expect(counts).toEqual(tc.counts);
      expect(gradeOf(counts)).toBe(tc.grade);
    });
  }
});

describe("grade helpers", () => {
  const c = (o: Partial<Counts>): Counts => ({ ...emptyCounts(), ...o });

  it("takes the worst grade", () => {
    expect(worstGrade([])).toBe("A+");
    expect(worstGrade(["A", "C", "B"])).toBe("C");
    expect(worstGrade(["F", "A"])).toBe("F");
    expect(worstGrade(["A+", "A"])).toBe("A");
  });

  it("names the grade the next fix reaches", () => {
    expect(nextStep(c({ critical: 2, high: 1 }))).toContain("to reach C");
    expect(nextStep(c({ high: 1 }))).toContain("to reach A");
    expect(nextStep(c({ critical: 1 }))).toContain("to reach A");
    expect(nextStep(c({ critical: 1, medium: 5 }))).toContain("to reach B");
    expect(nextStep(c({ medium: 5 }))).toContain("2 more uses");
    expect(nextStep(c({ medium: 5 }), "nist")).toContain("NIST standardized post-quantum algorithms");
    expect(nextStep(c({ high: 2, endpointHigh: 1 }))).toContain("on live servers");
    expect(nextStep(c({ high: 2, endpointHigh: 1 }))).toContain("to reach D");
    expect(nextStep(c({ critical: 1, waiting: 3 }))).toContain("to reach A");
    expect(nextStep(c({ waiting: 1 }))).toContain("1 item waits on others");
  });

  it("checks profile names", () => {
    expect(parseProfile(undefined)).toBe("cnsa2");
    expect(parseProfile("nist")).toBe("nist");
    expect(parseProfile("fips")).toBeNull();
    expect(parseProfile(3)).toBeNull();
  });
});

describe("purposeOf", () => {
  it("matches the Go labels", () => {
    expect(purposeOf("key-agreement")).toBe("key exchange");
    expect(purposeOf("kem")).toBe("key exchange");
    expect(purposeOf("signature")).toBe("signature");
    expect(purposeOf("signature-or-key-agreement")).toBe("key exchange or signature");
    expect(purposeOf("kem-or-signature")).toBe("key exchange or signature");
    expect(purposeOf("hash")).toBe("");
    for (const p of ["key exchange", "signature", "key exchange or signature"]) expect(purposeNote[p]).toBeTruthy();
  });
});
