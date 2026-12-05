import { describe, expect, it } from "vitest";
import { addressEntries, hostOptedOut, normalizeOptout } from "../src/lib/optout";

describe("opt-out list", () => {
  it("cleans what an admin types", () => {
    expect(normalizeOptout(" HTTPS://Shop.Example.com/path?x ")).toBe("shop.example.com");
    expect(normalizeOptout("*.example.com")).toBe("example.com");
    expect(normalizeOptout("example.com.")).toBe("example.com");
    expect(normalizeOptout("1password.com")).toBe("1password.com");
    expect(normalizeOptout("203.0.113.7")).toBe("203.0.113.7");
    expect(normalizeOptout("203.0.113.7/32")).toBe("203.0.113.7");
    expect(normalizeOptout("203.0.113.0/24")).toBe("203.0.113.0/24");
    expect(normalizeOptout("2001:db8::/32")).toBe("2001:db8::/32");
    expect(normalizeOptout("300.1.1.1")).toBeNull();
    expect(normalizeOptout("10.0.0.0/33")).toBeNull();
    expect(normalizeOptout("not a name")).toBeNull();
    expect(normalizeOptout("localhost")).toBeNull();
  });

  it("matches names with their subdomains and IPv4 addresses in ranges", () => {
    const list = ["example.com", "203.0.113.0/24", "198.51.100.9", "2001:db8::/32"];
    expect(hostOptedOut("example.com", list)).toBe(true);
    expect(hostOptedOut("www.Example.com.", list)).toBe(true);
    expect(hostOptedOut("notexample.com", list)).toBe(false);
    expect(hostOptedOut("example.com.evil.org", list)).toBe(false);
    expect(hostOptedOut("203.0.113.200", list)).toBe(true);
    expect(hostOptedOut("203.0.114.1", list)).toBe(false);
    expect(hostOptedOut("198.51.100.9", list)).toBe(true);
    expect(hostOptedOut("198.51.100.10", list)).toBe(false);
    expect(hostOptedOut("1.2.3.4", ["0.0.0.0/0"])).toBe(true);
    expect(addressEntries(list)).toEqual(["203.0.113.0/24", "198.51.100.9", "2001:db8::/32"]);
  });
});
