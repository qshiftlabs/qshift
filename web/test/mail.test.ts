import { describe, expect, it } from "vitest";
import { mailHtml } from "../src/lib/mail";

describe("mailHtml", () => {
  const url = "https://qshiftlabs.com/auth/email/verify?token=a&b";
  const html = mailHtml({ to: "x@example.com", kind: "login", subject: "s", text: `Open this <link>:\n\n${url}\n\nIt works once.`, button: { label: "Sign in", url } });

  it("puts the main link in a button and leaves the bare url paragraph out", () => {
    expect(html).toContain(`href="https://qshiftlabs.com/auth/email/verify?token=a&amp;b"`);
    expect(html).toContain(">Sign in</a>");
    expect(html.split("verify?token").length).toBe(2);
  });

  it("escapes the text and keeps paragraphs in order", () => {
    expect(html).toContain("Open this &lt;link&gt;:");
    expect(html.indexOf("Open this")).toBeLessThan(html.indexOf("Sign in</a>"));
    expect(html.indexOf("Sign in</a>")).toBeLessThan(html.indexOf("It works once."));
  });
});
