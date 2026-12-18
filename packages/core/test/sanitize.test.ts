import { describe, expect, it } from "vitest";

import { MAX_DISPLAY_LENGTH, escapeHtml, sanitizeHexBytes, sanitizeUntrusted } from "../src/index.ts";

const hexOf = (s: string) => Array.from(new TextEncoder().encode(s), (b) => b.toString(16).padStart(2, "0")).join("");

describe("sanitizeUntrusted", () => {
  it("keeps ordinary text, including non-Latin scripts", () => {
    expect(sanitizeUntrusted("Invoice 42")).toBe("Invoice 42");
    expect(sanitizeUntrusted("Café ありがとう")).toBe("Café ありがとう");
  });

  it.each([
    ["right-to-left override (filename spoof)", "invoice‮txt.exe", "invoicetxt.exe"],
    ["isolates", "a⁦b⁧c⁨d⁩e", "abcde"],
    ["LRM / RLM / Arabic letter mark", "a‎b‏c؜d", "abcd"],
    ["zero-width characters", "pay​pal‌‍⁠﻿", "paypal"],
    ["newlines and tabs (fake extra lines)", "Memo\nSend to: GABC\t!", "MemoSend to: GABC!"],
    ["line and paragraph separators (U+2028, U+2029)", "line\u2028separator\u2029para", "lineseparatorpara"],
    ["soft hyphen (U+00AD)", "pay\u00ADpal", "paypal"],
    ["Mongolian vowel separator (U+180E)", "mongol\u180Eian", "mongolian"],
    ["invisible math operators (U+2061-U+2064)", "a\u2061b\u2062c\u2063d\u2064e", "abcde"],
    ["deprecated format characters (U+206A-U+206F)", "x\u206Ay\u206Bz\u206Fw", "xyzw"],
    ["Unicode tag characters (U+E0000-E007F)", "USDC\u{E0001}\u{E0020}\u{E007F}COIN", "USDCCOIN"],
    ["Hangul fillers (U+115F, U+1160, U+3164, U+FFA0)", "pay\u115Fpal\u1160X\u3164Y\uFFA0Z", "paypalXYZ"],
    ["C1 controls and DEL", "a\u0085b\u009Bc\u007Fd", "abcd"],
    ["NUL", "a\u0000b", "ab"],
  ])("removes %s", (_n, input, want) => {
    expect(sanitizeUntrusted(input)).toBe(want);
  });

  it("shows invalid UTF-8 as replacement characters instead of dropping it", () => {
    expect(sanitizeUntrusted(new Uint8Array([0x41, 0xff, 0x42]))).toBe("A�B");
  });

  it("caps length and marks the cut", () => {
    const out = sanitizeUntrusted("x".repeat(10_000));
    expect([...out]).toHaveLength(MAX_DISPLAY_LENGTH);
    expect(out.endsWith("…")).toBe(true);
    expect(sanitizeUntrusted("x".repeat(MAX_DISPLAY_LENGTH))).toBe("x".repeat(MAX_DISPLAY_LENGTH));
  });

  it("counts code points, so astral characters are never split", () => {
    const out = sanitizeUntrusted("😀".repeat(MAX_DISPLAY_LENGTH + 5));
    expect([...out].slice(0, -1).every((c) => c === "😀")).toBe(true);
  });

  it("strips the full C0 (U+0000-U+001F) and C1 (U+0080-U+009F) control ranges", () => {
    let c0 = "";
    for (let cp = 0x00; cp <= 0x1f; cp++) c0 += String.fromCodePoint(cp);
    expect(sanitizeUntrusted(`A${c0}B`)).toBe("AB");

    let c1 = "";
    for (let cp = 0x80; cp <= 0x9f; cp++) c1 += String.fromCodePoint(cp);
    expect(sanitizeUntrusted(`X${c1}Y`)).toBe("XY");
  });

  it("strips explicit zero-width joiners and bidi override sequences", () => {
    expect(sanitizeUntrusted("us\u200Ddc\u200Ctoken\u200B")).toBe("usdctoken");
    expect(sanitizeUntrusted("a\u202Ab\u202Bc\u202Cd\u202De\u202Ef")).toBe("abcdef");
    expect(sanitizeUntrusted("a\u2066b\u2067c\u2068d\u2069e")).toBe("abcde");
  });
});

describe("sanitizeHexBytes", () => {
  it("decodes memo bytes and sanitizes them", () => {
    expect(sanitizeHexBytes(hexOf("hi‮there"))).toBe("hithere");
  });

  it.each(["abc", "zz", "AB"])("returns empty text for malformed hex %j", (h) => {
    expect(sanitizeHexBytes(h)).toBe("");
  });
});

describe("escapeHtml", () => {
  it("escapes markup so untrusted text cannot become HTML", () => {
    expect(escapeHtml(sanitizeUntrusted(`<a href="x">click</a> & 'q'`))).toBe(
      "&lt;a href=&quot;x&quot;&gt;click&lt;/a&gt; &amp; &#39;q&#39;",
    );
  });

  it("neutralizes script tags and event-handler HTML payloads", () => {
    const scriptOut = escapeHtml(sanitizeUntrusted("<script>alert(1)</script>"));
    expect(scriptOut).toBe("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(scriptOut).not.toContain("<script");

    const obfuscated = escapeHtml(sanitizeUntrusted("<scr\u200Dipt>\u009Balert('xss')</script>"));
    expect(obfuscated).toBe("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;");
    expect(obfuscated).not.toContain("\u200D");
    expect(obfuscated).not.toContain("\u009B");

    const imgOut = escapeHtml(sanitizeUntrusted(`<img src=x onerror="alert(1)">`));
    expect(imgOut).toBe("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;");
    expect(imgOut).not.toContain("<img");
  });

  it("keeps javascript: and https:// URLs as inert plain text and neutralizes anchor markup", () => {
    for (const url of ["javascript:alert(1)", "https://evil.example/claim"]) {
      const plain = escapeHtml(sanitizeUntrusted(url));
      expect(plain).toBe(url);
      expect(plain).not.toContain("<a");
      expect(plain).not.toContain("href=");
    }

    const jsLink = escapeHtml(sanitizeUntrusted(`<a href="javascript:alert(1)">claim</a>`));
    expect(jsLink).toBe("&lt;a href=&quot;javascript:alert(1)&quot;&gt;claim&lt;/a&gt;");
    expect(jsLink).not.toContain("<a ");

    const httpsLink = escapeHtml(sanitizeUntrusted(`<a href="https://evil.example">verify</a>`));
    expect(httpsLink).toBe("&lt;a href=&quot;https://evil.example&quot;&gt;verify&lt;/a&gt;");
    expect(httpsLink).not.toContain("<a ");
  });
});
