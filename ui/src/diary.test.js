import { afterEach, describe, expect, it, vi } from "vitest";
import { flush, record, setDiary } from "./diary.js";

describe("usage diary", () => {
  afterEach(() => { setDiary(false); vi.unstubAllGlobals(); });

  it("sends nothing while the diary is off", async () => {
    const fetch = vi.fn(() => Promise.resolve({}));
    vi.stubGlobal("fetch", fetch);
    vi.stubGlobal("window", { location: { hash: "#/hosts" } });
    setDiary(false, "csrf-1");
    record("page", { ms: 10 });
    await flush();
    expect(fetch).not.toHaveBeenCalled();
  });

  it("sends what was written down, with the page and the CSRF token", async () => {
    const fetch = vi.fn(() => Promise.resolve({}));
    vi.stubGlobal("fetch", fetch);
    vi.stubGlobal("window", { location: { hash: "#/hosts" } });
    setDiary(true, "csrf-1");
    record("page", { ms: 1200 });
    record("note", { detail: "Where is reboot?" });
    await flush();
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, opts] = fetch.mock.calls[0];
    expect(url).toBe("/api/usage/events");
    expect(opts.headers["X-CSRF-Token"]).toBe("csrf-1");
    expect(JSON.parse(opts.body).events).toEqual([
      { kind: "page", page: "#/hosts", ms: 1200, detail: "" },
      { kind: "note", page: "#/hosts", detail: "Where is reboot?" },
    ]);
  });
});
