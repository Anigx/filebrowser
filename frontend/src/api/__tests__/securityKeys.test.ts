import { afterEach, describe, expect, it, vi } from "vitest";
import { getCurrentToken, parseToken } from "@/utils/auth";
import { getSecurityAssertion } from "@/utils/webauthn";
import * as keys from "../securityKeys";

vi.mock("@/utils/constants", () => ({ baseURL: "/files" }));
vi.mock("@/utils/auth", () => ({
  getCurrentToken: vi.fn(),
  parseToken: vi.fn(),
}));
vi.mock("@/utils/webauthn", () => ({
  createSecurityCredential: vi.fn(),
  getSecurityAssertion: vi.fn(),
}));

afterEach(() => {
  vi.useRealTimers();
  vi.resetAllMocks();
  vi.unstubAllGlobals();
});

describe("security-key sign-in API", () => {
  it.each([
    ["lookup", () => keys.method("alice")],
    ["start", () => keys.startLogin("alice", "")],
  ])("aborts a pending %s and ignores a late result", async (_, start) => {
    vi.useFakeTimers();
    const late = Promise.withResolvers<Response>();
    const fetch = vi.fn().mockReturnValue(late.promise);
    vi.stubGlobal("fetch", fetch);
    const result = start();
    const rejected = expect(result).rejects.toMatchObject({ status: 0 });
    await vi.advanceTimersByTimeAsync(keys.securityKeyRequestTimeout);
    await rejected;
    expect(fetch.mock.calls[0][1].signal.aborted).toBe(true);
    late.resolve(Response.json({ method: "securityKey" }));
    await rejected;
  });

  it("does not store a token whose body arrives after the finish deadline", async () => {
    vi.useFakeTimers();
    const body = Promise.withResolvers<string>();
    const text = vi.fn(() => body.promise);
    const fetch = vi.fn().mockResolvedValue({ ok: true, text });
    vi.stubGlobal("fetch", fetch);
    const result = keys.finishLogin("ceremony", {});
    const rejected = expect(result).rejects.toMatchObject({ status: 0 });
    await vi.advanceTimersByTimeAsync(keys.securityKeyRequestTimeout);
    await rejected;
    expect(text).toHaveBeenCalledOnce();
    expect(fetch.mock.calls[0][1].signal.aborted).toBe(true);
    body.resolve("late-jwt");
    await vi.advanceTimersByTimeAsync(0);
    expect(parseToken).not.toHaveBeenCalled();
  });

  it.each(["start", "finish"])(
    "bounds verification %s, including its body",
    async (phase) => {
      vi.useFakeTimers();
      vi.mocked(getCurrentToken).mockResolvedValueOnce("admin-jwt");
      const body = Promise.withResolvers<object>();
      const json = vi.fn(() => body.promise);
      const fetch = vi.fn();
      if (phase === "finish") {
        vi.mocked(getSecurityAssertion).mockResolvedValueOnce({
          type: "public-key",
        });
        fetch.mockResolvedValueOnce(
          Response.json({ id: "ceremony", publicKey: {} })
        );
      }
      fetch.mockResolvedValueOnce({ ok: true, json });
      vi.stubGlobal("fetch", fetch);
      const result = keys.verify("update-settings", 0);
      const rejected = expect(result).rejects.toMatchObject({ status: 0 });
      await vi.advanceTimersByTimeAsync(keys.securityKeyRequestTimeout);
      await rejected;
      const [url, options] = fetch.mock.calls.at(-1)!;
      expect(url).toBe(`/files/api/webauthn/verify/${phase}`);
      expect(options.headers["X-Auth"]).toBe("admin-jwt");
      expect(options.signal.aborted).toBe(true);
      expect(json).toHaveBeenCalledOnce();
      body.resolve({ id: "late", publicKey: {}, proof: "late-proof" });
      await vi.advanceTimersByTimeAsync(0);
      expect(fetch).toHaveBeenCalledTimes(phase === "finish" ? 2 : 1);
    }
  );

  it("looks up the method with only the username and preserves error status", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(Response.json({ method: "securityKey" }))
      .mockResolvedValueOnce(
        new Response("Too many requests", { status: 429 })
      );
    vi.stubGlobal("fetch", fetch);
    await expect(keys.method("alice")).resolves.toBe("securityKey");
    expect(fetch).toHaveBeenCalledWith(
      "/files/api/webauthn/login/method",
      expect.objectContaining({ method: "POST", body: '{"username":"alice"}' })
    );
    await expect(keys.method("alice")).rejects.toMatchObject({ status: 429 });
    expect(parseToken).not.toHaveBeenCalled();
  });

  it("starts and finishes separately and only parses the token on success", async () => {
    const ceremony = { id: "ceremony", publicKey: { challenge: "AQ" } };
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(Response.json(ceremony))
      .mockResolvedValueOnce(new Response("Forbidden", { status: 403 }))
      .mockResolvedValueOnce(new Response("jwt"));
    vi.stubGlobal("fetch", fetch);
    await expect(keys.startLogin("alice", "captcha")).resolves.toEqual(
      ceremony
    );
    expect(fetch).toHaveBeenNthCalledWith(
      1,
      "/files/api/webauthn/login/start",
      expect.objectContaining({
        body: '{"username":"alice","recaptcha":"captcha"}',
      })
    );
    await expect(keys.finishLogin(ceremony.id, {})).rejects.toMatchObject({
      status: 403,
    });
    expect(parseToken).not.toHaveBeenCalled();
    await keys.finishLogin(ceremony.id, { type: "public-key" });
    expect(fetch).toHaveBeenNthCalledWith(
      3,
      "/files/api/webauthn/login/finish",
      expect.objectContaining({
        body: '{"id":"ceremony","credential":{"type":"public-key"}}',
      })
    );
    expect(parseToken).toHaveBeenCalledWith("jwt");
  });

  it("does not submit a finish request when the browser cancels", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValue(Response.json({ id: "ceremony", publicKey: {} }));
    const canceled = new DOMException("Canceled", "NotAllowedError");
    vi.stubGlobal("fetch", fetch);
    vi.mocked(getSecurityAssertion).mockRejectedValueOnce(canceled);
    await expect(keys.login("alice", "")).rejects.toBe(canceled);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(parseToken).not.toHaveBeenCalled();
  });
});
