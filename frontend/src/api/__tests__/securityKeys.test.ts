import { afterEach, describe, expect, it, vi } from "vitest";
import { parseToken } from "@/utils/auth";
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
  vi.clearAllMocks();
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
    await vi.advanceTimersByTimeAsync(keys.loginRequestTimeout);
    await rejected;
    expect(fetch.mock.calls[0][1].signal.aborted).toBe(true);
    late.resolve(Response.json({ method: "securityKey" }));
    await rejected;
  });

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
