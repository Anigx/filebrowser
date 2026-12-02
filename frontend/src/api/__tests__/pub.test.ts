import { afterEach, expect, it, vi } from "vitest";
import * as pub from "../pub";

vi.mock("@/utils/constants", () => ({ baseURL: "/files" }));
vi.mock("@/stores/auth", () => ({ useAuthStore: () => ({ jwt: "" }) }));
vi.mock("@/utils/auth", () => ({}));

afterEach(() => vi.unstubAllGlobals());

it("requests a fresh ticket for the exact protected preview and only puts the ticket in its URL", async () => {
  vi.stubGlobal("origin", "https://example.test");
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ ticket: "one" }))
    .mockResolvedValueOnce(Response.json({ ticket: "two" }));
  vi.stubGlobal("fetch", fetch);
  const url = pub.getDownloadURL({ hash: "share", path: "/a #?.jpg" }, true);
  const endpoint = "/files/api/public/dl/share/a%20%23%3F.jpg?inline=true";
  expect(url).toBe("https://example.test" + endpoint);
  for (const ticket of ["one", "two"]) {
    const authorized = await pub.authorizeDownloadURL(url, "a +/%");
    expect(authorized).toBe(`${url}&ticket=${ticket}`);
  }
  expect(fetch).toHaveBeenCalledTimes(2);
  expect(fetch).toHaveBeenCalledWith(
    endpoint,
    expect.objectContaining({
      method: "POST",
      headers: expect.objectContaining({ "X-SHARE-PASSWORD": "a%20%2B%2F%25" }),
    })
  );
});

it("preserves archive selections and leaves public URLs credential-free", () => {
  vi.stubGlobal("origin", "https://example.test");
  const url = new URL(
    pub.getSelectionDownloadURL("zip", "share", "/a,b", "/x+y")
  );
  expect(url.pathname).toBe("/files/api/public/dl/share/");
  expect(
    url.searchParams.get("files")?.split(",").map(decodeURIComponent)
  ).toEqual(["/a,b", "/x+y"]);
  expect(url.searchParams.get("algo")).toBe("zip");
  expect(url.searchParams.has("ticket")).toBe(false);
  expect(url.searchParams.has("token")).toBe(false);
});
