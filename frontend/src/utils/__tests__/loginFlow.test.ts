import { describe, expect, it } from "vitest";
import { createLoginFlow } from "../loginFlow";

describe("sign-in stages", () => {
  it("keeps the password stage after signup succeeds but login fails", () => {
    const flow = createLoginFlow(true);
    flow.reset("signup");
    flow.state.username = "new-user";
    flow.state.password = flow.state.passwordConfirm = "a-new-password";
    flow.begin("password");
    flow.completeSignup();
    expect(flow.state).toMatchObject({
      stage: "password",
      username: "new-user",
      password: "a-new-password",
      passwordConfirm: "",
      pending: "password",
    });
  });

  it("uses the username first and reveals the fallback only on request", () => {
    const flow = createLoginFlow(true);
    const { state } = flow;
    expect(state.stage).toBe("username");
    state.username = "alice";
    state.password = "discard me";
    expect(flow.begin("method")).toBe(true);
    expect(flow.begin("method")).toBe(false);
    flow.selectMethod("securityKey", true);
    expect(state).toMatchObject({
      stage: "key",
      username: "alice",
      password: "",
      keyAccount: true,
    });
    expect(flow.begin("key")).toBe(true);
    flow.usePassword();
    expect(state.stage).toBe("key");
    state.pending = null;
    state.error = "Timed out";
    expect(flow.begin("key")).toBe(true);
    expect(state.error).toBe("");
    state.pending = null;
    flow.usePassword();
    expect(state).toMatchObject({
      stage: "password",
      username: "alice",
      keyAccount: true,
    });
    state.password = "fallback";
    flow.reset();
    expect(state).toMatchObject({
      stage: "username",
      password: "",
      keyAccount: false,
    });
  });

  it("preserves the username on unsupported browsers and method errors", () => {
    const flow = createLoginFlow(true);
    flow.state.username = "bob";
    flow.selectMethod("securityKey", false);
    expect(flow.state).toMatchObject({ stage: "key", unsupported: true });
    flow.usePassword();
    expect(flow.state).toMatchObject({ stage: "password", username: "bob" });
    flow.reset();
    flow.begin("method");
    flow.failMethod("Lookup failed");
    expect(flow.state).toMatchObject({
      stage: "username",
      pending: null,
      methodFailed: true,
    });
    flow.usePassword();
    expect(flow.state).toMatchObject({
      stage: "password",
      username: "bob",
      keyAccount: false,
      error: "",
    });
  });

  it("supports password-only instances, ordinary accounts and signup resets", () => {
    expect(createLoginFlow(false).state.stage).toBe("password");
    const flow = createLoginFlow(true);
    flow.selectMethod("password", false);
    expect(flow.state).toMatchObject({ stage: "password", keyAccount: false });
    flow.reset("signup");
    flow.state.password = flow.state.passwordConfirm = "new-password";
    flow.reset();
    expect(flow.state).toMatchObject({
      stage: "username",
      password: "",
      passwordConfirm: "",
    });
  });
});
