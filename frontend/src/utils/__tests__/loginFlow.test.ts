import { describe, expect, it } from "vitest";
import {
  createLoginFlow,
  usernameIsLocked,
  usernameIsRequired,
} from "../loginFlow";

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
    expect(flow.begin("key")).toBe(true);
    expect(flow.begin("key")).toBe(false);
    flow.usePassword();
    expect(state.stage).toBe("username");
    state.pending = null;
    state.error = "Timed out";
    expect(flow.begin("key")).toBe(true);
    expect(state.error).toBe("");
    state.pending = null;
    flow.usePassword();
    expect(state).toMatchObject({
      stage: "password",
      username: "alice",
      password: "",
    });
    state.password = "fallback";
    flow.reset();
    expect(state).toMatchObject({
      stage: "username",
      password: "",
    });
  });

  it("offers password login without a key attempt", () => {
    const flow = createLoginFlow(true);
    flow.state.username = "bob";
    flow.usePassword();
    expect(flow.state).toMatchObject({
      stage: "password",
      username: "bob",
      error: "",
    });
  });

  it("supports password-only instances and signup resets", () => {
    expect(createLoginFlow(false).state.stage).toBe("password");
    const flow = createLoginFlow(true);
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

describe("username field rules", () => {
  it("keeps the username optional while usernameless key sign-in is offered", () => {
    expect(usernameIsRequired(true, "username")).toBe(false);
    expect(usernameIsRequired(true, "password")).toBe(true);
    expect(usernameIsRequired(true, "signup")).toBe(true);
    expect(usernameIsRequired(false, "password")).toBe(true);
  });

  it("locks only a username chosen for the password step", () => {
    expect(usernameIsLocked(true, "password", "alice")).toBe(true);
    expect(usernameIsLocked(true, "password", "")).toBe(false);
    expect(usernameIsLocked(true, "username", "alice")).toBe(false);
    expect(usernameIsLocked(false, "password", "alice")).toBe(false);
  });
});
