import { reactive } from "vue";

type Stage = "username" | "password" | "signup";
type Pending = "key" | "password";

// Username is the account selector for password sign-in only. When the first
// stage offers a usernameless security-key sign-in, the field must stay
// optional so pressing Enter reaches the key flow instead of native
// validation. Switching to the password stage makes it required again.
export function usernameIsRequired(twoStep: boolean, stage: Stage) {
  return !twoStep || stage !== "username";
}

// A username chosen for the password step is locked while the key flow can
// still be re-entered. An empty field stays editable so "Use password" does
// not trap the user on a required but readonly input.
export function usernameIsLocked(
  twoStep: boolean,
  stage: Stage,
  username: string
) {
  return twoStep && stage === "password" && username !== "";
}

export function createLoginFlow(twoStep: boolean) {
  const initialStage: Stage = twoStep ? "username" : "password";
  const state = reactive({
    stage: initialStage as Stage,
    username: "",
    password: "",
    passwordConfirm: "",
    pending: null as Pending | null,
    error: "",
  });

  function reset(stage: Stage = initialStage) {
    state.stage = stage;
    state.password = state.passwordConfirm = state.error = "";
    state.pending = null;
  }

  function begin(pending: Pending) {
    if (state.pending) return false;
    state.pending = pending;
    state.error = "";
    return true;
  }

  function usePassword() {
    if (!state.pending && state.stage === "username") {
      reset("password");
    }
  }

  function completeSignup() {
    state.stage = "password";
    state.passwordConfirm = "";
  }

  return {
    state,
    reset,
    begin,
    usePassword,
    completeSignup,
  };
}
