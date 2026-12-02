import { reactive } from "vue";

type Stage = "username" | "password" | "signup";
type Pending = "key" | "password";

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
