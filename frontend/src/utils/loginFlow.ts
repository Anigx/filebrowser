import { reactive } from "vue";

type Stage = "username" | "key" | "password" | "signup";
type Pending = "method" | "key" | "password";

export function createLoginFlow(twoStep: boolean) {
  const initialStage: Stage = twoStep ? "username" : "password";
  const state = reactive({
    stage: initialStage as Stage,
    username: "",
    password: "",
    passwordConfirm: "",
    keyAccount: false,
    unsupported: false,
    methodFailed: false,
    pending: null as Pending | null,
    error: "",
  });

  function reset(stage: Stage = initialStage) {
    state.stage = stage;
    state.password = state.passwordConfirm = state.error = "";
    state.pending = null;
    state.keyAccount = state.unsupported = state.methodFailed = false;
  }

  function begin(pending: Pending) {
    if (state.pending) return false;
    state.pending = pending;
    state.error = "";
    state.methodFailed = false;
    return true;
  }

  function selectMethod(
    method: "securityKey" | "password",
    supported: boolean
  ) {
    reset(method === "securityKey" ? "key" : "password");
    state.keyAccount = method === "securityKey";
    state.unsupported = state.keyAccount && !supported;
  }

  function failMethod(error: string) {
    state.pending = null;
    state.methodFailed = true;
    state.error = error;
  }

  function usePassword() {
    if (!state.pending && (state.stage === "key" || state.methodFailed)) {
      state.stage = "password";
      state.error = "";
      state.methodFailed = false;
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
    selectMethod,
    failMethod,
    usePassword,
    completeSignup,
  };
}
