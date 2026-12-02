<template>
  <div id="login" :class="{ recaptcha: recaptcha }">
    <form @submit.prevent="submit">
      <img :src="logoURL" alt="File Browser" />
      <h1>{{ name }}</h1>
      <p v-if="reason != null" class="logout-message">
        {{ t(`login.logout_reasons.${reason}`) }}
      </p>
      <div v-if="state.error" class="wrong" role="alert">{{ state.error }}</div>
      <div aria-live="polite">
        <span v-if="state.pending === 'key'">{{
          t("securityKeys.waiting")
        }}</span>
        <span v-if="state.pending === 'password'">{{
          t("login.signingIn")
        }}</span>
      </div>

      <input
        ref="usernameInput"
        class="input input--block"
        type="text"
        autocapitalize="off"
        autocomplete="username"
        :aria-label="t('login.username')"
        v-model="state.username"
        :placeholder="t('login.username')"
        :readonly="usernameLocked"
        :disabled="!!state.pending"
        :required="usernameRequired"
      />
      <div
        v-if="state.stage === 'username' && keyLoginAvailable"
        class="login-hint"
      >
        {{ t("login.keyWithoutUsername") }}
      </div>
      <div
        v-if="
          securityKeysEnabled &&
          !keyLoginAvailable &&
          state.stage === 'password'
        "
        class="login-hint"
      >
        {{ t("securityKeys.unsupportedLogin") }}
      </div>
      <div
        v-if="state.stage === 'password' && keyLoginAvailable"
        class="login-hint"
      >
        {{ t("login.passwordStepHint", { username: state.username }) }}
      </div>
      <input
        v-if="state.stage === 'password' || state.stage === 'signup'"
        ref="passwordInput"
        class="input input--block"
        type="password"
        :aria-label="t('login.password')"
        :autocomplete="
          state.stage === 'signup' ? 'new-password' : 'current-password'
        "
        v-model="state.password"
        :placeholder="t('login.password')"
        :disabled="!!state.pending"
        required
      />
      <input
        v-if="state.stage === 'signup'"
        class="input input--block"
        type="password"
        autocomplete="new-password"
        :aria-label="t('login.passwordConfirm')"
        v-model="state.passwordConfirm"
        :placeholder="t('login.passwordConfirm')"
        :disabled="!!state.pending"
        required
      />

      <div v-if="recaptcha" id="recaptcha"></div>
      <input
        v-if="state.stage !== 'username'"
        class="button button--block"
        ref="submitButton"
        type="submit"
        :disabled="!!state.pending"
        :value="submitLabel"
      />
      <button
        v-if="state.stage === 'username'"
        class="button button--block"
        ref="submitButton"
        type="button"
        :disabled="!!state.pending"
        @click="submitKey"
      >
        {{ t(state.error ? "securityKeys.retry" : "securityKeys.signIn") }}
      </button>
      <button
        v-if="state.stage === 'username'"
        class="login-link"
        type="button"
        :disabled="!!state.pending"
        @click="usePassword"
      >
        {{ t("login.usePassword") }}
      </button>
      <button
        v-if="keyLoginAvailable && state.stage === 'password'"
        class="login-link"
        type="button"
        :disabled="!!state.pending"
        @click="flow.reset()"
      >
        {{ t("login.changeUsername") }}
      </button>
      <button
        v-if="
          signup &&
          (!keyLoginAvailable ||
            state.stage === 'username' ||
            state.stage === 'signup')
        "
        class="login-link"
        type="button"
        :disabled="!!state.pending"
        @click="flow.reset(state.stage === 'signup' ? undefined : 'signup')"
      >
        {{
          t(
            state.stage === "signup"
              ? "login.loginInstead"
              : "login.createAnAccount"
          )
        }}
      </button>
    </form>
  </div>
</template>

<script setup lang="ts">
import { StatusError } from "@/api/utils";
import * as auth from "@/utils/auth";
import * as keys from "@/api/securityKeys";
import {
  getSecurityAssertion,
  isSecurityKeyCancellation,
  supportsSecurityKeys,
} from "@/utils/webauthn";
import {
  createLoginFlow,
  usernameIsLocked,
  usernameIsRequired,
} from "@/utils/loginFlow";
import {
  name,
  logoURL,
  recaptcha,
  recaptchaKey,
  signup,
  securityKeysEnabled,
} from "@/utils/constants";
import { computed, inject, onMounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useRoute, useRouter } from "vue-router";

const keyLoginAvailable = securityKeysEnabled && supportsSecurityKeys();
const flow = createLoginFlow(keyLoginAvailable);
const { state } = flow;
const usernameInput = ref<HTMLInputElement>();
const passwordInput = ref<HTMLInputElement>();
const submitButton = ref<HTMLButtonElement | HTMLInputElement>();

const route = useRoute();
const router = useRouter();
const { t } = useI18n({});
const $showError = inject<IToastError>("$showError")!;
const reason = route.query["logout-reason"] ?? null;

const usernameRequired = computed(() =>
  usernameIsRequired(keyLoginAvailable, state.stage)
);
const usernameLocked = computed(() =>
  usernameIsLocked(keyLoginAvailable, state.stage, state.username)
);

const submitLabel = computed(() => {
  if (state.stage === "signup") return t("login.signup");
  if (state.stage === "username") {
    return t(state.error ? "securityKeys.retry" : "securityKeys.signIn");
  }
  return t("login.submit");
});

function focusStage() {
  if (state.pending) return;
  if (keyLoginAvailable && state.stage === "password") {
    passwordInput.value?.focus();
  } else {
    usernameInput.value?.focus();
  }
}

watch(
  () => [state.stage, state.pending],
  ([stage, pending], [previous, wasPending]) => {
    if (stage === "username" && !pending && wasPending === "key") {
      submitButton.value?.focus();
    } else if (stage !== previous || (!pending && wasPending)) {
      focusStage();
    }
  },
  { flush: "post" }
);

let captchaWidget: number | undefined;
function captchaToken(): string | null {
  if (!recaptcha) return "";
  const response =
    captchaWidget === undefined
      ? ""
      : window.grecaptcha.getResponse(captchaWidget);
  if (response) return response;
  state.error = t("login.completeCaptcha");
  return null;
}

function resetCaptcha() {
  if (captchaWidget !== undefined) window.grecaptcha.reset(captchaWidget);
}

function redirectAfterLogin() {
  return router.push({ path: (route.query.redirect || "/files/") as string });
}

function usePassword() {
  if (usernameInput.value?.reportValidity()) flow.usePassword();
}

async function submitKey() {
  const captcha = captchaToken();
  if (captcha === null || !flow.begin("key")) return;
  resetCaptcha();
  let ceremony;
  try {
    ceremony = await keys.startLogin(captcha);
  } catch (err) {
    state.error = t(
      err instanceof StatusError && err.status === 429
        ? "login.tooManyAttempts"
        : "securityKeys.startFailed"
    );
    state.pending = null;
    return;
  }
  try {
    const credential = await getSecurityAssertion(ceremony.publicKey);
    await keys.finishLogin(ceremony.id, credential);
    await redirectAfterLogin();
  } catch (err) {
    state.error = t(
      isSecurityKeyCancellation(err)
        ? "securityKeys.canceled"
        : "securityKeys.signInFailed"
    );
  } finally {
    state.pending = null;
  }
}

async function submit() {
  if (state.pending) return;
  if (state.stage === "username") {
    await submitKey();
    return;
  }

  const captcha = captchaToken();
  if (captcha === null) return;
  if (state.stage === "signup" && state.password !== state.passwordConfirm) {
    state.error = t("login.passwordsDontMatch");
    return;
  }

  flow.begin("password");
  try {
    if (state.stage === "signup") {
      await auth.signup(state.username, state.password);
      flow.completeSignup();
    }
    resetCaptcha();
    await auth.login(state.username, state.password, captcha);
    await redirectAfterLogin();
  } catch (err) {
    if (err instanceof StatusError && err.status === 409) {
      state.error = t("login.usernameTaken");
    } else if (err instanceof StatusError && err.status === 403) {
      state.error = t("login.wrongCredentials");
    } else if (err instanceof StatusError && err.status === 400) {
      const match = err.message.match(/minimum length is (\d+)/);
      state.error = match
        ? t("login.passwordTooShort", { min: match[1] })
        : err.message;
    } else if (err instanceof StatusError && err.status === 429) {
      state.error = t("login.tooManyAttempts");
    } else {
      $showError(err instanceof Error ? err : String(err));
    }
  } finally {
    state.pending = null;
  }
}

onMounted(() => {
  focusStage();
  if (!recaptcha) return;

  window.grecaptcha.ready(() => {
    captchaWidget = window.grecaptcha.render("recaptcha", {
      sitekey: recaptchaKey,
    });
  });
});
</script>
