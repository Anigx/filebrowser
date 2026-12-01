import { getCurrentToken, parseToken } from "@/utils/auth";
import { baseURL } from "@/utils/constants";
import {
  createSecurityCredential,
  getSecurityAssertion,
} from "@/utils/webauthn";
import { StatusError } from "./utils";

interface Ceremony<T> {
  id: string;
  publicKey: T;
}
export interface SecurityKey {
  id: string;
  label: string;
  createdAt: string;
}
export interface KeyRemoval {
  keyID?: string;
  currentPassword?: string;
  proof?: string;
  newPassword?: string;
}

async function request(
  path: string,
  payload?: object,
  token = "",
  signal?: AbortSignal
) {
  const res = await fetch(`${baseURL}/api/webauthn${path}`, {
    method: payload === undefined ? "GET" : "POST",
    headers: {
      ...(payload !== undefined ? { "Content-Type": "application/json" } : {}),
      ...(token ? { "X-Auth": token } : {}),
    },
    body: payload === undefined ? undefined : JSON.stringify(payload),
    signal,
  });
  if (!res.ok) throw new StatusError(await res.text(), res.status);
  return res;
}

export const securityKeyRequestTimeout = 8_000;

async function requestWithDeadline<T>(
  path: string,
  payload: object,
  read: (response: Response) => Promise<T>,
  token = ""
): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(new StatusError("Security-key request timed out", 0));
      controller.abort();
    }, securityKeyRequestTimeout);
  });
  try {
    // Race the entire operation, including the body, so a response that
    // arrives after the deadline cannot advance the login flow.
    return await Promise.race([
      request(path, payload, token, controller.signal).then(read),
      deadline,
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function requestJSON<T>(path: string, payload: object, token = ""): Promise<T> {
  return requestWithDeadline(
    path,
    payload,
    (response) => response.json(),
    token
  );
}

export async function list(
  userId: number
): Promise<{ keys: SecurityKey[]; passwordFallback: boolean }> {
  return (
    await request(`/users/${userId}`, undefined, await getCurrentToken())
  ).json();
}

export async function method(
  username: string
): Promise<"securityKey" | "password"> {
  const { method: result } = await requestJSON<{ method: unknown }>(
    "/login/method",
    { username }
  );
  if (result !== "securityKey" && result !== "password") {
    throw new Error("Invalid sign-in method");
  }
  return result;
}

export async function startLogin(
  username: string,
  recaptcha: string
): Promise<Ceremony<PublicKeyCredentialRequestOptionsJSON>> {
  return requestJSON("/login/start", { username, recaptcha });
}

export async function finishLogin(
  id: string,
  credential: object
): Promise<void> {
  const token = await requestWithDeadline(
    "/login/finish",
    { id, credential },
    (response) => response.text()
  );
  parseToken(token);
}

export async function login(username: string, recaptcha: string) {
  const { id, publicKey } = await startLogin(username, recaptcha);
  await finishLogin(id, await getSecurityAssertion(publicKey));
}

export async function setFallbackPassword(
  userId: number,
  newPassword: string,
  proof: string
) {
  await request(
    `/users/${userId}/fallback-password`,
    { newPassword, proof },
    await getCurrentToken()
  );
}

export async function verify(
  action: string,
  targetID: number,
  keyID?: string
): Promise<string> {
  const token = await getCurrentToken();
  const { id, publicKey } = await requestJSON<
    Ceremony<PublicKeyCredentialRequestOptionsJSON>
  >("/verify/start", { action, targetID, keyID }, token);
  const credential = await getSecurityAssertion(publicKey);
  const { proof } = await requestJSON<{ proof: string }>(
    "/verify/finish",
    { id, credential },
    token
  );
  return proof;
}

export async function enroll(
  label: string,
  currentPassword?: string,
  proof?: string
) {
  const token = await getCurrentToken();
  const response = await request(
    "/register/start",
    { label, currentPassword, proof },
    token
  );
  const { id, publicKey }: Ceremony<PublicKeyCredentialCreationOptionsJSON> =
    await response.json();
  const credential = await createSecurityCredential(publicKey);
  await request("/register/finish", { id, credential }, token);
}

export async function remove(userId: number, payload: KeyRemoval) {
  await request(`/users/${userId}/remove`, payload, await getCurrentToken());
}
