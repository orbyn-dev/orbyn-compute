const environments = new Map([
  ["https://compute.orbyn.dev", { account: "https://account.orbyn.dev", engine: "https://api.orbyn.dev" }],
  ["https://compute-staging.orbyn.dev", { account: "https://account-staging.orbyn.dev", engine: "https://api-staging.orbyn.dev" }],
  ["http://127.0.0.1:19090", { account: "http://127.0.0.1:5174", engine: "http://127.0.0.1:8080" }],
]);
const key = "orbyn.compute.pkce";
const client = "compute-web";
const validity = 10 * 60_000;
const randomValue = /^[A-Za-z0-9_-]{43}$/;

export function isDashboardToken(token: string) {
  return /^ocw_[A-Za-z0-9_-]{43}$/.test(token);
}

export function webEnvironment(origin: string) {
  return environments.get(origin);
}

function encode(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export async function loginUrl(origin: string, storage: Storage) {
  const environment = webEnvironment(origin);
  if (!environment) throw new Error("Unregistered dashboard origin.");
  const state = encode(crypto.getRandomValues(new Uint8Array(32)));
  const verifier = encode(crypto.getRandomValues(new Uint8Array(32)));
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  // Only the proof and request correlation survive same-tab navigation. Never a bearer.
  storage.setItem(key, JSON.stringify({ state, verifier, origin, created: Date.now() }));
  const url = new URL("/sign-in", environment.account);
  url.search = new URLSearchParams({
    client_id: client, response_type: "code", scope: "compute:read", redirect_uri: origin + "/",
    code_challenge_method: "S256", code_challenge: encode(new Uint8Array(hash)), state,
  }).toString();
  return url.href;
}

async function post(engine: string, action: "token" | "revoke", values: Record<string, string>) {
  const response = await fetch(engine + "/v1/oauth/" + action, {
    method: "POST", body: new URLSearchParams({ client_id: client, ...values }),
    cache: "no-store", credentials: "omit", redirect: "error", referrerPolicy: "strict-origin",
    signal: AbortSignal.timeout(15_000),
  });
  if (!response.ok) throw new Error("Account authorization failed.");
  return response;
}

export async function revokeDashboard(engine: string, token: string) {
  await post(engine, "revoke", { token });
}

export async function finishLogin(url: URL, storage: Storage, scrub: () => void) {
  const params = new URLSearchParams(url.hash.slice(1));
  if (!params.has("code") && !params.has("error") && !params.has("state")) return null;
  scrub();
  const raw = storage.getItem(key);
  storage.removeItem(key);
  const env = webEnvironment(url.origin);
  const code = params.get("code");
  const pending = raw && JSON.parse(raw);
  if (!env || url.pathname !== "/" || url.search || url.username || url.password || !pending ||
      pending.origin !== url.origin || !Number.isSafeInteger(pending.created) ||
      Date.now() < pending.created || Date.now() - pending.created > validity ||
      params.size !== 2 || !randomValue.test(pending.state) || params.get("state") !== pending.state ||
      typeof pending.verifier !== "string" || !randomValue.test(pending.verifier) ||
      !code || !randomValue.test(code)) throw new Error("Sign-in cancelled or expired.");
  const start = Date.now();
  const response = await post(env.engine, "token", {
    grant_type: "authorization_code", redirect_uri: url.origin + "/", code, code_verifier: pending.verifier,
  });
  const result = await response.json();
  if (result?.token_type !== "Bearer" || result.scope !== "compute:read" ||
      typeof result.access_token !== "string" || !isDashboardToken(result.access_token) ||
      !Number.isSafeInteger(result.expires_in) || result.expires_in <= 0 || result.expires_in > 900) {
    throw new Error("Invalid dashboard session.");
  }
  return {
    engineUrl: env.engine, hubUrl: url.origin, token: result.access_token as string,
    expiresAt: start + result.expires_in * 1000,
  };
}
