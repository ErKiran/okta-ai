import { createPrivateKey, randomUUID, sign } from "node:crypto";
import { readFileSync } from "node:fs";

export function stop(message) {
  throw new Error(message);
}

export function makeSignedJwt() {
  const {
    OKTA_ORG_URL,
    CLIENT_ID,
    KEY_ID,
    KEY_FILE = "key.json",
  } = process.env;

  if (!OKTA_ORG_URL || !CLIENT_ID) {
    stop("Set OKTA_ORG_URL and CLIENT_ID in .env");
  }

  const org = OKTA_ORG_URL.replace(/\/+$/, "");
  const tokenUrl = `${org}/oauth2/v1/token`;
  const text = readFileSync(KEY_FILE, "utf8").trim();
  const jwk = text.startsWith("{") ? JSON.parse(text) : null;

  if (jwk && !jwk.d) {
    stop("KEY_FILE holds the public key. Use the private key.");
  }

  const privateKey = createPrivateKey(jwk ? { key: jwk, format: "jwk" } : text);
  const kid = KEY_ID || jwk?.kid;

  if (!kid) {
    stop("Set KEY_ID in .env to the key ID (KID) shown in Okta");
  }

  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "RS256", typ: "JWT", kid };
  const claims = {
    iss: CLIENT_ID,
    sub: CLIENT_ID,
    aud: tokenUrl,
    iat: now,
    exp: now + 5 * 60,
    jti: randomUUID(),
  };
  const encode = (value) =>
    Buffer.from(JSON.stringify(value)).toString("base64url");
  const unsigned = `${encode(header)}.${encode(claims)}`;

  return `${unsigned}.${sign(
    "sha256",
    Buffer.from(unsigned),
    privateKey,
  ).toString("base64url")}`;
}

export async function getAccessToken(signedJwt) {
  const { OKTA_ORG_URL } = process.env;

  if (!OKTA_ORG_URL) {
    stop("Set OKTA_ORG_URL in .env");
  }

  const org = OKTA_ORG_URL.replace(/\/+$/, "");
  const tokenUrl = `${org}/oauth2/v1/token`;
  const response = await fetch(tokenUrl, {
    method: "POST",
    headers: { Accept: "application/json" },
    body: new URLSearchParams({
      grant_type: "client_credentials",
      scope: "okta.logs.read",
      client_assertion_type:
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: signedJwt,
    }),
  });
  const body = await response.json();

  if (!response.ok) {
    stop(
      `Token request failed (${response.status}) ${body.error}: ${body.error_description}`,
    );
  }

  console.log(
    `   type: ${body.token_type}, scope: ${body.scope}, lasts: ${body.expires_in}s`,
  );

  return body.access_token;
}

export async function getLogs(accessToken) {
  const { OKTA_ORG_URL } = process.env;

  if (!OKTA_ORG_URL) {
    stop("Set OKTA_ORG_URL in .env");
  }

  const org = OKTA_ORG_URL.replace(/\/+$/, "");
  const url = new URL(`${org}/api/v1/logs`);
  url.searchParams.set(
    "since",
    new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString(),
  );
  url.searchParams.set("sortOrder", "DESCENDING");
  url.searchParams.set("limit", "10");
  url.searchParams.set(
    "filter",
    'outcome.result eq "FAILURE" or outcome.result eq "DENY"',
  );

  const response = await fetch(url, {
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: "application/json",
    },
  });

  if (!response.ok) {
    const detail =
      response.headers.get("www-authenticate") || (await response.text());
    stop(`Logs request failed (${response.status}) ${detail}`);
  }

  return response.json();
}
