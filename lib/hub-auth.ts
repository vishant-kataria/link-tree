import crypto from 'node:crypto';
import https from 'node:https';
import net from 'node:net';
import { hubStorage, isHubDatabaseConfigured } from './hub-storage';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_GRANT_TTL_SEC = 120;
const GRANT_SKEW_SEC = 30;
const HMAC_WINDOW_SEC = 60;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);

export const NO_STORE_HEADERS: Record<string, string> = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
};

export interface HubAuthTestOverrides {
  now?: () => number;
  allowLoopbackHubOrigin?: boolean;
  hubCaCert?: string;
  hubTlsServername?: string;
  hubHostHeader?: string;
  verifyTimeoutMs?: number;
}

let testOverrides: HubAuthTestOverrides | null = null;

// Programmatic test hook only (never driven by environment variables).
export function setHubAuthTestOverrides(overrides: HubAuthTestOverrides | null): void {
  testOverrides = overrides;
}

export class HubAuthError extends Error {
  statusCode: number;
  code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.name = 'HubAuthError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

export interface VerifiedHubGrant {
  ownerId: string;
  sessionId: string;
  sessionEpoch: number;
  audience: 'links';
  scope: 'links.read' | 'links.write';
  jti: string;
  kid: string;
  iat: number;
  exp: number;
}

export interface VerifiedLogoutPayload {
  ownerId: string | null;
  sessionId: string | null;
  sessionEpoch: number | null;
  all: boolean;
}

export function isHubTrustEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return String(env.LINKS_HUB_TRUST_ENABLED ?? '').trim().toLowerCase() === 'true';
}

export function getHubPublicOrigin(env: NodeJS.ProcessEnv = process.env): string | null {
  const raw = String(env.LINKS_HUB_ORIGIN ?? '').trim();
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:') return null;
    if (parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) {
      return null;
    }
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (host === 'login.vishant.me') return null;
    if (LOOPBACK_HOSTS.has(host) && !testOverrides?.allowLoopbackHubOrigin) return null;
    if (!LOOPBACK_HOSTS.has(host) && !host.includes('.')) return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

export function hubErrorResponse(err: unknown): Response {
  if (err instanceof HubAuthError) {
    return Response.json(
      { error: err.message, code: err.code },
      { status: err.statusCode, headers: NO_STORE_HEADERS },
    );
  }
  return Response.json(
    { error: 'Internal server error.', code: 'INTERNAL_ERROR' },
    { status: 500, headers: NO_STORE_HEADERS },
  );
}

export function assertNoBrowserOrigin(req: Request): void {
  const origin = req.headers.get('origin');
  if (origin && origin.trim() !== '') {
    throw new HubAuthError(403, 'ORIGIN_REJECTED', 'Browser cross-origin requests are forbidden on internal Hub endpoints.');
  }
}

function nowMs(): number {
  return testOverrides?.now ? testOverrides.now() : Date.now();
}

function decodeBase64UrlJson(part: string): Record<string, unknown> {
  if (typeof part !== 'string' || !/^[A-Za-z0-9_-]+$/.test(part)) {
    throw new HubAuthError(401, 'GRANT_MALFORMED', 'Service grant token is malformed.');
  }
  try {
    const parsed = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('not object');
    }
    return parsed as Record<string, unknown>;
  } catch {
    throw new HubAuthError(401, 'GRANT_MALFORMED', 'Service grant payload could not be parsed.');
  }
}

function loadTrustedPublicKeys(env: NodeJS.ProcessEnv = process.env): Map<string, crypto.KeyObject> {
  const keys = new Map<string, crypto.KeyObject>();

  const registerKey = (kid: string, rawPem: string) => {
    const cleanKid = kid.trim();
    const pem = rawPem.replace(/\\n/g, '\n').trim();
    if (!cleanKid || !pem) return;
    try {
      const keyObj = crypto.createPublicKey(pem);
      if (keyObj.asymmetricKeyType === 'ed25519') {
        keys.set(cleanKid, keyObj);
      }
    } catch {
      // Invalid PEM ignored; fail closed if resulting key map is empty or missing kid
    }
  };

  const jsonRaw = String(env.LINKS_HUB_SIGNING_PUBLIC_KEYS_JSON ?? '').trim();
  if (jsonRaw) {
    try {
      const parsed = JSON.parse(jsonRaw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const [k, v] of Object.entries(parsed)) {
          if (typeof v === 'string') registerKey(k, v);
        }
      }
    } catch {
      throw new HubAuthError(503, 'HUB_CONFIG_INVALID', 'Hub signing public key ring is misconfigured.');
    }
  }

  const singleKid = String(env.LINKS_HUB_SIGNING_KEY_ID ?? '').trim();
  const singlePem = String(env.LINKS_HUB_SIGNING_PUBLIC_KEY_PEM ?? '').trim();
  if (singleKid && singlePem) {
    registerKey(singleKid, singlePem);
  }

  return keys;
}

function getInternalSecret(env: NodeJS.ProcessEnv = process.env): string {
  const secret = String(env.LINKS_HUB_INTERNAL_SECRET ?? '').trim();
  if (secret.length < 32) {
    throw new HubAuthError(503, 'HUB_CONFIG_INVALID', 'LINKS_HUB_INTERNAL_SECRET is not configured.');
  }
  return secret;
}

function timingSafeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

async function verifyLiveHubSession({
  hubOrigin,
  internalSecret,
  ownerId,
  sessionId,
  sessionEpoch,
  kid,
}: {
  hubOrigin: string;
  internalSecret: string;
  ownerId: string;
  sessionId: string;
  sessionEpoch: number;
  kid: string;
}): Promise<{ active: boolean; reason?: string }> {
  const parsed = new URL(hubOrigin);
  const ts = String(Math.floor(nowMs() / 1000));
  const rawBody = JSON.stringify({ ownerId, sessionId, sessionEpoch, kid });
  const sig = crypto
    .createHmac('sha256', internalSecret)
    .update(`${ts}:${rawBody}`, 'utf8')
    .digest('hex');

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const port = parsed.port ? Number(parsed.port) : 443;
  const servername = testOverrides?.hubTlsServername || (net.isIP(host) === 0 ? host : undefined);
  const timeoutMs = testOverrides?.verifyTimeoutMs ?? 3500;

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    'Content-Length': String(Buffer.byteLength(rawBody, 'utf8')),
    'X-Links-Ts': ts,
    'X-Links-Sig': sig,
  };
  if (testOverrides?.hubHostHeader) {
    headers.Host = testOverrides.hubHostHeader;
  }

  let res: { statusCode: number; body: string };
  try {
    res = await new Promise((resolve, reject) => {
      const req = https.request(
        {
          hostname: host,
          port,
          path: '/internal/links/session-verify',
          method: 'POST',
          headers,
          rejectUnauthorized: true,
          minVersion: 'TLSv1.2',
          ca: testOverrides?.hubCaCert,
          servername,
        },
        (response) => {
          const chunks: Buffer[] = [];
          let total = 0;
          response.on('data', (chunk: Buffer) => {
            total += chunk.length;
            if (total > 16_384) {
              req.destroy(new Error('RESPONSE_TOO_LARGE'));
              return;
            }
            chunks.push(chunk);
          });
          response.on('end', () => {
            resolve({
              statusCode: response.statusCode || 0,
              body: Buffer.concat(chunks).toString('utf8'),
            });
          });
        },
      );
      req.setTimeout(timeoutMs, () => {
        req.destroy(new Error('TIMEOUT'));
      });
      req.on('error', reject);
      req.write(rawBody);
      req.end();
    });
  } catch {
    throw new HubAuthError(503, 'HUB_VERIFY_UNAVAILABLE', 'Unable to verify Hub session over HTTPS.');
  }

  if (res.statusCode !== 200) {
    throw new HubAuthError(503, 'HUB_VERIFY_UNAVAILABLE', 'Hub live session verification failed.');
  }

  let parsedBody: { ok?: boolean; active?: boolean; reason?: string } | null = null;
  try {
    parsedBody = JSON.parse(res.body) as { ok?: boolean; active?: boolean; reason?: string };
  } catch {
    parsedBody = null;
  }
  if (!parsedBody || parsedBody.ok !== true || typeof parsedBody.active !== 'boolean') {
    throw new HubAuthError(503, 'HUB_VERIFY_UNAVAILABLE', 'Invalid Hub session verification response.');
  }

  return { active: parsedBody.active, reason: parsedBody.reason };
}

export async function verifyHubGrantRequest(
  req: Request,
  {
    requiredScope,
    consumeWrite = false,
    env = process.env,
  }: {
    requiredScope: 'links.read' | 'links.write';
    consumeWrite?: boolean;
    env?: NodeJS.ProcessEnv;
  },
): Promise<VerifiedHubGrant> {
  // 1. Strictly reject browser Origin requests on internal endpoints
  assertNoBrowserOrigin(req);

  // 2. Fail closed when rollback / feature flag is OFF
  if (!isHubTrustEnabled(env)) {
    throw new HubAuthError(503, 'LINKS_HUB_DISABLED', 'Links Hub trust is disabled.');
  }

  // 3. Never silently fall back to defaults when DATABASE_URL is missing
  if (!isHubDatabaseConfigured()) {
    throw new HubAuthError(503, 'DATABASE_UNAVAILABLE', 'Link Tree database is unavailable.');
  }

  // 4. Validate Hub trust config
  const hubOrigin = getHubPublicOrigin(env);
  if (!hubOrigin) {
    throw new HubAuthError(503, 'HUB_CONFIG_INVALID', 'LINKS_HUB_ORIGIN must be a valid HTTPS origin.');
  }
  const hubIssuer = String(env.LINKS_HUB_ISSUER ?? new URL(hubOrigin).hostname).trim();
  if (!hubIssuer || hubIssuer === 'login.vishant.me') {
    throw new HubAuthError(503, 'HUB_CONFIG_INVALID', 'Invalid LINKS_HUB_ISSUER.');
  }
  const internalSecret = getInternalSecret(env);
  const publicKeys = loadTrustedPublicKeys(env);
  if (publicKeys.size === 0) {
    throw new HubAuthError(503, 'HUB_CONFIG_INVALID', 'No trusted Ed25519 Hub public keys configured.');
  }

  // 5. Extract Bearer Ed25519 grant token
  const authHeader = req.headers.get('authorization') || '';
  if (!authHeader.startsWith('Bearer ')) {
    throw new HubAuthError(401, 'GRANT_MISSING', 'Missing Bearer service grant.');
  }
  const token = authHeader.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new HubAuthError(401, 'GRANT_MALFORMED', 'Service grant must be a 3-part JWS.');
  }

  const header = decodeBase64UrlJson(parts[0]);
  const payload = decodeBase64UrlJson(parts[1]);

  if (
    header.alg !== 'EdDSA' ||
    header.typ !== 'vnd.vishant.grant+jwt' ||
    typeof header.kid !== 'string' ||
    !header.kid.trim()
  ) {
    throw new HubAuthError(401, 'GRANT_ALGORITHM_REJECTED', 'Invalid grant header or algorithm.');
  }

  const kid = header.kid.trim();
  const publicKey = publicKeys.get(kid);
  if (!publicKey) {
    throw new HubAuthError(401, 'GRANT_KEY_UNTRUSTED', 'Signing key is unknown or untrusted.');
  }

  const signingInput = `${parts[0]}.${parts[1]}`;
  const sigBuf = Buffer.from(parts[2], 'base64url');
  let validSig = false;
  try {
    validSig = crypto.verify(null, Buffer.from(signingInput, 'utf8'), publicKey, sigBuf);
  } catch {
    validSig = false;
  }
  if (!validSig) {
    throw new HubAuthError(401, 'GRANT_SIGNATURE_INVALID', 'Service grant signature verification failed.');
  }

  // 6. Validate exact claims (iss, aud, scope, sub, sid, jti, epoch, iat, exp)
  if (payload.iss !== hubIssuer) {
    throw new HubAuthError(403, 'GRANT_ISSUER_MISMATCH', 'Invalid grant issuer.');
  }
  if (payload.aud !== 'links') {
    throw new HubAuthError(403, 'GRANT_AUDIENCE_MISMATCH', 'Grant audience does not match links.');
  }
  if (payload.scope !== requiredScope) {
    throw new HubAuthError(403, 'GRANT_SCOPE_MISMATCH', 'Grant scope is insufficient for this action.');
  }

  const sub = String(payload.sub ?? '');
  const sid = String(payload.sid ?? '');
  const jti = String(payload.jti ?? '');
  if (!UUID_RE.test(sub) || !UUID_RE.test(sid) || !UUID_RE.test(jti)) {
    throw new HubAuthError(401, 'GRANT_CLAIMS_INVALID', 'Grant subject, session, or token ID is invalid.');
  }

  const epoch = payload.epoch;
  if (typeof epoch !== 'number' || !Number.isInteger(epoch) || epoch < 1) {
    throw new HubAuthError(401, 'GRANT_CLAIMS_INVALID', 'Grant session epoch is invalid.');
  }

  const iat = payload.iat;
  const exp = payload.exp;
  const nowSec = Math.floor(nowMs() / 1000);
  if (
    typeof iat !== 'number' ||
    typeof exp !== 'number' ||
    !Number.isInteger(iat) ||
    !Number.isInteger(exp) ||
    exp <= iat ||
    exp - iat > MAX_GRANT_TTL_SEC
  ) {
    throw new HubAuthError(401, 'GRANT_TTL_INVALID', 'Grant lifetime exceeds allowed bounds.');
  }
  if (iat > nowSec + GRANT_SKEW_SEC) {
    throw new HubAuthError(401, 'GRANT_CLOCK_SKEW', 'Grant issued-at timestamp exceeds allowed clock skew.');
  }
  if (nowSec >= exp) {
    throw new HubAuthError(401, 'GRANT_EXPIRED', 'Service grant has expired.');
  }

  // 7. Live authenticated Hub session + epoch + kid verification (fail closed)
  const live = await verifyLiveHubSession({
    hubOrigin,
    internalSecret,
    ownerId: sub,
    sessionId: sid,
    sessionEpoch: epoch,
    kid,
  });
  if (!live.active) {
    if (live.reason === 'links_hub_disabled') {
      throw new HubAuthError(503, 'LINKS_HUB_DISABLED', 'Links Hub integration is disabled.');
    }
    throw new HubAuthError(401, 'GRANT_SESSION_REVOKED', 'Linked Hub session or signing key is no longer active.');
  }

  // 8. Atomic single-use write jti consumption in Postgres
  if (consumeWrite) {
    const consumed = await hubStorage.consumeWriteGrant({
      jti,
      sessionId: sid,
      expiresAtIso: new Date(exp * 1000).toISOString(),
    });
    if (!consumed) {
      throw new HubAuthError(401, 'GRANT_REPLAYED', 'Write grant token ID has already been consumed.');
    }
  }

  return {
    ownerId: sub,
    sessionId: sid,
    sessionEpoch: epoch,
    audience: 'links',
    scope: requiredScope,
    jti,
    kid,
    iat,
    exp,
  };
}

export async function verifyHubLogoutRequest(
  req: Request,
  env: NodeJS.ProcessEnv = process.env,
): Promise<VerifiedLogoutPayload> {
  assertNoBrowserOrigin(req);

  const internalSecret = getInternalSecret(env);
  const rawBody = await req.text();
  if (Buffer.byteLength(rawBody, 'utf8') > 4096) {
    throw new HubAuthError(413, 'PAYLOAD_TOO_LARGE', 'Logout payload too large.');
  }

  const ts = String(req.headers.get('x-links-ts') || '').trim();
  const sig = String(req.headers.get('x-links-sig') || '').trim();
  const nowSec = Math.floor(nowMs() / 1000);
  const expectedSig = crypto
    .createHmac('sha256', internalSecret)
    .update(`${ts}:${rawBody}`, 'utf8')
    .digest('hex');

  if (
    !/^\d+$/.test(ts) ||
    Math.abs(nowSec - Number(ts)) > HMAC_WINDOW_SEC ||
    !/^[0-9a-f]{64}$/i.test(sig) ||
    !timingSafeHexEqual(sig.toLowerCase(), expectedSig)
  ) {
    throw new HubAuthError(401, 'INTERNAL_AUTH_FAILED', 'Unauthorized back-channel logout request.');
  }

  let body: Record<string, unknown> | null = null;
  try {
    const parsed = JSON.parse(rawBody || '{}');
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      body = parsed as Record<string, unknown>;
    }
  } catch {
    body = null;
  }
  if (!body) {
    throw new HubAuthError(400, 'INVALID_BODY', 'Logout payload must be a JSON object.');
  }

  const ownerId = typeof body.ownerId === 'string' && UUID_RE.test(body.ownerId) ? body.ownerId : null;
  const sessionId = typeof body.sessionId === 'string' && UUID_RE.test(body.sessionId) ? body.sessionId : null;
  const sessionEpoch =
    typeof body.sessionEpoch === 'number' && Number.isInteger(body.sessionEpoch) && body.sessionEpoch >= 1
      ? body.sessionEpoch
      : null;

  return {
    ownerId,
    sessionId,
    sessionEpoch,
    all: Boolean(body.all),
  };
}
