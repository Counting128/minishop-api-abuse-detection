// DPoP phía trình duyệt (RFC 9449, docs/token-design.md §4). Bản Python tương ứng: common/dpop.py.
//
// - Khóa ECDSA P-256 tạo bằng WebCrypto với extractable=false: JS (kể cả mã XSS) dùng được khóa để KÝ
//   nhưng không đọc/xuất được khóa riêng, nên token có bị lộ cũng không mang sang máy khác dùng được.
// - Lưu CryptoKeyPair trong IndexedDB để F5 vẫn giữ khóa: refresh token (cookie) gắn với khóa này, mất
//   khóa là phải đăng nhập lại. IndexedDB không dùng được (chặn, chế độ riêng tư) thì giữ trong bộ nhớ.

const DB_NAME = "minishop";
const STORE = "keys";
const KEY_ID = "dpop";

let keyPair: Promise<CryptoKeyPair> | null = null;

function b64url(bytes: ArrayBuffer | Uint8Array): string {
  let binary = "";
  for (const b of new Uint8Array(bytes)) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const b64urlJson = (value: unknown) => b64url(new TextEncoder().encode(JSON.stringify(value)));

function idbRequest<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function openDb(): Promise<IDBDatabase> {
  if (typeof indexedDB === "undefined") return Promise.reject(new Error("không có IndexedDB"));
  const request = indexedDB.open(DB_NAME, 1);
  request.onupgradeneeded = () => request.result.createObjectStore(STORE);
  return idbRequest(request);
}

async function loadOrCreateKey(): Promise<CryptoKeyPair> {
  let db: IDBDatabase | null = null;
  try {
    db = await openDb();
    const saved = await idbRequest<CryptoKeyPair | undefined>(db.transaction(STORE).objectStore(STORE).get(KEY_ID));
    if (saved) return saved;
  } catch {
    // Không đọc được: tạo khóa mới, chỉ sống trong phiên này.
  }
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  try {
    if (db) await idbRequest(db.transaction(STORE, "readwrite").objectStore(STORE).put(pair, KEY_ID));
  } catch {
    // Không lưu được thì vẫn dùng khóa trong bộ nhớ.
  }
  return pair;
}

function getKeyPair(): Promise<CryptoKeyPair> {
  keyPair ??= loadOrCreateKey().catch((err) => {
    keyPair = null; // lần sau thử lại
    throw err;
  });
  return keyPair;
}

/** Proof ký ES256 cho một request. htu = origin + path (không query), ath = hash của access token nếu có. */
export async function makeProof(method: string, url: string, accessToken?: string): Promise<string> {
  const { privateKey, publicKey } = await getKeyPair();
  // Khóa công khai luôn xuất được dù cặp khóa tạo với extractable=false. Chỉ giữ 4 trường RFC 7638.
  const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", publicKey);
  const target = new URL(url);

  const header = { typ: "dpop+jwt", alg: "ES256", jwk: { kty, crv, x, y } };
  const claims: Record<string, unknown> = {
    jti: crypto.randomUUID(),
    htm: method.toUpperCase(),
    htu: target.origin + target.pathname,
    iat: Math.floor(Date.now() / 1000),
  };
  if (accessToken) {
    claims.ath = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(accessToken)));
  }

  const signingInput = `${b64urlJson(header)}.${b64urlJson(claims)}`;
  // WebCrypto trả chữ ký ECDSA dạng r||s 64 byte, đúng định dạng JWS ES256 (không phải DER).
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${b64url(signature)}`;
}
