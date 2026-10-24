// Gọi API cùng origin (qua Nginx). Quy ước token (docs/token-design.md):
// - Access token CHỈ giữ trong bộ nhớ (biến module), KHÔNG localStorage/sessionStorage: XSS không
//   đọc lại được sau khi tải lại trang, và KB3 so sánh Before/After mới có nghĩa.
// - Refresh token là cookie HttpOnly Path=/auth do backend đặt; JS không đọc được, trình duyệt tự
//   gửi khi gọi /auth/refresh và /auth/logout.
// - Không bao giờ đưa token lên URL (?access_token=); TOKEN_IN_URL chỉ phục vụ trang nạn nhân KB3a.
// - DPoP (dpop.ts): login/refresh LUÔN gửi kèm proof (DPOP=off thì server bỏ qua). Server trả token_type
//   "DPoP" thì mọi request API dùng scheme DPoP và kèm proof mới; "Bearer" thì gửi như cũ. Frontend không
//   cần biết cờ của server, chỉ làm theo token_type (RFC 9449 §5).

import { makeProof } from "./dpop";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

let accessToken: string | null = null;
let tokenType: "Bearer" | "DPoP" = "Bearer";
let onSessionExpired: () => void = () => {};
// Single-flight: nhiều request cùng gặp 401 chỉ gọi /auth/refresh MỘT lần. Khi bật rotation, hai lệnh
// refresh song song với cùng một cookie bị coi là tái sử dụng và thu hồi cả family (xem REFRESH_LOCK).
let refreshing: Promise<boolean> | null = null;
// Khóa liên tab (Web Locks API): single-flight chỉ chặn được trong một tab. Tab chờ khóa sẽ gửi cookie MỚI
// mà tab trước vừa nhận (cookie dùng chung giữa các tab), nên không thành tái sử dụng (docs/token-design.md §9).
const REFRESH_LOCK = "minishop-refresh";

export function setSessionExpiredHandler(handler: () => void): void {
  onSessionExpired = handler;
}

interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
}

async function readError(res: Response): Promise<ApiError> {
  let message = res.statusText;
  try {
    const body = await res.json();
    if (typeof body?.detail === "string") message = body.detail;
    // 422 của FastAPI: detail là mảng lỗi validate, lấy lỗi đầu tiên cho người dùng đọc.
    else if (Array.isArray(body?.detail) && typeof body.detail[0]?.msg === "string") message = body.detail[0].msg;
  } catch {
    // body không phải JSON (ví dụ 429/403 từ Nginx)
  }
  return new ApiError(res.status, message);
}

const absolute = (path: string) => new URL(path, window.location.origin).toString();

/** Proof cho /auth/login, /auth/refresh. Tạo không được (trình duyệt thiếu WebCrypto) thì gửi không proof:
 * DPOP=off vẫn chạy bình thường, DPOP=on server tự từ chối. */
async function authProofHeader(path: string): Promise<Record<string, string>> {
  try {
    return { DPoP: await makeProof("POST", absolute(path)) };
  } catch {
    return {};
  }
}

function storeToken(body: TokenResponse): void {
  accessToken = body.access_token;
  tokenType = body.token_type.toLowerCase() === "dpop" ? "DPoP" : "Bearer";
}

async function doRefresh(): Promise<boolean> {
  const res = await fetch("/auth/refresh", {
    method: "POST",
    credentials: "same-origin",
    headers: await authProofHeader("/auth/refresh"),
  });
  if (!res.ok) {
    accessToken = null;
    return false;
  }
  storeToken((await res.json()) as TokenResponse);
  return true;
}

/** Đổi refresh cookie lấy access token mới. Trả false nếu phiên đã hết/bị thu hồi. */
export function refreshAccess(): Promise<boolean> {
  refreshing ??= (async () => {
    try {
      // navigator.locks chỉ có trên HTTPS; thiếu thì vẫn chạy (chỉ mất bảo vệ liên tab).
      return navigator.locks ? await navigator.locks.request(REFRESH_LOCK, doRefresh) : await doRefresh();
    } catch {
      return false;
    } finally {
      refreshing = null;
    }
  })();
  return refreshing;
}

export async function login(username: string, password: string): Promise<void> {
  const res = await fetch("/auth/login", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(await authProofHeader("/auth/login")) },
    body: JSON.stringify({ username, password }),
  });
  if (!res.ok) throw await readError(res);
  storeToken((await res.json()) as TokenResponse);
}

export async function logout(): Promise<void> {
  try {
    // Backend thu hồi cả family của refresh token rồi xóa cookie.
    await fetch("/auth/logout", { method: "POST", credentials: "same-origin" });
  } finally {
    accessToken = null;
  }
}

/** Đăng ký không cần token, không tự đăng nhập (docs/authz.md §16.4). */
export async function register(body: {
  username: string;
  password: string;
  full_name: string;
  email: string;
}): Promise<void> {
  const res = await fetch("/auth/register", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw await readError(res);
}

type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

async function send(method: Method, path: string, auth: boolean, body?: unknown): Promise<Response> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (auth && accessToken) {
    headers.Authorization = `${tokenType} ${accessToken}`;
    // Proof mới cho MỖI lần gửi (kể cả lần gửi lại sau refresh): server chặn proof dùng lại.
    if (tokenType === "DPoP") headers.DPoP = await makeProof(method, absolute(path), accessToken);
  }
  if (body !== undefined) headers["Content-Type"] = "application/json";
  return fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

/**
 * Gọi API, trả JSON (hoặc undefined với 204). auth=true: gắn access token; gặp 401 thì refresh một lần
 * rồi thử lại. Gửi lại request ghi sau refresh là an toàn: 401 nghĩa là backend chưa xử lý gì.
 */
export async function requestJson<T>(method: Method, path: string, body?: unknown, auth = true): Promise<T> {
  let res = await send(method, path, auth, body);
  if (res.status === 401 && auth) {
    if (await refreshAccess()) {
      res = await send(method, path, auth, body);
    }
    if (res.status === 401) {
      onSessionExpired();
    }
  }
  if (!res.ok) throw await readError(res);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const getJson = <T>(path: string, auth = true): Promise<T> => requestJson<T>("GET", path, undefined, auth);
