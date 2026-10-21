// Gọi API cùng origin (qua Nginx). Quy ước token (docs/token-design.md):
// - Access token CHỈ giữ trong bộ nhớ (biến module), KHÔNG localStorage/sessionStorage: XSS không
//   đọc lại được sau khi tải lại trang, và KB3 so sánh Before/After mới có nghĩa.
// - Refresh token là cookie HttpOnly Path=/auth do backend đặt; JS không đọc được, trình duyệt tự
//   gửi khi gọi /auth/refresh và /auth/logout.
// - Không bao giờ đưa token lên URL (?access_token=); TOKEN_IN_URL chỉ phục vụ trang nạn nhân KB3a.
//
// TODO(tuần 3, DPOP=on): mỗi request phải kèm header DPoP (proof ký bằng khóa WebCrypto của trình
// duyệt) và scheme "DPoP" thay cho "Bearer"; cả /auth/login và /auth/refresh cũng cần proof.

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

let accessToken: string | null = null;
let onSessionExpired: () => void = () => {};
// Single-flight: nhiều request cùng gặp 401 chỉ gọi /auth/refresh MỘT lần. Khi bật rotation (tuần 3),
// hai lệnh refresh song song với cùng một cookie sẽ bị coi là tái sử dụng và thu hồi cả family.
let refreshing: Promise<boolean> | null = null;

export function setAccessToken(token: string | null): void {
  accessToken = token;
}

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
  } catch {
    // body không phải JSON (ví dụ 429/403 từ Nginx)
  }
  return new ApiError(res.status, message);
}

/** Đổi refresh cookie lấy access token mới. Trả false nếu phiên đã hết/bị thu hồi. */
export function refreshAccess(): Promise<boolean> {
  refreshing ??= (async () => {
    try {
      const res = await fetch("/auth/refresh", { method: "POST", credentials: "same-origin" });
      if (!res.ok) {
        accessToken = null;
        return false;
      }
      accessToken = ((await res.json()) as TokenResponse).access_token;
      return true;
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
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  if (!res.ok) throw await readError(res);
  accessToken = ((await res.json()) as TokenResponse).access_token;
}

export async function logout(): Promise<void> {
  try {
    // Backend thu hồi cả family của refresh token rồi xóa cookie.
    await fetch("/auth/logout", { method: "POST", credentials: "same-origin" });
  } finally {
    accessToken = null;
  }
}

function send(path: string, auth: boolean): Promise<Response> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (auth && accessToken) headers.Authorization = `Bearer ${accessToken}`;
  return fetch(path, { headers, credentials: "same-origin" });
}

/** GET JSON. auth=true: gắn access token; gặp 401 thì refresh một lần rồi thử lại. */
export async function getJson<T>(path: string, auth = true): Promise<T> {
  let res = await send(path, auth);
  if (res.status === 401 && auth) {
    if (await refreshAccess()) {
      res = await send(path, auth);
    }
    if (res.status === 401) {
      onSessionExpired();
    }
  }
  if (!res.ok) throw await readError(res);
  return (await res.json()) as T;
}
