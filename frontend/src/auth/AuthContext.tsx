import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

import * as api from "../api/client";
import { getMe, type Me } from "../api/endpoints";

type AuthState = { status: "loading" } | { status: "anonymous" } | { status: "authenticated"; user: Me };

interface AuthValue {
  state: AuthState;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  /** Tải lại hồ sơ (sau khi sửa hồ sơ; role đọc từ server, không đoán ở client). */
  reloadUser: () => Promise<void>;
}

const AuthContext = createContext<AuthValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>({ status: "loading" });

  useEffect(() => {
    api.setSessionExpiredHandler(() => setState({ status: "anonymous" }));
    // Tải lại trang thì mất access token trong bộ nhớ: thử khôi phục phiên bằng refresh cookie.
    let cancelled = false;
    (async () => {
      const user = (await api.refreshAccess()) ? await getMe().catch(() => null) : null;
      if (!cancelled) setState(user ? { status: "authenticated", user } : { status: "anonymous" });
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const login = useCallback(async (username: string, password: string) => {
    await api.login(username, password);
    setState({ status: "authenticated", user: await getMe() });
  }, []);

  const logout = useCallback(async () => {
    await api.logout();
    setState({ status: "anonymous" });
  }, []);

  const reloadUser = useCallback(async () => {
    setState({ status: "authenticated", user: await getMe() });
  }, []);

  const value = useMemo(() => ({ state, login, logout, reloadUser }), [state, login, logout, reloadUser]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth phải dùng bên trong AuthProvider");
  return value;
}
