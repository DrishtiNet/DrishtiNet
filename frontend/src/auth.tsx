/**
 * [INPUT]: depends on react, api/client auth helpers, and api/types Me interface
 * [OUTPUT]: exports AuthProvider and useAuth; access token stays in memory, refresh is an HttpOnly cookie
 * [POS]: top-level authentication state provider wrapping public and protected routes
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
// Drishti v0.1 — auth context and session management | 11-Jul-2026
/** Auth context. The access token lives only in memory. The refresh token is an
 * HttpOnly cookie set by the API and is never written to localStorage. */
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { api, registerLogout, setTokens } from "./api/client";
import type { Me } from "./api/types";

interface AuthState {
  ready: boolean;
  user: Me | null;
  login: (email: string, password: string) => Promise<void>;
  register: (body: {
    name: string;
    email: string;
    password: string;
    org_name: string;
  }) => Promise<void>;
  logout: () => void;
  refreshMe: () => Promise<void>;
}

const AuthContext = createContext<AuthState>({
  ready: false,
  user: null,
  login: async () => {},
  register: async () => {},
  logout: () => {},
  refreshMe: async () => {},
});

const API_BASE = (import.meta.env.VITE_API_BASE ?? "").replace(/\/$/, "");

function rememberAccess(access: string, tokenType = "bearer") {
  // Omit refresh_token so setTokens does not persist drishti_refresh.
  setTokens({
    access_token: access,
    refresh_token: undefined as unknown as string,
    token_type: tokenType,
  });
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [ready, setReady] = useState(false);
  const [user, setUser] = useState<Me | null>(null);
  const accessRef = useRef<string | null>(null);

  useEffect(() => {
    let cancelled = false;

    registerLogout(() => {
      accessRef.current = null;
      setTokens(null);
      setUser(null);
    });

    // Refresh fetch lives here so the HttpOnly cookie is sent. client.ts still
    // posts a stored refresh token and is out of scope for this change.
    fetch(API_BASE + "/api/auth/refresh", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    })
      .then(async (res) => {
        if (cancelled || accessRef.current) return;
        if (!res.ok) {
          setTokens(null);
          return;
        }
        const data = (await res.json()) as { access_token?: string; token_type?: string };
        if (!data.access_token || cancelled || accessRef.current) return;
        const bootAccess = data.access_token;
        accessRef.current = bootAccess;
        rememberAccess(bootAccess, data.token_type ?? "bearer");
        try {
          const me = await api.me();
          if (!cancelled && accessRef.current === bootAccess) setUser(me);
        } catch {
          if (cancelled || accessRef.current !== bootAccess) return;
          accessRef.current = null;
          setTokens(null);
        }
      })
      .catch(() => {})
      .finally(() => {
        if (!cancelled) setReady(true);
      });

    return () => {
      cancelled = true;
    };
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const tokens = await api.login(email, password);
    accessRef.current = tokens.access_token;
    rememberAccess(tokens.access_token, tokens.token_type);
    setUser(await api.me());
  }, []);

  const register = useCallback(
    async (body: { name: string; email: string; password: string; org_name: string }) => {
      const out = await api.register(body);
      accessRef.current = out.access_token;
      rememberAccess(out.access_token, out.token_type);
      setUser(await api.me());
    },
    [],
  );

  const logout = useCallback(() => {
    const headers = new Headers();
    if (accessRef.current) headers.set("Authorization", `Bearer ${accessRef.current}`);
    void fetch(API_BASE + "/api/auth/logout", {
      method: "POST",
      credentials: "include",
      headers,
    }).finally(() => {
      accessRef.current = null;
      setTokens(null);
      setUser(null);
    });
  }, []);

  const refreshMe = useCallback(async () => {
    setUser(await api.me());
  }, []);

  return (
    <AuthContext.Provider value={{ ready, user, login, register, logout, refreshMe }}>
      {children}
    </AuthContext.Provider>
  );
}

export const useAuth = () => useContext(AuthContext);
