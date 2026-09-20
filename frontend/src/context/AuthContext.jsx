import { createContext, useContext, useEffect, useState } from "react";
import { request, setAuthToken, clearAuthToken } from "../api.js";

const AuthContext = createContext(null);

/**
 * Authentication state container.
 *
 * - Token is persisted to localStorage (academic project) and mirrored
 *   into the in-memory api client. Passwords are NEVER stored.
 * - On mount, the token is validated against GET /auth/me so an
 *   expired/revoked token is cleared automatically.
 */
export function AuthProvider({ children }) {
  const [token, setToken] = useState(() => localStorage.getItem("cc_token") || "");
  const [user, setUser] = useState(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    if (!token) {
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setReady(true);
      return;
    }
    setAuthToken(token);
    request("GET", "/auth/me", null, { auth: true })
      .then((res) => {
        if (res.ok) {
          setUser(res.data.user);
        } else {
          clearAuthToken();
          localStorage.removeItem("cc_token");
          setToken("");
          setUser(null);
        }
      })
      .catch(() => {
        clearAuthToken();
        localStorage.removeItem("cc_token");
        setToken("");
        setUser(null);
      })
      .finally(() => setReady(true));
  }, [token]);

  const login = async (email, password) => {
    const res = await request("POST", "/auth/login", { email, password }, { auth: false });
    if (!res.ok) throw new Error(res.error);
    setAuthToken(res.data.access_token);
    localStorage.setItem("cc_token", res.data.access_token);
    setToken(res.data.access_token);
    setUser(res.data.user);
    return res.data;
  };

  const register = async (email, password) => {
    const res = await request("POST", "/auth/register", { email, password }, { auth: false });
    if (!res.ok) throw new Error(res.error);
    return res.data;
  };

  const logout = () => {
    clearAuthToken();
    localStorage.removeItem("cc_token");
    setToken("");
    setUser(null);
  };

  return (
    <AuthContext.Provider
      value={{ token, user, isAuthenticated: !!token, ready, login, register, logout }}
    >
      {children}
    </AuthContext.Provider>
  );
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth() {
  return useContext(AuthContext);
}