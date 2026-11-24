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
  const [liveEvents, setLiveEvents] = useState([]);
  const [liveStatus, setLiveStatus] = useState("offline");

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

  useEffect(() => {
    if (!ready || !token) {
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setLiveStatus(token ? "connecting" : "offline");
      if (!token) setLiveEvents([]);
      return undefined;
    }

    let stopped = false;
    let socket = null;
    let reconnectTimer = null;
    let heartbeatTimer = null;
    let retryCount = 0;

    const connect = () => {
      if (stopped) return;
      setLiveStatus(retryCount ? "reconnecting" : "connecting");

      const apiBase = (
        import.meta.env.VITE_API_URL || "http://127.0.0.1:8000"
      ).replace(/\/$/, "");
      const wsBase = apiBase.replace(/^http:/, "ws:").replace(/^https:/, "wss:");
      const currentSocket = new WebSocket(`${wsBase}/ws/security-events`);
      socket = currentSocket;

      currentSocket.onopen = () => {
        if (stopped) return currentSocket.close();
        currentSocket.send(JSON.stringify({ type: "authenticate", token }));
        heartbeatTimer = setInterval(() => {
          if (currentSocket.readyState === WebSocket.OPEN) {
            currentSocket.send(JSON.stringify({ type: "ping" }));
          }
        }, 25_000);
      };

      currentSocket.onmessage = (message) => {
        let event;
        try {
          event = JSON.parse(message.data);
        } catch {
          return;
        }

        if (event?.type === "ready") {
          retryCount = 0;
          setLiveStatus("connected");
          return;
        }

        if (
          typeof event?.event_id !== "string" ||
          typeof event.event_type !== "string" ||
          typeof event.severity !== "string" ||
          typeof event.verdict !== "string" ||
          (typeof event.url !== "string" && typeof event.subject !== "string") ||
          (event.risk_score !== null && !Number.isFinite(event.risk_score))
        ) return;

        setLiveEvents((existing) => [
          event,
          ...existing.filter((item) => item.event_id !== event.event_id),
        ].slice(0, 50));
      };

      currentSocket.onclose = (event) => {
        if (stopped) return;
        if (heartbeatTimer) clearInterval(heartbeatTimer);
        heartbeatTimer = null;
        if (event.code === 4401) {
          setLiveStatus("unauthorized");
          return;
        }
        setLiveStatus("reconnecting");
        const delay = Math.min(1000 * (2 ** retryCount), 30_000);
        retryCount = Math.min(retryCount + 1, 5);
        reconnectTimer = setTimeout(connect, delay);
      };

      currentSocket.onerror = () => currentSocket.close();
    };

    connect();
    return () => {
      stopped = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (heartbeatTimer) clearInterval(heartbeatTimer);
      if (socket) {
        socket.onclose = null;
        socket.close();
      }
    };
  }, [ready, token]);

  const login = async (email, password) => {
    const res = await request("POST", "/auth/login", { email, password }, { auth: false });
    if (!res.ok) throw new Error(res.error);
    setAuthToken(res.data.access_token);
    localStorage.setItem("cc_token", res.data.access_token);
    setToken(res.data.access_token);
    setUser(res.data.user);
    return res.data;
  };

  const register = async (email, password, fullName = "") => {
    const res = await request(
      "POST",
      "/auth/register",
      { email, password, full_name: fullName?.trim() || "" },
      { auth: false }
    );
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
      value={{
        token,
        user,
        isAuthenticated: !!token,
        ready,
        login,
        register,
        logout,
        liveEvents,
        liveStatus,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth() {
  return useContext(AuthContext);
}