import { useState } from "react";
import { useNavigate } from "react-router-dom";

/**
 * Minimal authentication card: Register / Login backed by
 * /auth/register and /auth/login. Never stores passwords.
 *
 * `mode` ("login" | "register") fixes the form; the toggle navigates
 * to the opposite route so the two auth pages stay separate.
 */
export default function AuthCard({ mode = "login", onSuccess }) {
  const isLogin = mode !== "register";
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError("");
    if (!isLogin && password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      await onSuccess(email, password, isLogin === false);
    } catch (caught) {
      setError(caught.message || "Authentication failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="auth-card">
      <h3>{isLogin ? "Sign In" : "Create Account"}</h3>
      <p className="muted">
        {isLogin
          ? "Access your saved security analysis history."
          : "Register to persist your security analyses."}
      </p>
      <form onSubmit={handleSubmit}>
        <input
          type="email"
          placeholder="email@example.com"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          required
        />
        <input
          type="password"
          placeholder="Password (min 8 characters)"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
          minLength={8}
        />
        {!isLogin && (
          <input
            type="password"
            placeholder="Confirm Password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            required
            minLength={8}
          />
        )}
        <button type="submit" disabled={busy}>
          {busy
            ? isLogin
              ? "Signing in..."
              : "Creating account..."
            : isLogin
            ? "Sign In"
            : "Create Account"}
        </button>
      </form>
      <button
        type="button"
        className="text-button"
        onClick={() => {
          navigate(isLogin ? "/register" : "/login");
        }}
      >
        {isLogin ? "Need an account? Register" : "Already registered? Sign In"}
      </button>
      {error && <p className="analysis-error">{error}</p>}
    </div>
  );
}