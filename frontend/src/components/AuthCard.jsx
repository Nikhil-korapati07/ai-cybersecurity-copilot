import { useRef, useState } from "react";
import { useNavigate } from "react-router-dom";

export default function AuthCard({ mode = "login", onSuccess }) {
  const isLogin = mode !== "register";
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [focusedField, setFocusedField] = useState(null);
  const [buttonOffset, setButtonOffset] = useState({ x: 0, y: 0 });
  const [authState, setAuthState] = useState("idle");
  const [activeIntelNode, setActiveIntelNode] = useState(null);
  const buttonRef = useRef(null);

  const handleVisualPointerMove = (event) => {
    const bounds = event.currentTarget.getBoundingClientRect();
    const x = ((event.clientX - bounds.left) / bounds.width) * 640;
    const y = ((event.clientY - bounds.top) / bounds.height) * 300;
    const nodes = [
      ["threat", 108, 70],
      ["phishing", 320, 32],
      ["domain", 532, 70],
      ["behavior", 88, 208],
      ["breach", 270, 264],
      ["risk", 460, 222],
      ["copilot", 556, 150],
    ];
    let closestNode = null;
    let closestDistance = 52;

    for (const [name, nodeX, nodeY] of nodes) {
      const distance = Math.hypot(x - nodeX, y - nodeY);
      if (distance < closestDistance) {
        closestNode = name;
        closestDistance = distance;
      }
    }

    const nextActive = closestNode || (Math.hypot(x - 320, y - 150) < 92 ? "core" : null);
    setActiveIntelNode((current) => current === nextActive ? current : nextActive);
  };

  const handleButtonMove = (event) => {
    if (!buttonRef.current) return;
    const rect = buttonRef.current.getBoundingClientRect();
    const px = (event.clientX - rect.left) / rect.width - 0.5;
    const py = (event.clientY - rect.top) / rect.height - 0.5;
    setButtonOffset({ x: px * 3, y: py * 3 });
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError("");

    if (!isLogin && !fullName.trim()) {
      setError("Please enter your full name.");
      return;
    }

    if (!isLogin && password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setBusy(true);
    setAuthState("authenticating");
    const verifyTimer = window.setTimeout(() => setAuthState("verifying"), 320);
    const securityTimer = window.setTimeout(() => setAuthState("security-check"), 720);

    try {
      await onSuccess(email, password, fullName.trim(), !isLogin);
      setAuthState("secured");
    } catch (caught) {
      setError(caught.message || "Authentication failed.");
      setAuthState("error");
      window.setTimeout(() => setAuthState("idle"), 1100);
    } finally {
      window.clearTimeout(verifyTimer);
      window.clearTimeout(securityTimer);
      setBusy(false);
    }
  };

  return (
    <div className="cyco-auth-shell">
      <div className="cyco-auth-backdrop" aria-hidden="true" />

      <div className="cyco-auth-layout">
        <section className="cyco-auth-story" aria-label="CYCO security overview">
          <header className="cyco-brand-lockup">
            <div className="cyco-brand-mark">C</div>
            <div className="cyco-brand-copy">
              <span className="cyco-brand-name">CYCO</span>
              <span className="cyco-brand-meta">CYBERSECURITY COPILOT</span>
            </div>
          </header>

          <div className="cyco-status-line">
            <span className="cyco-status-dot" />
            <span>CONTINUOUS SECURITY MONITORING</span>
          </div>

          <h1 className="cyco-story-headline">
            <span>Your security.</span>
            <span>Always one step ahead.</span>
          </h1>

          <p className="cyco-story-copy">
            CYCO continuously monitors your digital world, detects threats, and helps keep your accounts and data protected.
          </p>

          <div
            className={`cyco-hero-visual cyco-intel-visual${activeIntelNode ? " is-engaged" : ""}`}
            aria-hidden="true"
            onPointerMove={handleVisualPointerMove}
            onPointerLeave={() => setActiveIntelNode(null)}
          >
            <svg viewBox="0 0 640 300" preserveAspectRatio="xMidYMid meet">
              <defs>
                <radialGradient id="cyco-core-fill" cx="50%" cy="42%" r="65%">
                  <stop offset="0%" stopColor="#173c55" stopOpacity="0.92" />
                  <stop offset="72%" stopColor="#091d2c" stopOpacity="0.94" />
                  <stop offset="100%" stopColor="#071521" stopOpacity="0.76" />
                </radialGradient>
                <linearGradient id="cyco-core-edge" x1="0" y1="0" x2="1" y2="1">
                  <stop offset="0%" stopColor="#92e7ff" stopOpacity="0.92" />
                  <stop offset="50%" stopColor="#55aaff" stopOpacity="0.62" />
                  <stop offset="100%" stopColor="#8de5ff" stopOpacity="0.82" />
                </linearGradient>
                <filter id="cyco-core-glow" x="-60%" y="-60%" width="220%" height="220%">
                  <feGaussianBlur stdDeviation="8" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>

              <g className="cyco-intel-connections" fill="none">
                <path id="cyco-path-threat" className="cyco-intel-link" d="M108 70 C155 82 210 113 271 137" />
                <path id="cyco-path-phishing" className="cyco-intel-link" d="M320 32 C320 65 320 91 320 108" />
                <path id="cyco-path-domain" className="cyco-intel-link" d="M532 70 C486 84 429 113 369 137" />
                <path id="cyco-path-behavior" className="cyco-intel-link" d="M88 208 C152 203 209 186 270 164" />
                <path id="cyco-path-breach" className="cyco-intel-link" d="M270 264 C284 224 300 195 312 193" />
                <path id="cyco-path-risk" className="cyco-intel-link" d="M460 222 C416 201 383 181 369 164" />
                <path id="cyco-path-copilot" className="cyco-intel-link" d="M556 150 C493 149 429 150 373 150" />
              </g>

              <g className="cyco-intel-signals" aria-hidden="true">
                <circle r="2.2"><animateMotion dur="5.8s" repeatCount="indefinite"><mpath href="#cyco-path-threat" /></animateMotion></circle>
                <circle r="2.2"><animateMotion dur="6.6s" begin="1.7s" repeatCount="indefinite"><mpath href="#cyco-path-phishing" /></animateMotion></circle>
                <circle r="2.2"><animateMotion dur="6.2s" begin="2.4s" repeatCount="indefinite"><mpath href="#cyco-path-risk" /></animateMotion></circle>
                <circle r="2.2"><animateMotion dur="7s" begin="0.9s" repeatCount="indefinite"><mpath href="#cyco-path-copilot" /></animateMotion></circle>
              </g>

              <g className={`cyco-intel-core${activeIntelNode === "core" ? " is-active" : ""}`}>
                <ellipse className="cyco-orbit cyco-orbit-outer" cx="320" cy="150" rx="121" ry="67" />
                <ellipse className="cyco-orbit cyco-orbit-inner" cx="320" cy="150" rx="94" ry="48" />
                <ellipse className="cyco-orbit cyco-orbit-tilted" cx="320" cy="150" rx="108" ry="54" />
                <circle className="cyco-core-aura" cx="320" cy="150" r="65" filter="url(#cyco-core-glow)" />
                <circle className="cyco-core-disc" cx="320" cy="150" r="51" fill="url(#cyco-core-fill)" stroke="url(#cyco-core-edge)" />
                <path className="cyco-core-shield-back" d="M320 111 L350 121 L350 146 C350 164 337 177 320 185 C303 177 290 164 290 146 L290 121 Z" />
                <path className="cyco-core-shield-front" d="M320 118 L343 126 L343 146 C343 160 333 171 320 177 C307 171 297 160 297 146 L297 126 Z" />
                <path className="cyco-core-mark" d="M312 147 L318 153 L329 139" />
                <text className="cyco-core-name" x="320" y="137" textAnchor="middle">CYCO</text>
                <text className="cyco-core-caption" x="320" y="198" textAnchor="middle">INTELLIGENCE CORE</text>
              </g>

              <g className={`cyco-intel-node cyco-node-threat${activeIntelNode === "threat" ? " is-active" : ""}`} transform="translate(108 70)">
                <circle className="cyco-node-halo" r="18" />
                <circle className="cyco-node-icon-bg" r="13" />
                <path className="cyco-node-icon" d="M-6 -5 L0 -8 L6 -5 V0 C6 4 3 7 0 8 C-3 7 -6 4 -6 0 Z M-3 0 L-1 2 L3 -3" />
                <text className="cyco-node-label" x="0" y="31" textAnchor="middle">THREAT INTELLIGENCE</text>
              </g>

              <g className={`cyco-intel-node cyco-node-phishing${activeIntelNode === "phishing" ? " is-active" : ""}`} transform="translate(320 32)">
                <circle className="cyco-node-halo" r="18" />
                <circle className="cyco-node-icon-bg" r="13" />
                <path className="cyco-node-icon" d="M-7 -4 H7 V5 H-7 Z M-7 -3 L0 2 L7 -3 M3 -7 L6 -10 M5 -9 L9 -9" />
                <text className="cyco-node-label" x="0" y="31" textAnchor="middle">PHISHING DETECTION</text>
              </g>

              <g className={`cyco-intel-node cyco-node-domain${activeIntelNode === "domain" ? " is-active" : ""}`} transform="translate(532 70)">
                <circle className="cyco-node-halo" r="18" />
                <circle className="cyco-node-icon-bg" r="13" />
                <circle className="cyco-node-icon" cx="-5" cy="-4" r="2.4" />
                <circle className="cyco-node-icon" cx="5" cy="-4" r="2.4" />
                <circle className="cyco-node-icon" cx="0" cy="5" r="2.4" />
                <path className="cyco-node-icon" d="M-3 -3 L-1 3 M3 -3 L1 3 M-2 -4 H2" />
                <text className="cyco-node-label" x="0" y="31" textAnchor="middle">DOMAIN INTELLIGENCE</text>
              </g>

              <g className={`cyco-intel-node cyco-node-behavior${activeIntelNode === "behavior" ? " is-active" : ""}`} transform="translate(88 208)">
                <circle className="cyco-node-halo" r="18" />
                <circle className="cyco-node-icon-bg" r="13" />
                <path className="cyco-node-icon" d="M-8 1 H-5 L-2 -4 L1 5 L4 -2 L6 1 H8" />
                <text className="cyco-node-label" x="0" y="31" textAnchor="middle">BEHAVIORAL ANOMALY</text>
                <text className="cyco-node-label cyco-node-label-second" x="0" y="43" textAnchor="middle">DETECTION</text>
              </g>

              <g className={`cyco-intel-node cyco-node-breach${activeIntelNode === "breach" ? " is-active" : ""}`} transform="translate(270 264)">
                <circle className="cyco-node-halo" r="18" />
                <circle className="cyco-node-icon-bg" r="13" />
                <rect className="cyco-node-icon" x="-6" y="-2" width="12" height="9" rx="1.5" />
                <path className="cyco-node-icon" d="M-4 -2 V-5 A4 4 0 0 1 4 -5 V-2 M0 1 V4" />
                <text className="cyco-node-label" x="0" y="29" textAnchor="middle">BREACH DETECTION</text>
              </g>

              <g className={`cyco-intel-node cyco-node-risk${activeIntelNode === "risk" ? " is-active" : ""}`} transform="translate(460 222)">
                <circle className="cyco-node-halo" r="18" />
                <circle className="cyco-node-icon-bg" r="13" />
                <path className="cyco-node-icon" d="M-7 4 L-3 0 L0 2 L6 -5 M2 -5 H6 V-1" />
                <text className="cyco-node-label" x="0" y="31" textAnchor="middle">RISK ASSESSMENT</text>
              </g>

              <g className={`cyco-intel-node cyco-node-copilot${activeIntelNode === "copilot" ? " is-active" : ""}`} transform="translate(556 150)">
                <circle className="cyco-node-halo" r="18" />
                <circle className="cyco-node-icon-bg" r="13" />
                <path className="cyco-node-icon" d="M-6 -5 H6 V3 H1 L-3 7 V3 H-6 Z M-2 -1 H2 M0 -3 V1" />
                <text className="cyco-node-label" x="0" y="31" textAnchor="middle">COPILOT</text>
              </g>
            </svg>
          </div>

          <div className="cyco-capability-row">
            <div className="cyco-capability-item">
              <span className="cyco-capability-title">THREAT DETECTION</span>
              <span className="cyco-capability-detail">Real-time analysis</span>
            </div>
            <div className="cyco-capability-item">
              <span className="cyco-capability-title">PHISHING PROTECTION</span>
              <span className="cyco-capability-detail">Intelligent URL checks</span>
            </div>
            <div className="cyco-capability-item">
              <span className="cyco-capability-title">BREACH MONITORING</span>
              <span className="cyco-capability-detail">Exposure detection</span>
            </div>
          </div>
        </section>

        <aside className="cyco-auth-panel">
          <div className="cyco-auth-card">
            <div className="cyco-card-header">
              <p className="cyco-eyebrow">CYCO AUTHENTICATION</p>
              <h2>{isLogin ? "Welcome back" : "Create your CYCO account"}</h2>
              <p className="cyco-card-subtitle">
                {isLogin ? "Continue to your secure workspace." : "Set up secure access for your workspace."}
              </p>
            </div>

            <form className="cyco-auth-form" onSubmit={handleSubmit}>
              {!isLogin && (
                <div className={`cyco-entry-group ${focusedField === "fullName" ? "focused" : ""}`}>
                  <label htmlFor="fullName">Full Name</label>
                  <input
                    id="fullName"
                    type="text"
                    value={fullName}
                    onChange={(event) => setFullName(event.target.value)}
                    onFocus={() => setFocusedField("fullName")}
                    onBlur={() => setFocusedField(null)}
                    placeholder="Jane Security"
                    autoComplete="name"
                  />
                </div>
              )}

              <div className={`cyco-entry-group ${focusedField === "email" ? "focused" : ""}`}>
                <label htmlFor="email">EMAIL</label>
                <input
                  id="email"
                  type="email"
                  value={email}
                  onChange={(event) => setEmail(event.target.value)}
                  onFocus={() => setFocusedField("email")}
                  onBlur={() => setFocusedField(null)}
                  placeholder="name@cyco.com"
                  autoComplete="email"
                  required
                />
              </div>

              <div className={`cyco-entry-group ${focusedField === "password" ? "focused" : ""}`}>
                <label htmlFor="password">PASSWORD</label>
                <div className="cyco-password-shell">
                  <input
                    id="password"
                    type={showPassword ? "text" : "password"}
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    onFocus={() => setFocusedField("password")}
                    onBlur={() => setFocusedField(null)}
                    placeholder="Enter your password"
                    autoComplete={isLogin ? "current-password" : "new-password"}
                    minLength={8}
                    required
                  />
                  <button type="button" className="cyco-inline-toggle" onClick={() => setShowPassword((value) => !value)}>
                    {showPassword ? "Hide" : "Show"}
                  </button>
                </div>
              </div>

              {!isLogin && (
                <div className={`cyco-entry-group ${focusedField === "confirmPassword" ? "focused" : ""}`}>
                  <label htmlFor="confirmPassword">CONFIRM PASSWORD</label>
                  <div className="cyco-password-shell">
                    <input
                      id="confirmPassword"
                      type={showConfirmPassword ? "text" : "password"}
                      value={confirmPassword}
                      onChange={(event) => setConfirmPassword(event.target.value)}
                      onFocus={() => setFocusedField("confirmPassword")}
                      onBlur={() => setFocusedField(null)}
                      placeholder="Confirm your password"
                      autoComplete="new-password"
                      minLength={8}
                      required
                    />
                    <button type="button" className="cyco-inline-toggle" onClick={() => setShowConfirmPassword((value) => !value)}>
                      {showConfirmPassword ? "Hide" : "Show"}
                    </button>
                  </div>
                </div>
              )}

              {isLogin && (
                <button type="button" className="cyco-inline-link" onClick={() => navigate("/login")}>
                  Forgot password?
                </button>
              )}

              <button
                ref={buttonRef}
                type="submit"
                className={`cyco-primary-button ${authState !== "idle" ? authState : ""}`}
                disabled={busy}
                onPointerMove={handleButtonMove}
                onPointerLeave={() => setButtonOffset({ x: 0, y: 0 })}
                style={{ transform: `translate(${buttonOffset.x}px, ${buttonOffset.y}px)` }}
              >
                <span className="cyco-button-label">
                  {busy || authState === "authenticating"
                    ? "Authenticating..."
                    : authState === "verifying"
                      ? "Verifying identity..."
                      : authState === "security-check"
                        ? "Security check..."
                        : authState === "secured"
                          ? "Session secured"
                          : authState === "error"
                            ? "Try again"
                            : isLogin
                              ? "SIGN IN"
                              : "CREATE ACCOUNT"}
                </span>
                <span className="cyco-primary-arrow">→</span>
              </button>

              <button type="button" className="cyco-switch-link" onClick={() => navigate(isLogin ? "/register" : "/login")}>
                {isLogin ? "New to CYCO? Create account" : "Already have an account? Sign in"}
              </button>

              {error && <div className="cyco-form-error">{error}</div>}
            </form>
          </div>
        </aside>
      </div>
    </div>
  );
}
