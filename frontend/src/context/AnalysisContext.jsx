import { createContext, useContext, useState, useEffect, useCallback } from "react";
import { request } from "../api.js";

const API_BASE = (
  import.meta.env.VITE_API_URL || "http://127.0.0.1:8000"
).replace(/\/$/, "");

const AnalysisContext = createContext(null);

export function AnalysisProvider({ children }) {

  const [backendStatus, setBackendStatus] = useState("Checking...");

  // URL analysis state
  const [url, setUrl] = useState("");
  const [analysisResult, setAnalysisResult] = useState(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [analysisError, setAnalysisError] = useState("");

  // Behavior analysis state
  const [behaviorData, setBehaviorData] = useState({
    login_hour: 14,
    login_frequency: 3,
    failed_login_attempts: 0,
    session_duration_minutes: 35,
    resources_accessed: 12,
    data_transfer_mb: 20,
    request_frequency: 20,
    new_device: 0,
    new_location: 0,
  });
  const [behaviorResult, setBehaviorResult] = useState(null);
  const [behaviorAnalyzing, setBehaviorAnalyzing] = useState(false);
  const [behaviorError, setBehaviorError] = useState("");

  // Breach intelligence state
  const [breachEmail, setBreachEmail] = useState("");
  const [breachResult, setBreachResult] = useState(null);
  const [breachAnalyzing, setBreachAnalyzing] = useState(false);
  const [breachError, setBreachError] = useState("");
  const [showAllBreaches, setShowAllBreaches] = useState(false);

  // Fetch backend health on mount
  useEffect(() => {
    fetch(API_BASE + "/health")
      .then((response) => (response.ok ? response.json() : Promise.reject()))
      .then((data) => setBackendStatus(data.status))
      .catch(() => setBackendStatus("unavailable"));
  }, []);

  const runAnalysis = useCallback(async (body, setResult, setError) => {
    const response = await request("POST", "/analyze-url", body, { auth: true });
    if (!response.ok) {
      setError(response.error);
      return;
    }
    setResult(response.data);
  }, []);

  const analyzeUrl = useCallback(async () => {
    if (!url.trim()) {
      setAnalysisError("Please enter a URL.");
      return;
    }
    setAnalyzing(true);
    setAnalysisError("");
    try {
      await runAnalysis({ url: url.trim() }, setAnalysisResult, setAnalysisError);
    } finally {
      setAnalyzing(false);
    }
  }, [url, runAnalysis]);

  const analyzeBehavior = useCallback(async () => {
    setBehaviorAnalyzing(true);
    setBehaviorError("");
    setBehaviorResult(null);
    try {
      const payload = {};
      for (const key of Object.keys(behaviorData)) {
        payload[key] = Number(behaviorData[key]);
      }
      const response = await request("POST", "/analyze-behavior", payload, { auth: true });
      if (!response.ok) {
        setBehaviorError(response.error);
        return;
      }
      setBehaviorResult(response.data);
    } finally {
      setBehaviorAnalyzing(false);
    }
  }, [behaviorData]);

  const checkBreach = useCallback(async () => {
    if (!breachEmail.trim()) {
      setBreachError("Please enter an email address.");
      return;
    }
    setBreachAnalyzing(true);
    setBreachError("");
    setBreachResult(null);
    setShowAllBreaches(false);
    try {
      const response = await request("POST", "/check-breach", { email: breachEmail.trim() }, { auth: true });
      if (!response.ok) {
        setBreachError(response.error);
        return;
      }
      setBreachResult(response.data);
    } finally {
      setBreachAnalyzing(false);
    }
  }, [breachEmail]);

  const clearAnalysis = useCallback(() => {
    setAnalysisResult(null);
    setAnalysisError("");
    setUrl("");
  }, []);

  const clearBehavior = useCallback(() => {
    setBehaviorResult(null);
    setBehaviorError("");
  }, []);

  const clearBreach = useCallback(() => {
    setBreachResult(null);
    setBreachError("");
    setBreachEmail("");
    setShowAllBreaches(false);
  }, []);

  const value = {
    // Backend
    backendStatus,
    isBackendHealthy: backendStatus === "healthy",

    // URL analysis
    url, setUrl,
    analysisResult, setAnalysisResult,
    analyzing, setAnalyzing,
    analysisError, setAnalysisError,
    analyzeUrl,
    clearAnalysis,

    // Behavior analysis
    behaviorData, setBehaviorData,
    behaviorResult, setBehaviorResult,
    behaviorAnalyzing,
    behaviorError, setBehaviorError,
    analyzeBehavior,
    clearBehavior,

    // Breach intelligence
    breachEmail, setBreachEmail,
    breachResult, setBreachResult,
    breachAnalyzing,
    breachError, setBreachError,
    showAllBreaches, setShowAllBreaches,
    checkBreach,
    clearBreach,
  };

  return (
    <AnalysisContext.Provider value={value}>
      {children}
    </AnalysisContext.Provider>
  );
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAnalysis() {
  const ctx = useContext(AnalysisContext);
  if (!ctx) {
    throw new Error("useAnalysis must be used within AnalysisProvider");
  }
  return ctx;
}
