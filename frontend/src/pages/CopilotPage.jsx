import { useAnalysis } from "../context/AnalysisContext.jsx";
import { buildSecurityRecommendations } from "../utils/analysisHelpers.js";
import CopilotPanel from "../components/CopilotPanel.jsx";

export default function CopilotPage() {
  const { analysisResult, behaviorResult, breachResult } = useAnalysis();

  const sessionRecommendations = buildSecurityRecommendations({
    analysisResult,
    behaviorResult,
    breachResult,
  });

  return <CopilotPanel sessionRecommendations={sessionRecommendations} />;
}
