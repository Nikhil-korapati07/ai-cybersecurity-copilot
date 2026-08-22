from concurrent.futures import ThreadPoolExecutor, as_completed


class ThreatIntelligenceService:
    def __init__(self, providers):
        self.providers = list(providers)

    def check(self, url: str) -> dict:
        results = [None] * len(self.providers)
        with ThreadPoolExecutor(max_workers=max(1, len(self.providers))) as executor:
            futures = {
                executor.submit(provider.check, url): index
                for index, provider in enumerate(self.providers)
            }
            for future in as_completed(futures):
                index = futures[future]
                provider = self.providers[index]
                try:
                    results[index] = future.result()
                except Exception:
                    results[index] = provider.result(
                        "unavailable",
                        message="Threat-intelligence provider could not be completed",
                    )

        statuses = [result["status"] for result in results]
        if statuses and all(status == "not_configured" for status in statuses):
            overall_status = "not_configured"
        elif statuses and all(status == "unavailable" for status in statuses):
            overall_status = "unavailable"
        elif statuses and all(status == "success" for status in statuses):
            overall_status = "success"
        elif any(status == "success" for status in statuses):
            overall_status = "partial"
        else:
            overall_status = "failed"

        return {
            "status": overall_status,
            "providers": results,
        }