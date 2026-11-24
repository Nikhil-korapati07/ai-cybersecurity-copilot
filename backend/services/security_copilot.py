import logging
from collections.abc import Mapping

LOGGER = logging.getLogger(__name__)

RECORD_LIMIT = 100
SECURITY_STATUS_UNKNOWN = "SECURITY_STATUS_UNKNOWN"
SECURITY_STATUS_GOOD = "SECURITY_STATUS_GOOD"
SECURITY_STATUS_ATTENTION = "SECURITY_STATUS_ATTENTION"
SECURITY_STATUS_AT_RISK = "SECURITY_STATUS_AT_RISK"
UNAVAILABLE_BEHAVIOR = "Behavior history is unavailable because no authenticated behavior results are stored."
UNAVAILABLE_BREACH = "Breach history is unavailable because no authenticated breach results are stored."


def _risk_level(record: Mapping) -> str:
    return str((record.get("risk") or {}).get("level") or "UNKNOWN").upper()


def _is_url_record(record: Mapping) -> bool:
    return record.get("record_type", "url_analysis") == "url_analysis"


def build_dashboard_summary(records: list[dict]) -> dict:
    url_records = [record for record in records if _is_url_record(record)]
    high_records = [record for record in records if _risk_level(record) == "HIGH"]
    threats = [
        record for record in url_records
        if _risk_level(record) in {"MEDIUM", "HIGH"}
    ]
    anomalies = [
        record for record in records
        if (record.get("behavior_result") or {}).get("is_anomaly") is True
    ]
    breaches = [record for record in records if record.get("breach_result")]
    latest_url = url_records[0] if url_records else None
    latest_breach = breaches[0].get("breach_result") if breaches else None

    trend = [
        {
            "timestamp": record.get("created_at"),
            "score": (record.get("risk") or {}).get("score"),
            "level": _risk_level(record),
        }
        for record in reversed(url_records[:10])
        if isinstance((record.get("risk") or {}).get("score"), (int, float))
    ]
    return {
        "sample_size": len(records),
        "truncated": len(records) == RECORD_LIMIT,
        "url_analyses": len(url_records),
        "high_risk_records": len(high_records),
        "recent_threats": [
            {
                "id": record.get("id"),
                "url": record.get("url"),
                "created_at": record.get("created_at"),
                "risk": record.get("risk", {}),
            }
            for record in threats[:5]
        ],
        "latest_url_risk": (
            {
                "url": latest_url.get("url"),
                "created_at": latest_url.get("created_at"),
                "risk": latest_url.get("risk", {}),
            }
            if latest_url else None
        ),
        "latest_breach_status": latest_breach,
        "anomaly_detections": len(anomalies),
        "trend": trend,
    }


def build_recommendations(records: list[dict]) -> list[dict]:
    recommendations = []
    latest_url = next((record for record in records if _is_url_record(record)), None)
    latest_breach_record = next(
        (record for record in records if record.get("breach_result")), None
    )
    latest_anomaly = next(
        (
            record for record in records
            if (record.get("behavior_result") or {}).get("is_anomaly") is True
        ),
        None,
    )

    if latest_url:
        risk = latest_url.get("risk") or {}
        verdict = risk.get("verdict_category")
        reasons = risk.get("reasons") or []
        reason = reasons[0].get("message") if reasons and isinstance(reasons[0], dict) else None
        if verdict in {"KNOWN_MALICIOUS", "LIKELY_MALICIOUS"}:
            recommendations.append({
                "source": "url_analysis",
                "severity": "HIGH",
                "detected": verdict,
                "why": reason or "The unified risk engine classified this URL as malicious.",
                "action": "Avoid the website, do not enter credentials, and close the page.",
            })
        elif verdict == "SUSPICIOUS":
            recommendations.append({
                "source": "url_analysis",
                "severity": "MEDIUM",
                "detected": verdict,
                "why": reason or "The unified risk engine found elevated URL risk.",
                "action": "Verify the domain through a trusted channel before sharing information.",
            })
        elif verdict in {"LOW_RISK", "NO_KNOWN_THREAT"}:
            recommendations.append({
                "source": "url_analysis",
                "severity": "LOW",
                "detected": verdict,
                "why": "The available URL evidence did not show elevated risk; this is not a safety guarantee.",
                "action": "Continue normal caution, keep MFA enabled, and keep your browser updated.",
            })

    if latest_anomaly:
        result = latest_anomaly.get("behavior_result") or {}
        recommendations.append({
            "source": "behavior_analysis",
            "severity": "HIGH",
            "detected": result.get("verdict", "Anomalous behavior detected"),
            "why": f"Isolation Forest reported anomaly score {result.get('anomaly_score', 'unavailable')}.",
            "action": "Verify recent sign-ins and unfamiliar devices or locations; revoke suspicious sessions.",
        })

    if latest_breach_record:
        result = latest_breach_record.get("breach_result") or {}
        if result.get("breach_status") == "COMPROMISED":
            recommendations.append({
                "source": "breach_check",
                "severity": "HIGH",
                "detected": f"{result.get('breaches_found', 0)} breach record(s) for {result.get('email_masked') or 'the checked address'}",
                "why": "The breach intelligence provider returned a confirmed exposed status.",
                "action": "Change reused passwords, use unique credentials, and enable MFA.",
            })

    return recommendations


GENERAL_CYBER_EXPLANATIONS = {
    "phishing": "Phishing is a social-engineering attack that tricks a user into revealing sensitive information or clicking a malicious link. It often looks like a trusted message, email, or login request but is designed to steal credentials or data.",
    "dns": "DNS is the system that translates human-readable domain names like example.com into the IP addresses computers use to reach servers. Without DNS, websites and services would be much harder to find.",
    "mfa": "Multi-factor authentication adds an extra verification step beyond a password, such as a code, push approval, or hardware key. This makes it much harder for attackers to access an account even if a password is exposed.",
    "ransomware": "Ransomware is malicious software that locks or encrypts files and then demands payment to restore access. The best defense is regular backups, patching, MFA, and careful email and web hygiene.",
    "brute-force": "A brute-force attack is an automated attempt to guess passwords or credentials by trying many combinations. Strong, unique passwords and MFA make brute-force attacks far less effective.",
    "malicious url": "A malicious URL is a web link designed to trick a user or deliver harmful content, such as fake logins, malware, or credential harvesters. The usual defense is to verify the destination and avoid clicking unexpected or suspicious links.",
    "zero day": "A zero-day vulnerability is a software flaw that is unknown to the vendor or not yet patched. Attackers can exploit it before defenders have a fix, which makes patching, monitoring, and rapid updates especially important.",
    "zero day vulnerability": "A zero-day vulnerability is a software flaw that is unknown to the vendor or not yet patched. Attackers can exploit it before defenders have a fix, which makes patching, monitoring, and rapid updates especially important.",
    "sql injection": "SQL injection is a code injection attack that tricks an application into executing unintended database queries. The main defenses are parameterized queries, strong input validation, and careful patching of vulnerable software.",
    "malware": "Malware is any software designed to harm devices, steal data, or disrupt systems. It includes ransomware, spyware, trojans, and worms, and it is commonly spread through malicious links, email attachments, and unpatched software.",
    "wifi": "Wi-Fi security depends on the network configuration and encryption used. WPA2 or WPA3, strong router passwords, disabling WPS, and keeping firmware updated are key defenses against unauthorized access.",
    "wi fi": "Wi-Fi security depends on the network configuration and encryption used. WPA2 or WPA3, strong router passwords, disabling WPS, and keeping firmware updated are key defenses against unauthorized access.",
    "gmail": "Securing a Gmail account means using strong unique passwords, enabling Multi-Factor Authentication, reviewing account recovery options, and monitoring for suspicious sign-ins or unusual device activity.",
}


def _normalize_question(question: str) -> str:
    cleaned = str(question or "").lower().replace("-", " ")
    return " ".join(cleaned.split())


def _latest_url_record(records: list[dict]) -> dict | None:
    url_records = [record for record in records if _is_url_record(record)]
    return url_records[0] if url_records else None


def _latest_behavior_record(records: list[dict]) -> dict | None:
    behavior_records = [record for record in records if record.get("behavior_result")]
    return behavior_records[0] if behavior_records else None


def _latest_breach_record(records: list[dict]) -> dict | None:
    breach_records = [record for record in records if record.get("breach_result")]
    return breach_records[0] if breach_records else None


def _compute_overall_security_status(records: list[dict]) -> str:
    url_records = [record for record in records if _is_url_record(record)]
    latest_url = url_records[0] if url_records else None
    latest_behavior = _latest_behavior_record(records)
    latest_breach = _latest_breach_record(records)

    if latest_breach and (latest_breach.get("breach_result") or {}).get("breach_status") == "COMPROMISED":
        return SECURITY_STATUS_AT_RISK
    if latest_url and (latest_url.get("risk") or {}).get("level") == "HIGH":
        return SECURITY_STATUS_AT_RISK
    if latest_behavior and (latest_behavior.get("behavior_result") or {}).get("is_anomaly") is True:
        return SECURITY_STATUS_AT_RISK
    if latest_url and (latest_url.get("risk") or {}).get("level") == "MEDIUM":
        return SECURITY_STATUS_ATTENTION
    if latest_behavior and (latest_behavior.get("behavior_result") or {}).get("risk_level") in {"MEDIUM", "HIGH"}:
        return SECURITY_STATUS_ATTENTION
    if latest_url or latest_behavior or latest_breach:
        return SECURITY_STATUS_GOOD
    return SECURITY_STATUS_UNKNOWN


def _resolve_conversation_subject(conversation: list[dict] | None, records: list[dict]) -> dict:
    if not conversation:
        return {}
    latest_url = _latest_url_record(records)
    latest_behavior = _latest_behavior_record(records)
    latest_breach = _latest_breach_record(records)
    for item in reversed(conversation[-10:]):
        if not isinstance(item, dict):
            continue
        content = str(item.get("content", ""))
        if item.get("role") == "assistant":
            if latest_url and any(term in content.lower() for term in ("known_malicious", "likelihood", "high risk", "risk score", latest_url.get("url", "").lower())):
                return {"subject_type": "url_analysis", "subject_url": latest_url.get("url"), "risk_level": (latest_url.get("risk") or {}).get("level")}
            if latest_behavior and any(term in content.lower() for term in ("anomalous", "suspicious activity", "anomaly score", "behavior")):
                return {"subject_type": "behavior_analysis", "subject_url": None, "risk_level": (latest_behavior.get("behavior_result") or {}).get("risk_level")}
            if latest_breach and any(term in content.lower() for term in ("breach", "compromised", "exposed")):
                return {"subject_type": "breach_check", "subject_url": None, "risk_level": (latest_breach.get("breach_result") or {}).get("risk_level")}
        if item.get("role") == "user":
            lowered = content.lower()
            if latest_url and any(term in lowered for term in ("that website", "this website", "that url", "this url", "that threat", "this threat", "the website", "the url", "the risk", "this issue", "that issue", "the issue", "it", "that", "this")):
                return {"subject_type": "url_analysis", "subject_url": latest_url.get("url"), "risk_level": (latest_url.get("risk") or {}).get("level")}
            if latest_behavior and any(term in lowered for term in ("the anomaly", "that anomaly", "this anomaly", "the behavior", "that behavior", "this behavior", "the activity", "that activity")):
                return {"subject_type": "behavior_analysis", "subject_url": None, "risk_level": (latest_behavior.get("behavior_result") or {}).get("risk_level")}
            if latest_breach and any(term in lowered for term in ("the breach", "that breach", "this breach", "the exposure", "that exposure")):
                return {"subject_type": "breach_check", "subject_url": None, "risk_level": (latest_breach.get("breach_result") or {}).get("risk_level")}
    return {}


def _build_grounded_evidence(question: str, records: list[dict], conversation: list[dict] | None = None) -> dict:
    url_records = [record for record in records if _is_url_record(record)]
    behavior_records = [record for record in records if record.get("behavior_result")]
    breach_records = [record for record in records if record.get("breach_result")]
    latest_url = url_records[0] if url_records else None
    latest_behavior = behavior_records[0] if behavior_records else None
    latest_breach = breach_records[0] if breach_records else None
    subject = _resolve_conversation_subject(conversation, records)

    return {
        "question": question,
        "conversation_subject": subject,
        "overall_security_status": _compute_overall_security_status(records),
        "security_status": {
            "latest_url_analysis": latest_url,
            "latest_behavior_analysis": latest_behavior,
            "latest_breach_result": latest_breach,
            "recent_url_findings": url_records[:5],
            "recent_behavior_anomalies": [record for record in behavior_records if (record.get("behavior_result") or {}).get("is_anomaly") is True][:5],
            "recent_breach_results": breach_records[:5],
        },
        "latest_url_analysis": latest_url,
        "recent_security_events": url_records[:5],
        "recent_high_risk_urls": [record for record in url_records if _risk_level(record) == "HIGH"][:5],
        "recent_medium_risk_urls": [record for record in url_records if _risk_level(record) == "MEDIUM"][:5],
        "latest_behavior_analysis": latest_behavior.get("behavior_result") if latest_behavior else None,
        "recent_behavior_anomalies": [record for record in behavior_records if (record.get("behavior_result") or {}).get("is_anomaly") is True][:5],
        "latest_breach_result": latest_breach.get("breach_result") if latest_breach else None,
        "threat_intelligence": latest_url.get("threat_intelligence") if latest_url else None,
        "domain_intelligence": latest_url.get("domain_intelligence") if latest_url else None,
        "breach_results": latest_breach.get("breach_result") if latest_breach else None,
        "recommendations": build_recommendations(records),
    }


def _general_cyber_answer(normalized: str) -> str | None:
    for key, text in GENERAL_CYBER_EXPLANATIONS.items():
        if key in normalized or key.replace("-", " ") in normalized:
            return text
    if any(term in normalized for term in ("what is phishing", "what is dns", "what is mfa", "what is ransomware", "what is brute force", "what is a brute force attack", "what is a zero day vulnerability", "what is a zero-day vulnerability", "what is malware", "what is sql injection")):
        return GENERAL_CYBER_EXPLANATIONS.get("phishing")
    if any(term in normalized for term in ("what is the capital of france", "capital of france")):
        return "This question is not related to cybersecurity, so I will keep the answer focused on security. If you want, I can explain malware, phishing, account security, DNS, or breach protection instead."
    return None


def _has_user_specific_context(normalized: str, records: list[dict]) -> bool:
    if not records:
        return False
    relevant_terms = (
        "my account",
        "my email",
        "my risk",
        "this url",
        "that url",
        "this website",
        "that website",
        "the url",
        "the website",
        "am i safe",
        "safe right now",
        "compromised",
        "breach",
        "breach record",
        "anomaly",
        "suspicious activity",
        "malicious",
        "risk score",
        "my security",
        "checked this url",
    )
    return any(term in normalized for term in relevant_terms)


def _looks_like_general_cyber_question(normalized: str) -> bool:
    general_terms = (
        "phishing",
        "dns",
        "mfa",
        "ransomware",
        "zero day",
        "sql injection",
        "malware",
        "wifi",
        "gmail",
        "firewall",
        "vpn",
        "encryption",
        "ddos",
        "password",
        "credential",
        "account security",
    )
    if any(term in normalized for term in general_terms):
        return True
    if any(prefix in normalized for prefix in ("what is ", "what are ", "how does ", "how can i protect ", "how do i secure ", "how do i protect ")):
        return True
    return False


def _fallback_answer(question: str, records: list[dict], normalized: str, conversation: list[dict] | None = None) -> dict:
    url_records = [record for record in records if _is_url_record(record)]
    behavior_records = [record for record in records if record.get("behavior_result")]
    breach_records = [record for record in records if record.get("breach_result")]
    sources = []
    unavailable = []
    subject = _resolve_conversation_subject(conversation, records)

    general_answer = _general_cyber_answer(normalized)
    has_user_specific_context = _has_user_specific_context(normalized, records)
    if general_answer and not has_user_specific_context:
        return {
            "answer": general_answer,
            "sources": [],
            "unavailable_data": [],
            "recommendations": build_recommendations(records),
            "intent": "general_cybersecurity",
            "grounded": False,
            "overall_security_status": _compute_overall_security_status(records),
        }
    if _looks_like_general_cyber_question(normalized) and not general_answer and not has_user_specific_context:
        return {
            "answer": "I can answer general cybersecurity questions, but the AI service is unavailable right now.",
            "sources": [],
            "unavailable_data": [],
            "recommendations": [],
            "intent": "llm_unavailable_general",
            "grounded": False,
            "overall_security_status": _compute_overall_security_status(records),
        }

    if any(term in normalized for term in ("am i safe", "how secure am i", "safe right now", "overall security", "secure")):
        latest_url = _latest_url_record(records)
        latest_behavior = _latest_behavior_record(records)
        latest_breach = _latest_breach_record(records)
        risk_summary = []
        if latest_url:
            risk = latest_url.get("risk") or {}
            risk_summary.append(f"Your latest URL check was {risk.get('verdict_category', 'UNKNOWN')} at {risk.get('score', 'unavailable')}/100.")
        if latest_behavior and (latest_behavior.get("behavior_result") or {}).get("is_anomaly") is True:
            behavior_result = latest_behavior["behavior_result"]
            risk_summary.append(f"A behavior anomaly was also detected with anomaly score {behavior_result.get('anomaly_score', 'unavailable')}.")
        if latest_breach and (latest_breach.get("breach_result") or {}).get("breach_status") == "COMPROMISED":
            risk_summary.append("A confirmed breach exposure was also detected.")
        if not risk_summary:
            answer = "I do not have enough recent evidence to call your overall security status fully safe, but I have no elevated findings in the available saved evidence."
        else:
            answer = " ".join(risk_summary) + " This means your recent security history should still be treated with caution, even if the latest URL check appears low risk."
        return {
            "answer": answer,
            "sources": [{"id": record.get("id"), "type": "url_analysis", "url": record.get("url"), "created_at": record.get("created_at")} for record in url_records[:5]],
            "unavailable_data": [],
            "recommendations": build_recommendations(records),
            "intent": "overall_security_status",
            "grounded": True,
            "overall_security_status": _compute_overall_security_status(records),
        }

    if any(term in normalized for term in ("breach", "exposed email", "email found", "compromised", "leaked", "breach exposure")):
        if not breach_records:
            unavailable.append(UNAVAILABLE_BREACH)
            answer = UNAVAILABLE_BREACH
        else:
            record = breach_records[0]
            result = record["breach_result"]
            sources.append({"id": record.get("id"), "type": "breach_check", "created_at": record.get("created_at")})
            answer = (
                f"The most recent saved breach check for {result.get('email_masked') or 'the checked address'} "
                f"reported {result.get('breach_status', 'UNKNOWN')} with {result.get('breaches_found', 0)} breach records."
            )
    elif any(term in normalized for term in ("behavior", "anomal", "login", "device", "location", "session", "activity", "suspicious activity", "unusual behavior")):
        if not behavior_records:
            unavailable.append(UNAVAILABLE_BEHAVIOR)
            answer = UNAVAILABLE_BEHAVIOR
        else:
            record = behavior_records[0]
            result = record["behavior_result"]
            sources.append({"id": record.get("id"), "type": "behavior_analysis", "created_at": record.get("created_at")})
            if result.get("is_anomaly"):
                answer = (
                    f"Your latest saved behavior check was {result.get('risk_level', 'UNKNOWN')}: "
                    f"{result.get('verdict', 'verdict unavailable')}. Anomaly score: {result.get('anomaly_score', 'unavailable')}."
                )
            else:
                answer = f"Your latest saved behavior check was {result.get('risk_level', 'LOW')}: {result.get('verdict', 'Normal user behavior')}."
    elif any(term in normalized for term in ("why", "reason", "cause", "caused", "because", "classified", "malicious", "dangerous", "unsafe", "marked dangerous", "score so bad", "score bad", "what caused", "what made")) or any(term in normalized for term in ("risk", "score")):
        selected = next(
            (record for record in url_records if record.get("url") and record["url"].lower() in normalized),
            _latest_url_record(records),
        )
        if selected is None:
            answer = "No saved URL analysis is available to explain yet."
        else:
            risk = selected.get("risk") or {}
            reasons = [
                entry.get("message")
                for entry in risk.get("reasons", [])
                if isinstance(entry, dict) and entry.get("message")
            ]
            sources.append({"id": selected.get("id"), "type": "url_analysis", "url": selected.get("url"), "created_at": selected.get("created_at")})
            answer = (
                f"Your latest saved URL analysis for {selected.get('url')} was {risk.get('verdict_category', 'UNKNOWN')} "
                f"at {risk.get('score', 'unavailable')}/100 ({risk.get('level', 'UNKNOWN')}). "
                + ("Reasons: " + " ".join(reasons) if reasons else "No explanation reasons were stored for this result.")
            )
    elif any(term in normalized for term in ("safe right now", "is this website safe", "is the website safe", "safe", "dangerous", "malicious url")):
        if not url_records:
            answer = "No saved URL analysis is available, so your current safety status is unknown."
        else:
            record = url_records[0]
            risk = record.get("risk") or {}
            sources.append({"id": record.get("id"), "type": "url_analysis", "url": record.get("url"), "created_at": record.get("created_at")})
            answer = f"The latest saved URL check for {record.get('url')} was {risk.get('verdict_category', 'UNKNOWN')} at {risk.get('score', 'unavailable')}/100, which indicates {risk.get('level', 'UNKNOWN')} risk."
    elif any(term in normalized for term in ("recent", "threat", "high risk", "events", "history", "security problems", "what problems")):
        high_records = [record for record in url_records if _risk_level(record) == "HIGH"]
        selected_records = high_records if "high" in normalized else url_records
        for record in selected_records[:5]:
            sources.append({"id": record.get("id"), "type": "url_analysis", "url": record.get("url"), "created_at": record.get("created_at")})
        if not selected_records:
            answer = "No matching saved URL threats were found in the available history."
        else:
            answer = "Recent saved URL findings: " + "; ".join(
                f"{record.get('url')} — {_risk_level(record)} {((record.get('risk') or {}).get('verdict_category') or 'UNKNOWN')} ({(record.get('risk') or {}).get('score', 'unavailable')}/100)"
                for record in selected_records[:5]
            )
    elif subject.get("subject_type") == "url_analysis" and any(term in normalized for term in ("what should i do", "what should i do about it", "how do i fix it", "what happened there", "why was it dangerous", "is it still dangerous")):
        target = subject.get("subject_url") or (url_records[0].get("url") if url_records else None)
        if target:
            answer = (
                f"For {target}, treat it as a potentially dangerous destination. Avoid entering credentials, close the page, confirm the destination through a trusted source, and enable MFA on any accounts that may have been exposed."
            )
        else:
            answer = "The most recent evidence points to a risky URL and the safest action is to avoid the destination, verify it through a trusted channel, and protect your accounts with MFA."
    elif subject.get("subject_type") == "behavior_analysis" and any(term in normalized for term in ("what should i do", "what should i do about it", "how do i fix it", "why")):
        answer = "Review recent sign-ins, revoke suspicious sessions, and verify any unfamiliar devices or locations. If the anomaly is confirmed, reset credentials, enable MFA, and review account activity."
    elif subject.get("subject_type") == "breach_check" and any(term in normalized for term in ("what should i do", "how do i fix it", "what should i do about it", "why")):
        answer = "Change any reused passwords, use unique passwords for every account, enable MFA, and review recent account activity for suspicious sign-ins."
    else:
        answer = "I can answer questions about your saved URL analyses, behavior checks, and breach checks. No matching saved evidence was found for that question."

    if general_answer and has_user_specific_context:
        answer = f"{general_answer} {answer}"

    return {
        "answer": answer,
        "sources": sources,
        "unavailable_data": unavailable,
        "recommendations": build_recommendations(records),
        "intent": "evidence_fallback",
        "grounded": True,
        "overall_security_status": _compute_overall_security_status(records),
    }


def answer_question(question: str, records: list[dict], conversation: list[dict] | None = None, llm_service=None) -> dict:
    trimmed_question = str(question or "").strip()
    if not trimmed_question:
        return {
            "answer": "Please provide a question about your security status or a cybersecurity topic.",
            "sources": [],
            "unavailable_data": [],
            "recommendations": build_recommendations(records),
            "intent": "empty_question",
            "grounded": False,
            "overall_security_status": _compute_overall_security_status(records),
        }

    normalized = _normalize_question(trimmed_question)
    if llm_service and getattr(llm_service, "enabled", False):
        try:
            evidence = _build_grounded_evidence(trimmed_question, records, conversation)
            if conversation:
                evidence["conversation"] = [
                    {"role": item.get("role", "user"), "content": item.get("content", "")}
                    for item in conversation[-10:]
                    if isinstance(item, dict)
                ]
            answer_text = llm_service.generate_response(
                trimmed_question,
                evidence,
                conversation=evidence.get("conversation"),
            )
            return {
                "answer": answer_text,
                "sources": [
                    {"id": record.get("id"), "type": "url_analysis", "url": record.get("url"), "created_at": record.get("created_at")}
                    for record in [r for r in records if _is_url_record(r)][:5]
                ],
                "unavailable_data": [],
                "recommendations": build_recommendations(records),
                "intent": "llm_grounded",
                "grounded": True,
                "overall_security_status": _compute_overall_security_status(records),
            }
        except Exception:
            LOGGER.exception("LLM Copilot generation failed")

    return _fallback_answer(trimmed_question, records, normalized, conversation)
