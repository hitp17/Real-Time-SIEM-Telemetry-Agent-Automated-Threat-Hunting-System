# Demo/demo_phase8_ai.py
import requests

BASE_URL = "http://127.0.0.1:8000/api/v1"

print("=== Phase 8 AI SOC Analyst Demonstration ===")

# 1. Ask Natural Language Questions
queries = [
    "Show suspicious activity from today.",
    "Find possible brute-force attacks.",
    "Show all PowerShell activity.",
    "What happened on Beast?",
]

for q in queries:
    print(f"\n[Analyst Query]: \"{q}\"")
    res = requests.post(f"{BASE_URL}/ai/chat", json={"query": q}).json()
    print(f"[AI Answer]: {res.get('answer')}")
    data = res.get("data", [])
    if data:
        print(f"  └─ First matched telemetry record: {data[0]}")

# 2. Test AI Incident Summary & Recommendations (Phase 7 Incident)
incidents = requests.get(f"{BASE_URL}/incidents/").json()
if incidents:
    inc_id = incidents[0]["id"]
    print(f"\n--- AI Incident #{inc_id} Investigation Summary ---")
    investigation = requests.get(f"{BASE_URL}/ai/incident/{inc_id}/investigate").json()
    
    print(f"Host: {investigation['host']}")
    print(f"Severity: {investigation['severity']}")
    print(f"Evidence-Based Assessment: {investigation['assessment']}")
    print("\nMITRE Attack Path Progression:")
    for stage in investigation["mitre_attack_path"]:
        print(f"  ↓ {stage}")

    print("\nRecommended Next Steps (Playbook):")
    for step in investigation["recommendations"]:
        print(f"  {step}")