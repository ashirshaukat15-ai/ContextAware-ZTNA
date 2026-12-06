# Load the thresholds (In the future, we will read these from config.yaml)
ALLOW_MAX = 40
RESTRICT_MAX = 70
DENY_MIN = 71

def make_decision(risk_score, event_type):
    """
    Takes the risk score and decides what to do with the IP.
    Returns a dictionary matching the agreed 'Decision' format.
    """
    
    # 1. Apply the rules
    if risk_score <= ALLOW_MAX:
        action = "allow"
        ttl = 0 # 0 seconds because we don't block allowed traffic
    elif risk_score <= RESTRICT_MAX:
        action = "restrict"
        ttl = 300 # Quarantine for 5 minutes
    else:
        action = "deny"
        ttl = 600 # Block for 10 minutes
        
    # 2. Format the decision (matches docs/interface.md)
    decision = {
        "action": action,
        "ttl_seconds": ttl,
        "risk_score": risk_score,
        "reason": event_type
    }
    
    return decision

# --- TEST THE POLICY ENGINE ---
if __name__ == "__main__":
    print("--- POLICY ENGINE TEST ---")
    
    # Test 1: Low Risk (Normal traffic)
    score_1 = 30
    print(f"Score: {score_1} -> Decision: {make_decision(score_1, 'normal')}")
    
    # Test 2: Medium Risk (Suspicious)
    score_2 = 60
    print(f"Score: {score_2} -> Decision: {make_decision(score_2, 'port_scan')}")
    
    # Test 3: High Risk (Definite Attack)
    score_3 = 90
    print(f"Score: {score_3} -> Decision: {make_decision(score_3, 'brute_force')}")
