import time

# This is a list of IPs that should NEVER be blocked (from config.yaml)
TRUSTED_IPS = ["10.10.10.1", "10.10.20.1", "10.10.99.11", "10.10.99.12"]

# This simulates the pfSense firewall lists. 
# In the future, these will be real SSH commands to pfSense.
blocked_ips = set()
quarantine_ips = set()

def apply_action(ip, decision):
    """
    Takes the IP and the decision from the Policy Engine and applies it.
    """
    action = decision["action"]
    ttl = decision["ttl_seconds"]
    reason = decision["reason"]
    
    # 1. SAFETY CHECK: Whitelist
    if ip in TRUSTED_IPS:
        print(f"[SKIPPED] {ip} is a trusted IP. Cannot block.")
        return
        
    # 2. DUPLICATE CHECK
    if ip in blocked_ips or ip in quarantine_ips:
        print(f"[SKIPPED] {ip} is already in a restricted list.")
        return
        
    # 3. APPLY ACTION
    if action == "deny":
        blocked_ips.add(ip)
        print(f"[ENFORCED] Blocked {ip} for {ttl}s. Reason: {reason}")
        
    elif action == "restrict":
        quarantine_ips.add(ip)
        print(f"[ENFORCED] Quarantined {ip} for {ttl}s. Reason: {reason}")
        
    elif action == "allow":
        print(f"[ALLOWED] {ip} is safe. No action taken.")
        
    return ttl

def revert_action(ip):
    """
    Removes the IP from the firewall when the time limit expires.
    """
    if ip in blocked_ips:
        blocked_ips.remove(ip)
        print(f"[ROLLBACK] Removed {ip} from Blocked list.")
    elif ip in quarantine_ips:
        quarantine_ips.remove(ip)
        print(f"[ROLLBACK] Removed {ip} from Quarantine list.")


# --- TEST THE RESPONSE MODULE ---
if __name__ == "__main__":
    print("--- RESPONSE MODULE TEST ---")
    
    # Test 1: A real attack (Deny)
    attacker_ip = "10.10.66.11"
    deny_decision = {"action": "deny", "ttl_seconds": 5, "risk_score": 90, "reason": "brute_force"}
    apply_action(attacker_ip, deny_decision)
    
    # Test 2: A trusted IP (Should be skipped)
    gateway_ip = "10.10.10.1"
    apply_action(gateway_ip, deny_decision)
    
    # Test 3: Try to block the attacker again (Duplicate check)
    apply_action(attacker_ip, deny_decision)
    
    print(f"\nCurrent Blocked List: {blocked_ips}")
    
    # Test 4: The time limit (TTL) expires
    print("\nWaiting for TTL to expire (5 seconds)...")
    time.sleep(5)
    revert_action(attacker_ip)
    
    print(f"Final Blocked List: {blocked_ips}")
