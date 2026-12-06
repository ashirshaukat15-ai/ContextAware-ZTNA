import joblib
import os

class RiskEngine:
    def __init__(self, model_path="random_forest_model.joblib"):
        # Load the AI model we trained in Step 6
        if os.path.exists(model_path):
            self.model = joblib.load(model_path)
        else:
            print("Warning: Model not found. Make sure the .joblib file is in the engine folder.")
            self.model = None
            
        # Context based on Member A's GNS3 network (from config.yaml)
        self.sensitive_servers = ["10.10.20.22", "10.10.20.24"]
        
    def calculate_score(self, event):
        # 1. Get the AI's prediction based on the traffic features
        # We are giving the AI dummy numbers for now to test it, 
        # later the parser will pass real features.
        # Format: [dur, sbytes, dbytes, spkts, dpkts]
        features = [[0.5, 120, 0, 10, 0]] 
        
        ai_prediction = 0
        if self.model:
            ai_prediction = self.model.predict(features)[0]
            
        # 2. Base Score Calculation
        # If AI says it's an attack (1), we start at 50. If normal (0), we start at 10.
        base_score = 50 if ai_prediction == 1 else 10
        
        # 3. Add Context (Target Sensitivity)
        dst_ip = event.get("dst_ip", "")
        context_bonus = 0
        
        if dst_ip in self.sensitive_servers:
            context_bonus += 40 # Huge risk if hitting a sensitive server
        else:
            context_bonus += 10 # Normal risk
            
        # 4. Add Context (Event Type severity)
        if event.get("event_type") == "port_scan":
            context_bonus += 10
            
        # 5. Final Score (Max out at 100)
        final_score = min(base_score + context_bonus, 100)
        
        return final_score

# --- TEST THE RISK ENGINE ---
if __name__ == "__main__":
    engine = RiskEngine()
    
    # Let's pretend the parser just gave us these 2 events
    event_1 = {
        "src_ip": "10.10.66.11", 
        "dst_ip": "10.10.20.22", # This is DB-SRV (Sensitive!)
        "event_type": "port_scan"
    }
    
    event_2 = {
        "src_ip": "10.10.66.11", 
        "dst_ip": "10.10.10.15", # This is a normal user (Not sensitive)
        "event_type": "port_scan"
    }
    
    score_1 = engine.calculate_score(event_1)
    score_2 = engine.calculate_score(event_2)
    
    print("--- CONTEXT AWARENESS TEST ---")
    print(f"Attack against DB-SRV (Sensitive): Risk Score = {score_1}/100")
    print(f"Attack against User-PC (Normal):   Risk Score = {score_2}/100")
    
    if score_1 > score_2:
        print("\nSUCCESS! The engine correctly scored the sensitive server higher.")
    else:
        print("\nFAILED. Context is not working.")
