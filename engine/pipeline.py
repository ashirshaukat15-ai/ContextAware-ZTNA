import json
import joblib
import os
from zeek_parser import parse_zeek_log
from policy_engine import make_decision
from response_module import apply_action

class Pipeline:
    def __init__(self):
        self.model_path = "random_forest_model.joblib"
        self.model = joblib.load(self.model_path)
        self.sensitive_servers = ["10.10.20.22", "10.10.20.24"]

    def calculate_score(self, event):
        # 1. Get REAL features from the event details (Fixing the reviewer's complaint)
        # We map: duration, source_bytes, dest_bytes, source_pkts, dest_pkts
        duration = float(event["details"].get("duration", 0))
        orig_bytes = float(event["details"].get("orig_bytes", 0))
        
        # If the log doesn't have packet counts yet, we estimate them for now
        orig_pkts = float(event["details"].get("orig_pkts", 1))
        resp_pkts = float(event["details"].get("resp_pkts", 1))
        resp_bytes = float(event["details"].get("resp_bytes", 0))

        # The AI expects: [dur, sbytes, dbytes, spkts, dpkts]
        real_features = [[duration, orig_bytes, resp_bytes, orig_pkts, resp_pkts]]
        
        # 2. Ask the AI model
        ai_prediction = self.model.predict(real_features)[0]
        
        # 3. Base Score
        base_score = 50 if ai_prediction == 1 else 10
        
        # 4. Context Bonus
        context_bonus = 0
        if event.get("dst_ip") in self.sensitive_servers:
            context_bonus += 40
            
        if event.get("event_type") == "port_scan":
            context_bonus += 10
            
        return min(base_score + context_bonus, 100)

    def run(self, log_file):
        print(f"--- RUNNING FULL PIPELINE ON {log_file} ---")
        
        # 1. Parse the log
        events = parse_zeek_log(log_file)
        
        for event in events:
            print(f"\nProcessing Event: {event['src_ip']} -> {event['dst_ip']}")
            
            # 2. Get Risk Score
            score = self.calculate_score(event)
            print(f" -> AI & Context Risk Score: {score}/100")
            
            # 3. Get Decision
            decision = make_decision(score, event["event_type"])
            decision["ip"] = event["src_ip"] # Add IP for the response module
            print(f" -> Policy Decision: {decision['action'].upper()}")
            
            # 4. Apply Response
            apply_action(event["src_ip"], decision)

if __name__ == "__main__":
    # Make sure you are in the engine folder when you run this
    pipeline = Pipeline()
    pipeline.run("../data/sample_conn.log")
