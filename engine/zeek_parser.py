import json

def parse_zeek_log(file_path):
    events = []
    fields = []
    
    with open(file_path, 'r') as file:
        for line in file:
            # Skip the separator line
            if line.startswith('#separator'):
                continue
            
            # Get the column names
            if line.startswith('#fields'):
                fields = line.strip().split('\t')[1:] # remove '#fields' word
                continue
                
            # Skip other comments
            if line.startswith('#'):
                continue
                
            # Split the data row by tabs
            values = line.strip().split('\t')
            
            # Combine column names with values into a dictionary
            row_data = dict(zip(fields, values))
            
            # --- BASIC LOGIC TO DETECT AN EVENT ---
            # If it's TCP, going to port 22, and connection state is S0 (failed)
            event_type = "normal"
            severity = "1"
            
            if row_data['proto'] == 'tcp' and row_data['id.resp_p'] == '22' and row_data['conn_state'] == 'S0':
                event_type = "port_scan"
                severity = "3"
            
            # Format it into our agreed JSON structure
            event = {
                "timestamp": row_data.get('ts', ''),
                "src_ip": row_data.get('id.orig_h', ''),
                "dst_ip": row_data.get('id.resp_h', ''),
                "dst_port": row_data.get('id.resp_p', ''),
                "protocol": row_data.get('proto', ''),
                "event_type": event_type,
                "severity": severity,
                "source": "zeek",
                "details": {
                    "duration": row_data.get('duration', '0'),
                    "orig_bytes": row_data.get('orig_bytes', '0')
                }
            }
            events.append(event)
            
    return events

# Test the parser
if __name__ == "__main__":
    # Path to our sample log
    log_file = "../data/sample_conn.log" 
    
    print(f"Reading log file: {log_file}...")
    parsed_events = parse_zeek_log(log_file)
    
    print(f"Found {len(parsed_events)} events. Here they are:\n")
    for e in parsed_events:
        print(json.dumps(e, indent=2))
