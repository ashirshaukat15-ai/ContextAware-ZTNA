# Interface Contract

This is the agreed data format between Member A (Network/Lab) and Member B (Software Engine).

## 1. Event (Data sent FROM Member A's Lab TO Member B's Engine)

```json
{
  "timestamp": "2026-12-03T10:15:30Z",
  "src_ip": "10.10.66.11",
  "dst_ip": "10.10.20.21",
  "dst_port": "22",
  "protocol": "tcp",
  "event_type": "port_scan",
  "severity": "3",
  "source": "zeek",
  "details": {}
}

## Decision (Data sent FROM Member B's Engine TO the Firewall/Response)

```json
{
  "ip": "10.10.66.11",
  "action": "deny",
  "ttl_seconds": 300,
  "risk_score": 87,
  "reason": "port_scan"
}
