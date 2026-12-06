# Dataset Feature Mapping (S3)

We are using the **UNSW-NB15** dataset to train our first model.

## Features we will use for training:
- `dur` (Duration) -> Maps to Zeek `duration`
- `sbytes` (Source Bytes) -> Maps to Zeek `orig_bytes`
- `dbytes` (Destination Bytes) -> Maps to Zeek `resp_bytes`
- `spkts` (Source Packets) -> Maps to Zeek `orig_pkts`
- `dpkts` (Destination Packets) -> Maps to Zeek `resp_pkts`

## Target Labels:
- `label` (0 = Normal, 1 = Attack)
- `attack_cat` (Type of attack, e.g., Exploits, Fuzzers, Reconnaissance)

## Why this matters:
The model must be trained on features that Zeek can actually produce in Member A's lab. If we train on features Zeek doesn't capture, the model is useless in the real testbed.
