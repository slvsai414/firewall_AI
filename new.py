"""
IDS + Firewall merged script
- Trains IsolationForest from an existing CSV dataset.
- Loads model and runs live detection with Scapy.
- Auto-detects CSV columns; supports extra numeric columns (Flags, SPort, DPort).
- Logs attacks to log file.
"""


import os
import time
import joblib
import threading
import traceback
from collections import defaultdict
import gradio as gr

import pandas as pd
from sklearn.ensemble import IsolationForest

# scapy imports
import scapy.all as scapy
from scapy.all import IP, TCP, UDP, Raw

# -------------------------
# CONFIG
# -------------------------
DATA_FILE = "cybersecurity_attacks.csv"   # your dataset (must exist)
MODEL_FILE = "cyber_model.pkl"      # saved model + metadata
LOG_FILE = "attack_logs.txt"

# global function for the live_log_buffer
live_log_buffer = []

# Interface to monitor (change to your active interface after checking get_if_list())
INTERFACE = "Intel(R) Wireless-AC 9560 160MHz"

# Detection thresholds
TIME_WINDOW = 30          # seconds window for rate counting
DDOS_PACKET_THRESHOLD = 8    # number of packets in window to consider as potential DDoS
DDOS_RATE_THRESHOLD = 8       # packets per second threshold
MALWARE_PACKET_THRESHOLD = 5  # minimum packets to consider malware detection for a host
UNCOMMON_PACKET_THRESHOLD = 3 # count of uncommon-protocol packets to trigger alert

COMMON_PROTOCOLS = {1, 6, 17, 2, 47, 50, 51, 89, 115, 80, 8080}  # expanded set (numbers)

# -------------------------
# Runtime state
# -------------------------
# ip_packet_times: src_ip -> list of timestamps (for rate)
ip_packet_times = defaultdict(list)

# protocol_track_times: src_ip -> list of (timestamp, proto)
protocol_track_times = defaultdict(list)

lock = threading.Lock()
model_data = None  # will hold {"model": IsolationForest, "features": [...]} after load

# Ensure log file exists
if not os.path.exists(LOG_FILE):
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        f.write(f"===== Attack Detection Log Started {time.ctime()} =====\n")


# -------------------------
# Utilities
# -------------------------
def ip_to_int(ip_str):
    """Convert IPv4 dotted string to integer. If conversion fails, return 0."""
    try:
        parts = ip_str.split(".")
        if len(parts) != 4:
            return 0
        return sum(int(part) << (8 * i) for i, part in enumerate(reversed(parts)))
    except Exception:
        return 0


def log_attack(src_ip, dst_ip, attack_type, details=""):
    """Log attack to file and print to console with icon."""
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    icons = {
        "MALWARE": "🦠",
        "DDOS": "🚨",
        "UNCOMMON_PROTOCOL": "❓",
        "ANOMALY": "⚠️",
        "SUSPICIOUS": "🔴"
    }
    icon = icons.get(attack_type, "⚠️")
    msg = f"{timestamp} - {icon} {attack_type} | From: {src_ip} → To: {dst_ip}"
    if details:
        msg += " | " + details

    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(msg + "\n")

    # thread-safe append to live_log_buffer
    with lock:
        live_log_buffer.append(msg)
        # keep buffer bounded
        if len(live_log_buffer) > 1000:
            live_log_buffer[:] = live_log_buffer[-1000:]

    print("############## Fire Wall running #################")
    print(msg)


def stream_log():
    """Return last 100 logs for Gradio UI (thread-safe)."""
    with lock:
        return "\n".join(live_log_buffer[-100:])


# -------------------------
# Training & Model handling
# -------------------------
def prepare_training_dataframe(df):
    """
    Convert columns into a numeric DataFrame ready for training.
    - Convert IPs if present
    - Convert other columns to numeric where possible
    """
    df = df.copy()
    # Trim whitespace from column names
    df.columns = [c.strip() for c in df.columns]

    # If IPs present as strings, convert
    for ip_col in ("Source IP Address", "Destination IP Address", "SrcIP", "DstIP"):
        if ip_col in df.columns:
            if not pd.api.types.is_numeric_dtype(df[ip_col]):
                df[ip_col] = df[ip_col].astype(str).apply(ip_to_int)
            else:
                df[ip_col] = df[ip_col].fillna(0)

    # Convert other columns to numeric where possible
    for col in df.columns:
        if not pd.api.types.is_numeric_dtype(df[col]):
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

    return df


def train_model():
    """Train IsolationForest from CSV dataset and save model + feature list as a dict."""
    global MODEL_FILE
    if not os.path.exists(DATA_FILE):
        print("❌ Dataset not found:", DATA_FILE)
        return None

    try:
        print("📘 Loading dataset:", DATA_FILE)
        df = pd.read_csv(DATA_FILE)
        if df.empty:
            print("❌ Dataset is empty.")
            return None

        print("📊 Preparing dataset for training...")
        df_num = prepare_training_dataframe(df)

        # Note: candidate names chosen to match many CSV exports
        candidate_order = [
            "Packet Length", "Protocol", "TTL", "Flags",
            "Source Port", "Destination Port",
            "Source IP Address", "Destination IP Address",
            "PacketType", "PayloadSize", "PayloadSignature"
        ]
        features = [f for f in candidate_order if f in df_num.columns]

        # If none of these exist, use all numeric columns
        if not features:
            features = df_num.select_dtypes(include=["number"]).columns.tolist()

        print("🔎 Training features:", features)

        X = df_num[features].copy().fillna(0)

        model = IsolationForest(
            n_estimators=200,
            max_samples="auto",
            contamination=0.1,
            random_state=42,
            verbose=0
        )

        model.fit(X)
        feature_data = {"model": model, "features": features}
        joblib.dump(feature_data, MODEL_FILE)
        print("✅ Model trained and saved to", MODEL_FILE)
        return feature_data

    except Exception as e:
        print("❌ Error during training:", e)
        traceback.print_exc()
        return None


def load_model():
    """Load model_data from MODEL_FILE. If not found, attempt to train."""
    global model_data
    if os.path.exists(MODEL_FILE):
        try:
            loaded = joblib.load(MODEL_FILE)
            if isinstance(loaded, dict) and "model" in loaded and "features" in loaded:
                print("✅ Loaded existing model with features:", loaded["features"])
                model_data = loaded
                return model_data
            if hasattr(loaded, "predict"):
                print("⚠️ Loaded raw model, assuming default features Packet Length,Protocol,TTL")
                model_data = {"model": loaded, "features": ["Packet Length", "Protocol", "TTL"]}
                return model_data
            print("⚠️ MODEL_FILE does not contain expected structure. Will retrain.")
        except Exception as e:
            print("❌ Failed loading model file:", e)
            traceback.print_exc()

    print("⚠️ No usable model found. Training from dataset...")
    model_data = train_model()
    return model_data


# -------------------------
# Detection Helpers
# -------------------------
def create_feature_vector_for_packet(packet, feature_list):
    """Create a dict matching model features from the live packet."""
    vec = {}

    # --- Base fields ---
    packet_size = len(packet)
    protocol = packet[IP].proto if packet.haslayer(IP) else 0
    ttl = packet[IP].ttl if packet.haslayer(IP) else 0

    # --- Packet Type (TCP=1, UDP=2, ICMP=3, OTHER=0) ---
    if packet.haslayer(TCP):
        packet_type = 1
    elif packet.haslayer(UDP):
        packet_type = 2
    elif packet.haslayer("ICMP"):
        packet_type = 3
    else:
        packet_type = 0

    # --- TCP/UDP Ports ---
    flags = 0
    sport = 0
    dport = 0
    if packet.haslayer(TCP):
        try:
            flags = int(packet[TCP].flags)
        except Exception:
            flags = 0
        try:
            sport = int(packet[TCP].sport)
            dport = int(packet[TCP].dport)
        except Exception:
            sport = 0
            dport = 0
    elif packet.haslayer(UDP):
        try:
            sport = int(packet[UDP].sport)
            dport = int(packet[UDP].dport)
        except Exception:
            sport = 0
            dport = 0

    # --- Payload Extraction ---
    try:
        raw_payload = bytes(packet[Raw].load) if packet.haslayer(Raw) else b""
        payload_size = len(raw_payload)
    except Exception:
        raw_payload = b""
        payload_size = 0

    shortened_payload = raw_payload[:32]   # first 32 bytes
    payload_sum = sum(shortened_payload)   # numeric signature

    # --- Convert IP to int ---
    src_ip = packet[IP].src if packet.haslayer(IP) else "0.0.0.0"
    dst_ip = packet[IP].dst if packet.haslayer(IP) else "0.0.0.0"
    src_ip_int = ip_to_int(str(src_ip))
    dst_ip_int = ip_to_int(str(dst_ip))

    # --- Fill feature vector ---
    for feat in feature_list:
        if feat == "Packet Length":
            vec[feat] = packet_size
        elif feat == "Protocol":
            vec[feat] = protocol
        elif feat == "TTL":
            vec[feat] = ttl
        elif feat == "Flags":
            vec[feat] = flags
        elif feat == "Source Port":
            vec[feat] = sport
        elif feat == "Destination Port":
            vec[feat] = dport
        elif feat == "Source IP Address":
            vec[feat] = src_ip_int
        elif feat == "Destination IP Address":
            vec[feat] = dst_ip_int
        elif feat == "PacketType":
            vec[feat] = packet_type
        elif feat == "PayloadSize":
            vec[feat] = payload_size
        elif feat == "PayloadSignature":
            vec[feat] = payload_sum
        else:
            vec[feat] = 0  # default

    return vec, src_ip, dst_ip, protocol, ttl


def detect_malware_by_ttl(ttl):
    """Simple TTL heuristic for suspicious TTLs from malware or crafted packets."""
    return (ttl < 20) or (ttl > 220)


# -------------------------
# Main detection callback
# -------------------------
def detect_attack(packet):
    """Callback for scapy.sniff - does ML + heuristic checks and logs events."""
    global model_data, ip_packet_times, protocol_track_times

    if not packet.haslayer(IP):
        return

    # Ignore loopback traffic
    src = packet[IP].src if packet.haslayer(IP) else "0.0.0.0"
    dst = packet[IP].dst if packet.haslayer(IP) else "0.0.0.0"
    if src.startswith("127.") or dst.startswith("127."):
        return

    try:
        feature_list = model_data["features"] if model_data and isinstance(model_data, dict) else ["Packet Length", "Protocol", "TTL"]
        feature_vec, src_ip, dst_ip, protocol, ttl = create_feature_vector_for_packet(packet, feature_list)

        # Ensure DF has all features expected (no missing columns)
        df = pd.DataFrame([{feat: feature_vec.get(feat, 0) for feat in feature_list}])

        # Update windowed tracking
        now = time.time()
        with lock:
            # packet times
            ip_packet_times[src_ip].append(now)
            ip_packet_times[src_ip] = [t for t in ip_packet_times[src_ip] if now - t <= TIME_WINDOW]

            # protocol times (list of (timestamp, proto))
            protocol_track_times[src_ip].append((now, protocol))
            protocol_track_times[src_ip] = [(ts, p) for (ts, p) in protocol_track_times[src_ip] if now - ts <= TIME_WINDOW]

            packet_count = len(ip_packet_times[src_ip])
            # compute rate
            if packet_count >= 2:
                time_span = max(max(ip_packet_times[src_ip]) - min(ip_packet_times[src_ip]), 0.0001)
                packet_rate = packet_count / time_span
            else:
                packet_rate = 0.0

            # prepare recent protocols list for counting uncommon
            recent_protocols = [p for (_ts, p) in protocol_track_times[src_ip]]

        # 1) DDoS detection (rate + count)
        if packet_count > DDOS_PACKET_THRESHOLD and packet_rate > DDOS_RATE_THRESHOLD:
            log_attack(src_ip, dst_ip, "DDOS", f"Rate: {packet_rate:.2f} pkt/s, Count: {packet_count}")
            return

        # 2) Uncommon protocol detection
        uncommon_count = sum(1 for p in recent_protocols if p not in COMMON_PROTOCOLS)
        if uncommon_count >= UNCOMMON_PACKET_THRESHOLD:
            log_attack(src_ip, dst_ip, "UNCOMMON_PROTOCOL", f"Protocol: {protocol} occurrences: {uncommon_count}")
            return

        # 3) ML-based anomaly detection
        if model_data and "model" in model_data:
            model = model_data["model"]
            try:
                pred = model.predict(df)
                score = None
                try:
                    score = float(model.decision_function(df)[0])
                except Exception:
                    score = None

                if pred[0] == -1:
                    if detect_malware_by_ttl(ttl):
                        log_attack(src_ip, dst_ip, "MALWARE", f"Anomaly + TTL {ttl} (score={score})")
                        return
                    if packet_count > (DDOS_PACKET_THRESHOLD // 2):
                        log_attack(src_ip, dst_ip, "DDOS", f"Anomalous + high count {packet_count} (score={score})")
                        return
                    log_attack(src_ip, dst_ip, "ANOMALY", f"ML anomaly (score={score})")
                    return
            except Exception as e:
                print("⚠️ ML prediction failed:", e)
                traceback.print_exc()

        # 4) TTL heuristic alone (if ML not flagged)
        if packet_count >= MALWARE_PACKET_THRESHOLD and detect_malware_by_ttl(ttl):
            log_attack(src_ip, dst_ip, "MALWARE", f"TTL heuristic triggered (TTL={ttl})")
            return

    except Exception as e:
        print("Error in detect_attack:", e)
        traceback.print_exc()


# -------------------------
# Background housekeeping
# -------------------------
def reset_tracking_data_periodically():
    """Clear old tracking state periodically to avoid memory leaks."""
    while True:
        time.sleep(300)  # every 5 minutes
        with lock:
            ip_packet_times.clear()
            protocol_track_times.clear()
        print("[maintenance] cleared tracking buffers")


# -------------------------
# MAIN
# -------------------------
def main():
    global model_data, INTERFACE

    print("=== IDS + Firewall (IsolationForest) ===")

    # Print available interfaces so you can set INTERFACE correctly
    print("Available interfaces:", scapy.get_if_list())
    print("Currently configured INTERFACE:", INTERFACE)
    print("If you see only loopback, install Npcap and run as Administrator.")

    # If Windows and Npcap not installed, optionally use L3 socket:
    # scapy.conf.L3socket = scapy.L3RawSocket  # uncomment if you cannot install Npcap

    # Load or train model
    model_data = load_model()
    if not model_data:
        print("❌ Could not obtain a usable model. Exiting.")
        return

    # Start maintenance thread
    t = threading.Thread(target=reset_tracking_data_periodically, daemon=True)
    t.start()

    # Start sniffing in background thread (so Gradio can run in main thread)
    def start_sniff():
        try:
            print(f"🔍 Monitoring network on interface: {INTERFACE}. Logs -> {LOG_FILE}")
            scapy.sniff(iface=INTERFACE, prn=detect_attack, store=False)
        except PermissionError:
            print("❌ Permission error: run as Administrator / use sudo.")
        except Exception as e:
            print("❌ Error while sniffing:", e)
            traceback.print_exc()

    sniff_thread = threading.Thread(target=start_sniff, daemon=True)
    sniff_thread.start()

    # Start Gradio UI (main thread)
    with gr.Blocks() as demo:
        gr.Markdown("# Firewall Logs")

        log_box = gr.Textbox(
            label="Live Logs",
            value=stream_log(),
            lines=25,
            interactive=False
        )

        # Timer for auto-refresh — older/newer gradio adapts; here we try generic tick signature
        try:
            timer = gr.Timer(1)
            # two possible tick signatures: new API uses keyword args; older uses positional
            try:
                timer.tick(fn=stream_log, outputs=log_box)
            except TypeError:
                timer.tick(stream_log, None, log_box)
        except Exception:
            # fallback: simple button refresh (no auto timer)
            print("⚠️ gr.Timer not available on this gradio version; UI will not auto-refresh.")
            refresh_btn = gr.Button("Refresh")
            refresh_btn.click(fn=stream_log, inputs=None, outputs=log_box)

    demo.launch(server_name="127.0.0.1", server_port=7863)


if __name__ == "__main__":
    main()




# #########################2nd code#######################################


# """
# IDS + Firewall merged script
# - Trains IsolationForest from an existing CSV dataset.
# - Loads model and runs live detection with Scapy.
# - Auto-detects CSV columns; supports extra numeric columns (Flags, SPort, DPort).
# - Logs attacks to log file.
# """


# import os
# import time
# import joblib
# import threading
# import traceback
# from collections import defaultdict
# import gradio as gr

# import pandas as pd
# from sklearn.ensemble import IsolationForest

# # scapy imports
# import scapy.all as scapy
# from scapy.all import IP, TCP, UDP, Raw

# # -------------------------
# # CONFIG
# # -------------------------
# DATA_FILE = "cybersecurity_attacks.csv"   # your dataset (must exist)
# MODEL_FILE = "cyber_model.pkl"      # saved model + metadata
# LOG_FILE = "attack_logs.txt"

# # global function for the live_log_buffer
# live_log_buffer = []

# # Interface to monitor (change to your active interface after checking get_if_list())
# INTERFACE = "Intel(R) Wireless-AC 9560 160MHz"

# # Detection thresholds
# TIME_WINDOW = 30          # seconds window for rate counting
# DDOS_PACKET_THRESHOLD = 50    # number of packets in window to consider as potential DDoS
# DDOS_RATE_THRESHOLD = 8       # packets per second threshold
# MALWARE_PACKET_THRESHOLD = 5  # minimum packets to consider malware detection for a host
# UNCOMMON_PACKET_THRESHOLD = 3 # count of uncommon-protocol packets to trigger alert

# COMMON_PROTOCOLS = {1, 6, 17, 2, 47, 50, 51, 89, 115, 80, 8080}  # expanded set (numbers)

# # -------------------------
# # Runtime state
# # -------------------------
# # ip_packet_times: src_ip -> list of timestamps (for rate)
# ip_packet_times = defaultdict(list)

# # protocol_track_times: src_ip -> list of (timestamp, proto)
# protocol_track_times = defaultdict(list)

# lock = threading.Lock()
# model_data = None  # will hold {"model": IsolationForest, "features": [...]} after load

# # Ensure log file exists
# if not os.path.exists(LOG_FILE):
#     with open(LOG_FILE, "w", encoding="utf-8") as f:
#         f.write(f"===== Attack Detection Log Started {time.ctime()} =====\n")


# # -------------------------
# # Utilities
# # -------------------------
# def ip_to_int(ip_str):
#     """Convert IPv4 dotted string to integer. If conversion fails, return 0."""
#     try:
#         parts = ip_str.split(".")
#         if len(parts) != 4:
#             return 0
#         return sum(int(part) << (8 * i) for i, part in enumerate(reversed(parts)))
#     except Exception:
#         return 0


# def log_attack(src_ip, dst_ip, attack_type, details=""):
#     """Log attack to file and print to console with icon."""
#     timestamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
#     icons = {
#         "MALWARE": "🦠",
#         "DDOS": "🚨",
#         "UNCOMMON_PROTOCOL": "❓",
#         "ANOMALY": "⚠️",
#         "SUSPICIOUS": "🔴"
#     }
#     icon = icons.get(attack_type, "⚠️")
#     msg = f"{timestamp} - {icon} {attack_type} | From: {src_ip} → To: {dst_ip}"
#     if details:
#         msg += " | " + details

#     with open(LOG_FILE, "a", encoding="utf-8") as f:
#         f.write(msg + "\n")

#     # thread-safe append to live_log_buffer
#     with lock:
#         live_log_buffer.append(msg)
#         # keep buffer bounded
#         if len(live_log_buffer) > 1000:
#             live_log_buffer[:] = live_log_buffer[-1000:]

#     print("############## Fire Wall running #################")
#     print(msg)


# def stream_log():
#     """Return last 100 logs for Gradio UI (thread-safe)."""
#     with lock:
#         return "\n".join(live_log_buffer[-100:])


# # -------------------------
# # Training & Model handling
# # -------------------------
# def prepare_training_dataframe(df):
#     """
#     Convert columns into a numeric DataFrame ready for training.
#     - Convert IPs if present
#     - Convert other columns to numeric where possible
#     """
#     df = df.copy()
#     # Trim whitespace from column names
#     df.columns = [c.strip() for c in df.columns]

#     # If IPs present as strings, convert
#     for ip_col in ("Source IP Address", "Destination IP Address", "SrcIP", "DstIP"):
#         if ip_col in df.columns:
#             if not pd.api.types.is_numeric_dtype(df[ip_col]):
#                 df[ip_col] = df[ip_col].astype(str).apply(ip_to_int)
#             else:
#                 df[ip_col] = df[ip_col].fillna(0)

#     # Convert other columns to numeric where possible
#     for col in df.columns:
#         if not pd.api.types.is_numeric_dtype(df[col]):
#             df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

#     return df


# def train_model():
#     """Train IsolationForest from CSV dataset and save model + feature list as a dict."""
#     global MODEL_FILE
#     if not os.path.exists(DATA_FILE):
#         print("❌ Dataset not found:", DATA_FILE)
#         return None

#     try:
#         print("📘 Loading dataset:", DATA_FILE)
#         df = pd.read_csv(DATA_FILE)
#         if df.empty:
#             print("❌ Dataset is empty.")
#             return None

#         print("📊 Preparing dataset for training...")
#         df_num = prepare_training_dataframe(df)

#         # Note: candidate names chosen to match many CSV exports
#         candidate_order = [
#             "Packet Length", "Protocol", "TTL", "Flags",
#             "Source Port", "Destination Port",
#             "Source IP Address", "Destination IP Address",
#             "PacketType", "PayloadSize", "PayloadSignature"
#         ]
#         features = [f for f in candidate_order if f in df_num.columns]

#         # If none of these exist, use all numeric columns
#         if not features:
#             features = df_num.select_dtypes(include=["number"]).columns.tolist()

#         print("🔎 Training features:", features)

#         X = df_num[features].copy().fillna(0)

#         model = IsolationForest(
#             n_estimators=200,
#             max_samples="auto",
#             contamination=0.1,
#             random_state=42,
#             verbose=0
#         )

#         model.fit(X)
#         feature_data = {"model": model, "features": features}
#         joblib.dump(feature_data, MODEL_FILE)
#         print("✅ Model trained and saved to", MODEL_FILE)
#         return feature_data

#     except Exception as e:
#         print("❌ Error during training:", e)
#         traceback.print_exc()
#         return None


# def load_model():
#     """Load model_data from MODEL_FILE. If not found, attempt to train."""
#     global model_data
#     if os.path.exists(MODEL_FILE):
#         try:
#             loaded = joblib.load(MODEL_FILE)
#             if isinstance(loaded, dict) and "model" in loaded and "features" in loaded:
#                 print("✅ Loaded existing model with features:", loaded["features"])
#                 model_data = loaded
#                 return model_data
#             if hasattr(loaded, "predict"):
#                 print("⚠️ Loaded raw model, assuming default features Packet Length,Protocol,TTL")
#                 model_data = {"model": loaded, "features": ["Packet Length", "Protocol", "TTL"]}
#                 return model_data
#             print("⚠️ MODEL_FILE does not contain expected structure. Will retrain.")
#         except Exception as e:
#             print("❌ Failed loading model file:", e)
#             traceback.print_exc()

#     print("⚠️ No usable model found. Training from dataset...")
#     model_data = train_model()
#     return model_data


# # -------------------------
# # Detection Helpers
# # -------------------------
# def create_feature_vector_for_packet(packet, feature_list):
#     """Create a dict matching model features from the live packet."""
#     vec = {}

#     # --- Base fields ---
#     packet_size = len(packet)
#     protocol = packet[IP].proto if packet.haslayer(IP) else 0
#     ttl = packet[IP].ttl if packet.haslayer(IP) else 0

#     # --- Packet Type (TCP=1, UDP=2, ICMP=3, OTHER=0) ---
#     if packet.haslayer(TCP):
#         packet_type = 1
#     elif packet.haslayer(UDP):
#         packet_type = 2
#     elif packet.haslayer("ICMP"):
#         packet_type = 3
#     else:
#         packet_type = 0

#     # --- TCP/UDP Ports ---
#     flags = 0
#     sport = 0
#     dport = 0
#     if packet.haslayer(TCP):
#         try:
#             flags = int(packet[TCP].flags)
#         except Exception:
#             flags = 0
#         try:
#             sport = int(packet[TCP].sport)
#             dport = int(packet[TCP].dport)
#         except Exception:
#             sport = 0
#             dport = 0
#     elif packet.haslayer(UDP):
#         try:
#             sport = int(packet[UDP].sport)
#             dport = int(packet[UDP].dport)
#         except Exception:
#             sport = 0
#             dport = 0

#     # --- Payload Extraction ---
#     try:
#         raw_payload = bytes(packet[Raw].load) if packet.haslayer(Raw) else b""
#         payload_size = len(raw_payload)
#     except Exception:
#         raw_payload = b""
#         payload_size = 0

#     shortened_payload = raw_payload[:32]   # first 32 bytes
#     payload_sum = sum(shortened_payload)   # numeric signature

#     # --- Convert IP to int ---
#     src_ip = packet[IP].src if packet.haslayer(IP) else "0.0.0.0"
#     dst_ip = packet[IP].dst if packet.haslayer(IP) else "0.0.0.0"
#     src_ip_int = ip_to_int(str(src_ip))
#     dst_ip_int = ip_to_int(str(dst_ip))

#     # --- Fill feature vector ---
#     for feat in feature_list:
#         if feat == "Packet Length":
#             vec[feat] = packet_size
#         elif feat == "Protocol":
#             vec[feat] = protocol
#         elif feat == "TTL":
#             vec[feat] = ttl
#         elif feat == "Flags":
#             vec[feat] = flags
#         elif feat == "Source Port":
#             vec[feat] = sport
#         elif feat == "Destination Port":
#             vec[feat] = dport
#         elif feat == "Source IP Address":
#             vec[feat] = src_ip_int
#         elif feat == "Destination IP Address":
#             vec[feat] = dst_ip_int
#         elif feat == "PacketType":
#             vec[feat] = packet_type
#         elif feat == "PayloadSize":
#             vec[feat] = payload_size
#         elif feat == "PayloadSignature":
#             vec[feat] = payload_sum
#         else:
#             vec[feat] = 0  # default

#     return vec, src_ip, dst_ip, protocol, ttl


# def detect_malware_by_ttl(ttl):
#     """Simple TTL heuristic for suspicious TTLs from malware or crafted packets."""
#     return (ttl < 20) or (ttl > 220)


# # -------------------------
# # Main detection callback
# # -------------------------
# def detect_attack(packet):
#     """Realistic attack detection with fewer false positives."""

#     if not packet.haslayer(IP):
#         return

#     src = packet[IP].src
#     dst = packet[IP].dst

#     # Ignore localhost
#     if src.startswith("127.") or dst.startswith("127."):
#         return

#     now = time.time()

#     # -------------------------------
#     # 1) Port Scan Detection
#     # -------------------------------
#     if packet.haslayer(TCP):
#         flags = packet[TCP].flags
#         dport = packet[TCP].dport

#         # Save port activity
#         with lock:
#             ip_packet_times[src].append((now, dport))
#             ip_packet_times[src] = [
#                 (t, p) for (t,p) in ip_packet_times[src] if now - t <= 10
#             ]

#             unique_ports = len(set(p for (_,p) in ip_packet_times[src]))

#         # >10 new ports in 10 seconds = port scan
#         if unique_ports > 10:
#             log_attack(src, dst, "PORT_SCAN", f"Scanned ports: {unique_ports}")
#             return

#     # -------------------------------
#     # 2) SYN Flood Detection
#     # -------------------------------
#     if packet.haslayer(TCP):
#         if packet[TCP].flags == "S":  # SYN packet
#             with lock:
#                 ip_packet_times[src].append(now)
#                 ip_packet_times[src] = [t for t in ip_packet_times[src] if now - t <= 5]
#                 syn_count = len(ip_packet_times[src])

#             if syn_count > 50:  # 50 SYNs in 5 seconds
#                 log_attack(src, dst, "SYN_FLOOD", f"SYN Count: {syn_count}")
#                 return

#     # -------------------------------
#     # 3) ICMP Flood Detection
#     # -------------------------------
#     if packet.haslayer("ICMP"):
#         with lock:
#             ip_packet_times[src].append(now)
#             ip_packet_times[src] = [t for t in ip_packet_times[src] if now - t <= 3]
#             icmp_count = len(ip_packet_times[src])

#         if icmp_count > 30:
#             log_attack(src, dst, "ICMP_FLOOD", f"ICMP Count: {icmp_count}")
#             return

#     # -------------------------------
#     # 4) Optional ML anomaly detection (LOW priority)
#     # -------------------------------
#     try:
#         if model_data and "model" in model_data:
#             feature_list = model_data["features"]
#             feature_vec, src_ip, dst_ip, protocol, ttl = create_feature_vector_for_packet(packet, feature_list)
#             df = pd.DataFrame([{feat: feature_vec.get(feat, 0) for feat in feature_list}])
#             pred = model_data["model"].predict(df)

#             if pred[0] == -1:
#                 # Only log if TTL impossible
#                 if ttl > 250 or ttl <= 1:
#                     log_attack(src, dst, "MALWARE", f"TTL={ttl}")
#                     return
#     except:
#         pass

# # -------------------------
# # Background housekeeping
# # -------------------------
# def reset_tracking_data_periodically():
#     """Clear old tracking state periodically to avoid memory leaks."""
#     while True:
#         time.sleep(300)  # every 5 minutes
#         with lock:
#             ip_packet_times.clear()
#             protocol_track_times.clear()
#         print("[maintenance] cleared tracking buffers")


# # -------------------------
# # MAIN
# # -------------------------
# def main():
#     global model_data, INTERFACE

#     print("=== IDS + Firewall (IsolationForest) ===")

#     # Print available interfaces so you can set INTERFACE correctly
#     print("Available interfaces:", scapy.get_if_list())
#     print("Currently configured INTERFACE:", INTERFACE)
#     print("If you see only loopback, install Npcap and run as Administrator.")

#     # If Windows and Npcap not installed, optionally use L3 socket:
#     # scapy.conf.L3socket = scapy.L3RawSocket  # uncomment if you cannot install Npcap

#     # Load or train model
#     model_data = load_model()
#     if not model_data:
#         print("❌ Could not obtain a usable model. Exiting.")
#         return

#     # Start maintenance thread
#     t = threading.Thread(target=reset_tracking_data_periodically, daemon=True)
#     t.start()

#     # Start sniffing in background thread (so Gradio can run in main thread)
#     def start_sniff():
#         try:
#             print(f"🔍 Monitoring network on interface: {INTERFACE}. Logs -> {LOG_FILE}")
#             scapy.sniff(iface=INTERFACE, prn=detect_attack, store=False)
#         except PermissionError:
#             print("❌ Permission error: run as Administrator / use sudo.")
#         except Exception as e:
#             print("❌ Error while sniffing:", e)
#             traceback.print_exc()

#     sniff_thread = threading.Thread(target=start_sniff, daemon=True)
#     sniff_thread.start()

#     # Start Gradio UI (main thread)
#     with gr.Blocks() as demo:
#         gr.Markdown("# Firewall Logs")

#         log_box = gr.Textbox(
#             label="Live Logs",
#             value=stream_log(),
#             lines=25,
#             interactive=False
#         )

#         # Timer for auto-refresh — older/newer gradio adapts; here we try generic tick signature
#         try:
#             timer = gr.Timer(1)
#             # two possible tick signatures: new API uses keyword args; older uses positional
#             try:
#                 timer.tick(fn=stream_log, outputs=log_box)
#             except TypeError:
#                 timer.tick(stream_log, None, log_box)
#         except Exception:
#             # fallback: simple button refresh (no auto timer)
#             print("⚠️ gr.Timer not available on this gradio version; UI will not auto-refresh.")
#             refresh_btn = gr.Button("Refresh")
#             refresh_btn.click(fn=stream_log, inputs=None, outputs=log_box)

#     demo.launch(server_name="127.0.0.1", server_port=7863)


# if __name__ == "__main__":
#     main()