# import scapy.all as scapy
# import threading
# import time
# import os
# import joblib
# import pandas as pd
# from collections import defaultdict
# from scapy.all import IP
# from sklearn.ensemble import IsolationForest

# # File paths
# DATA_FILE = "network_traffic.csv"
# MODEL_FILE = "cyber_model.pkl"
# LOG_FILE = "attack_logs.txt"

# # Thresholds
# TIME_WINDOW = 10
# ATTACK_THRESHOLD = 10
# BLOCK_THRESHOLD = 80

# ip_packet_data = defaultdict(list)
# COMMON_PROTOCOLS = [0, 1, 2, 6, 17, 47, 50, 51, 88, 89, 115, 80, 8080]

# model = None
# INTERFACE = "Software Loopback Interface 1"  # Change this if needed

# def log_attack(src_ip, dst_ip, message):
#     log_message = f"{time.ctime()} - {message} | From: {src_ip} → To: {dst_ip}"
#     with open(LOG_FILE, "a", encoding="utf-8") as log:
#         log.write(log_message + "\n")
#     print(log_message)

# def capture_network_data(packet):
#     if packet.haslayer(IP):
#         src_ip = packet[IP].src
#         dst_ip = packet[IP].dst
#         packet_size = len(packet)
#         protocol = packet.proto
#         ttl = packet[IP].ttl

#         file_exists = os.path.exists(DATA_FILE)
#         with open(DATA_FILE, "a") as file:
#             if not file_exists:
#                 file.write("PacketSize,Protocol,TTL,SrcIP,DstIP\n")
#             file.write(f"{packet_size},{protocol},{ttl},{src_ip},{dst_ip}\n")

# def train_model():
#     if not os.path.exists(DATA_FILE):
#         print("🚫 No network data available for training.")
#         return

#     df = pd.read_csv(DATA_FILE)
#     print("[DEBUG] Sample training data:")
#     print(df.head())

#     try:
#         df["SrcIP"] = df["SrcIP"].apply(lambda ip: sum(int(x) << (8 * i) for i, x in enumerate(reversed(ip.split(".")))))
#         df["DstIP"] = df["DstIP"].apply(lambda ip: sum(int(x) << (8 * i) for i, x in enumerate(reversed(ip.split(".")))))
#         model_instance = IsolationForest(contamination=0.1)
#         model_instance.fit(df)

#         if isinstance(model_instance, IsolationForest):
#             joblib.dump(model_instance, MODEL_FILE)
#             print("✅ Model trained and saved!")
#         else:
#             print("🚫 Training did not produce a valid model")

#     except Exception as e:
#         print(f"❌ Training failed: {e}")

# def detect_attack(packet):
#     global model
#     if packet.haslayer(IP):
#         if not model:
#             print("🚫 Model not available, skipping packet...")
#             return

#         src_ip = packet[IP].src
#         dst_ip = packet[IP].dst
#         packet_size = len(packet)
#         protocol = packet.proto
#         ttl = packet[IP].ttl
#         current_time = time.time()

#         ip_packet_data[src_ip].append(current_time)
#         ip_packet_data[src_ip] = [t for t in ip_packet_data[src_ip] if current_time - t <= TIME_WINDOW]

#         data = pd.DataFrame([[packet_size, protocol, ttl,
#                               sum(int(x) << (8 * i) for i, x in enumerate(reversed(src_ip.split(".")))),
#                               sum(int(x) << (8 * i) for i, x in enumerate(reversed(dst_ip.split("."))))]],
#                             columns=["PacketSize", "Protocol", "TTL", "SrcIP", "DstIP"])

#         prediction = model.predict(data)



#         if prediction[0] == -1:
#             if ttl < 10 or ttl > 200:
#                 log_attack(src_ip, dst_ip, "⚠️ Malware Attack detected!")
#                 # print(len(ip_packet_data[src_ip]))
                
#             elif protocol not in COMMON_PROTOCOLS:
#                 log_attack(src_ip, dst_ip, "❌ Unauthorized Protocol detected!")

#             elif len(ip_packet_data[src_ip]) > BLOCK_THRESHOLD:
#                 #print(len(ip_packet_data[src_ip]))
#                 log_attack(src_ip, dst_ip, "🚨 DDoS Attack detected!")
#             else:
#                 log_attack(src_ip, dst_ip, "🔴 Suspicious activity detected!")

# # Start program
# if __name__ == "__main__":
#     # Step 1: Capture normal traffic for 30 seconds
#     print("⏳ Capturing network traffic for training (30s)...")
#     scapy.sniff(iface=INTERFACE, prn=capture_network_data, store=False, timeout=30)

#     # Step 2: Train model
#     train_model()

#     # Step 3: Load model safely
#     if os.path.exists(MODEL_FILE):
#         loaded = joblib.load(MODEL_FILE)
#         if hasattr(loaded, "predict"):
#             model = loaded
#             print(f"✅ Model loaded successfully: {type(model)}")
#         else:
#             print("⚠️ Loaded model is not valid!")
#     else:
#         print("🚫 Model file not found after training.")

#     # Step 4: Start live detection
#     if model:
#         print("🔍 Monitoring network for cyber threats...")
#         scapy.sniff(iface=INTERFACE, prn=detect_attack, store=False)




# #=========================================================2ndcode=================================================================================================



# # import scapy.all as scapy
# # import threading
# # import time
# # import os
# # import joblib
# # import pandas as pd
# # import ipaddress
# # from collections import defaultdict
# # from scapy.all import IP, TCP, UDP, ICMP
# # from sklearn.ensemble import IsolationForest
# # import datetime

# # # File paths
# # DATA_FILE = "network_traffic.csv"
# # MODEL_FILE = "cyber_model.pkl"
# # LOG_FILE = "attack_logs.txt"

# # # Thresholds
# # TIME_WINDOW = 30  # Time window in seconds
# # DDOS_PACKET_THRESHOLD = 50  # Minimum packets for DDoS
# # DDOS_RATE_THRESHOLD = 8  # Packets per second for DDoS
# # MALWARE_PACKET_THRESHOLD = 5  # Minimum packets for malware analysis
# # UNCOMMON_PACKET_THRESHOLD = 3  # Minimum packets for uncommon protocol alert

# # # Tracking dictionaries
# # ip_packet_count = defaultdict(int)  # Count of packets per source IP
# # ip_packet_times = defaultdict(list)  # Timestamps of packets per source IP
# # protocol_track = defaultdict(set)  # Track protocols used per source IP

# # # Common protocols (expanded list)
# # COMMON_PROTOCOLS = {
# #     1: "ICMP", 6: "TCP", 17: "UDP", 2: "IGMP",
# #     47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF",
# #     115: "L2TP"
# # }

# # # Initialize log file
# # if not os.path.exists(LOG_FILE):
# #     with open(LOG_FILE, "w", encoding="utf-8") as log:
# #         log.write(f"===== Attack Detection Log Started {datetime.datetime.now()} =====\n")

# # # Logging function with categorization
# # def log_attack(src_ip, dst_ip, attack_type, details=""):
# #     timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
# #     # Icons for different attack types
# #     icons = {
# #         "MALWARE": "🦠",
# #         "DDOS": "🚨",
# #         "UNCOMMON_PROTOCOL": "❓"
# #     }
    
# #     icon = icons.get(attack_type, "⚠️")
    
# #     # Format the log message
# #     log_message = f"{timestamp} - {icon} {attack_type} ATTACK DETECTED | From: {src_ip} → To: {dst_ip}"
# #     if details:
# #         log_message += f" | Details: {details}"
    
# #     # Write to log file
# #     with open(LOG_FILE, "a", encoding="utf-8") as log:
# #         log.write(log_message + "\n")
    
# #     # Print to console with color based on attack type
# #     colors = {
# #         "MALWARE": "\033[31m",      # Red
# #         "DDOS": "\033[35m",         # Purple
# #         "UNCOMMON_PROTOCOL": "\033[34m"  # Blue
# #     }
    
# #     color = colors.get(attack_type, "\033[0m")
# #     end_color = "\033[0m"
# #     print(f"{color}{log_message}{end_color}")

# # # Function to save network data for model training
# # def capture_network_data(packet):
# #     if packet.haslayer(IP):
# #         try:
# #             # Extract basic features
# #             src_ip = packet[IP].src
# #             dst_ip = packet[IP].dst
# #             packet_size = len(packet)
# #             protocol = packet.proto
# #             ttl = packet[IP].ttl
            
# #             # Extract additional features for better training
# #             flags = 0
# #             sport = 0
# #             dport = 0
            
# #             if packet.haslayer(TCP):
# #                 # Convert TCP flags to integers
# #                 if hasattr(packet[TCP], 'flags'):
# #                     # Store flags as integers for ML compatibility
# #                     flags = int(packet[TCP].flags)
# #                 sport = packet[TCP].sport
# #                 dport = packet[TCP].dport
# #             elif packet.haslayer(UDP):
# #                 sport = packet[UDP].sport
# #                 dport = packet[UDP].dport
            
# #             # Save to CSV for model training - ensure all values are numeric
# #             file_exists = os.path.exists(DATA_FILE)
# #             with open(DATA_FILE, "a") as file:
# #                 if not file_exists:
# #                     file.write("PacketSize,Protocol,TTL,Flags,SPort,DPort,SrcIP,DstIP\n")
# #                 file.write(f"{packet_size},{protocol},{ttl},{flags},{sport},{dport},{src_ip},{dst_ip}\n")
                
# #         except Exception as e:
# #             print(f"Error capturing packet data: {e}")

# # # Train machine learning model
# # def train_model():
# #     if os.path.exists(DATA_FILE):
# #         print("Training detection model based on captured traffic...")
# #         try:
# #             # Load and prepare data
# #             df = pd.read_csv(DATA_FILE)
            
# #             # Check what columns actually exist in the data
# #             print(f"Available columns in training data: {df.columns.tolist()}")
            
# #             # Convert any string columns to numeric
# #             for col in df.columns:
# #                 if df[col].dtype == 'object':  # If column contains strings
# #                     try:
# #                         # Try direct numeric conversion
# #                         df[col] = pd.to_numeric(df[col], errors='coerce')
# #                     except:
# #                         # For TCP flags or other categorical data
# #                         print(f"Converting column {col} from string to numeric...")
# #                         df[col] = df[col].astype(str).map(lambda x: 
# #                                                           int(x, 16) if x.strip().isalnum() 
# #                                                           else 0)
            
# #             # Fill any NaN values created during conversion
# #             df = df.fillna(0)
            
# #             # Select only numeric columns for training
# #             numeric_cols = df.select_dtypes(include=['number']).columns.tolist()
# #             print(f"Using numeric columns for training: {numeric_cols}")
            
# #             # Ensure we have at least some columns to train on
# #             base_features = ['PacketSize', 'Protocol', 'TTL']
# #             features = [col for col in base_features if col in numeric_cols]
            
# #             # Add more features if available
# #             for col in numeric_cols:
# #                 if col not in features and col not in ['SrcIP', 'DstIP']:
# #                     features.append(col)
            
# #             print(f"Final training features: {features}")
            
# #             # Create isolation forest model
# #             model = IsolationForest(
# #                 n_estimators=100,
# #                 max_samples='auto',
# #                 contamination=0.1,
# #                 random_state=42
# #             )
            
# #             # Fit model and save feature list
# #             model.fit(df[features])
# #             feature_data = {
# #                 "model": model,
# #                 "features": features
# #             }
            
# #             joblib.dump(feature_data, MODEL_FILE)
# #             print("✅ Model trained and saved successfully!")
# #             return feature_data
            
# #         except Exception as e:
# #             print(f"Error training model: {e}")
# #             print("Creating fallback model with minimal features...")
            
# #             # Create simple model using mock data
# #             mock_data = pd.DataFrame({
# #                 "PacketSize": [100, 200, 300, 400, 500], 
# #                 "Protocol": [6, 17, 1, 6, 17], 
# #                 "TTL": [64, 128, 64, 128, 64]
# #             })
            
# #             model = IsolationForest(contamination=0.1, random_state=42)
# #             model.fit(mock_data)
            
# #             feature_data = {
# #                 "model": model,
# #                 "features": ["PacketSize", "Protocol", "TTL"]
# #             }
            
# #             joblib.dump(feature_data, MODEL_FILE)
# #             print("✅ Fallback model created!")
# #             return feature_data
# #     else:
# #         print("No network data available for training.")
# #         print("Creating initial training data...")
        
# #         # Create a minimal data file with some example packets
# #         with open(DATA_FILE, "w") as f:
# #             f.write("PacketSize,Protocol,TTL,Flags,SPort,DPort,SrcIP,DstIP\n")
# #             # Add some sample data
# #             f.write("64,6,64,2,12345,80,127.0.0.1,8.8.8.8\n")
# #             f.write("1500,17,64,0,53,12345,8.8.8.8,127.0.0.1\n")
# #             f.write("120,1,64,0,0,0,127.0.0.1,127.0.0.1\n")
        
# #         # Recursively call train_model now that we have data
# #         return train_model()

# # # Load AI model
# # def load_model():
# #     if os.path.exists(MODEL_FILE):
# #         print("Loading existing detection model...")
# #         feature_data = joblib.load(MODEL_FILE)
# #         print(f"Model loaded with features: {feature_data['features'] if isinstance(feature_data, dict) else 'unknown'}")
# #         return feature_data
# #     else:
# #         print("No existing model found. Starting training...")
# #         return train_model()

# # # Reset tracking data periodically to prevent memory issues
# # def reset_tracking_data():
# #     while True:
# #         time.sleep(300)  # Reset every 5 minutes
# #         ip_packet_count.clear()
# #         ip_packet_times.clear()
# #         protocol_track.clear()

# # # Check if an IP is private (internal network)
# # def is_private_ip(ip):
# #     try:
# #         return ipaddress.ip_address(ip).is_private
# #     except:
# #         return False

# # # Malware detection using ML and TTL analysis
# # def detect_malware(packet, model_data, src_ip, dst_ip, packet_count):
# #     if packet_count < MALWARE_PACKET_THRESHOLD:
# #         return False
        
# #     try:
# #         # Quick TTL-based detection (common malware indicator)
# #         ttl = packet[IP].ttl
# #         if ttl < 20 or ttl > 220:
# #             log_attack(src_ip, dst_ip, "MALWARE", f"Abnormal TTL: {ttl}")
# #             return True
        
# #         # ML-based detection
# #         if model_data is None:
# #             return False
            
# #         # Get the actual model and features
# #         if not isinstance(model_data, dict) or "model" not in model_data or "features" not in model_data:
# #             return False
            
# #         actual_model = model_data["model"]
# #         model_features = model_data["features"]
            
# #         # Extract features for prediction
# #         packet_size = len(packet)
# #         protocol = packet.proto if hasattr(packet, 'proto') else 0
        
# #         # Initialize feature dictionary
# #         feature_dict = {
# #             "PacketSize": packet_size,
# #             "Protocol": protocol,
# #             "TTL": ttl,
# #             "Flags": 0,
# #             "SPort": 0,
# #             "DPort": 0
# #         }
        
# #         # Add TCP/UDP specific features
# #         if packet.haslayer(TCP):
# #             feature_dict["Flags"] = int(packet[TCP].flags) if hasattr(packet[TCP], 'flags') else 0
# #             feature_dict["SPort"] = packet[TCP].sport if hasattr(packet[TCP], 'sport') else 0
# #             feature_dict["DPort"] = packet[TCP].dport if hasattr(packet[TCP], 'dport') else 0
# #         elif packet.haslayer(UDP):
# #             feature_dict["SPort"] = packet[UDP].sport if hasattr(packet[UDP], 'sport') else 0
# #             feature_dict["DPort"] = packet[UDP].dport if hasattr(packet[UDP], 'dport') else 0
        
# #         # Create prediction data with only the features the model knows
# #         prediction_data = {}
# #         for feature in model_features:
# #             if feature in feature_dict:
# #                 prediction_data[feature] = feature_dict[feature]
# #             else:
# #                 prediction_data[feature] = 0
                
# #         data = pd.DataFrame([prediction_data])
        
# #         # Make prediction
# #         prediction = actual_model.predict(data)
# #         decision = actual_model.decision_function(data)
        
# #         # Detect malware based on strong anomaly signal
# #         if prediction[0] == -1 and abs(decision[0]) > 0.2:
# #             log_attack(src_ip, dst_ip, "MALWARE", f"ML Detection: Anomaly score {abs(decision[0]):.2f}")
# #             return True
            
# #         return False
        
# #     except Exception as e:
# #         print(f"Error in malware detection: {e}")
# #         return False

# # # Detect attacks - clear separation between attack types
# # def detect_attack(packet, model_data):
# #     if not packet.haslayer(IP):
# #         return
    
# #     try:
# #         # Extract packet information
# #         src_ip = packet[IP].src
# #         dst_ip = packet[IP].dst
# #         current_time = time.time()
# #         protocol = packet.proto
        
# #         # Skip checking localhost traffic to reduce noise (optional)
# #         if src_ip.startswith('127.') and dst_ip.startswith('127.'):
# #             return
        
# #         # Update tracking data
# #         ip_packet_count[src_ip] += 1
# #         ip_packet_times[src_ip].append(current_time)
# #         protocol_track[src_ip].add(protocol)
        
# #         # Clean old data outside the time window
# #         ip_packet_times[src_ip] = [t for t in ip_packet_times[src_ip] 
# #                                    if current_time - t <= TIME_WINDOW]
        
# #         # Calculate packets and rate
# #         packet_count = len(ip_packet_times[src_ip])
        
# #         # Only proceed if we have enough packets to analyze
# #         if packet_count < 3:
# #             return
            
# #         # For rate calculation, need at least 2 packets
# #         if packet_count >= 2:
# #             time_span = max(ip_packet_times[src_ip]) - min(ip_packet_times[src_ip])
# #             # Avoid division by zero
# #             time_span = max(time_span, 0.1)
# #             packet_rate = packet_count / time_span
# #         else:
# #             packet_rate = 0
        
# #         # ===== THREE DISTINCT ATTACK DETECTIONS =====
        
# #         # 1. DDOS ATTACK DETECTION - Based solely on packet rate and count
# #         if packet_count > DDOS_PACKET_THRESHOLD and packet_rate > DDOS_RATE_THRESHOLD:
# #             log_attack(src_ip, dst_ip, "DDOS", f"Rate: {packet_rate:.2f} packets/sec, Count: {packet_count}")
# #             return
        
# #         # 2. MALWARE DETECTION - Based on ML and TTL analysis
# #         if detect_malware(packet, model_data, src_ip, dst_ip, packet_count):
# #             return  # Function already logs the attack if detected
        
# #         # 3. UNCOMMON PROTOCOL DETECTION - Based solely on protocol number
# #         if protocol not in COMMON_PROTOCOLS and packet_count >= UNCOMMON_PACKET_THRESHOLD:
# #             protocol_name = f"Unknown({protocol})"
# #             log_attack(src_ip, dst_ip, "UNCOMMON_PROTOCOL", f"Protocol: {protocol_name}")
# #             return
            
# #     except Exception as e:
# #         print(f"Error in attack detection: {e}")

# # # Main monitoring function
# # def monitor_network(interface, model_data):
# #     def packet_callback(packet):
# #         detect_attack(packet, model_data)
    
# #     print(f"🔍 Monitoring network on interface '{interface}' for threats...")
# #     print(f"💾 Logs will be saved to {LOG_FILE}")
    
# #     scapy.sniff(iface=interface, prn=packet_callback, store=False)

# # # Main function
# # def main():
# #     # Load or train the model
# #     model_data = load_model()
    
# #     # Get interface from user or use default
# #     default_interface = "Wi-Fi"  # Change as needed
# #     interface = input(f"Enter network interface to monitor [default: {default_interface}]: ") or default_interface
    
# #     # Clean old logs
# #     if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) > 1000000:  # 1MB limit
# #         os.rename(LOG_FILE, f"{LOG_FILE}.{int(time.time())}.bak")
    
# #     print("\n===== Three-Attack Detection System =====")
# #     print("This system specifically targets:")
# #     print("- DDoS Attacks: High-volume packet flooding")
# #     print("- Malware Activity: Anomalous packet patterns")
# #     print("- Uncommon Protocol: Non-standard protocols")
# #     print("-------------------------------------------")
    
# #     # Start data collection thread for continuous training
# #     print("📊 Starting traffic data collection for model enhancement...")
# #     threading.Thread(target=lambda: scapy.sniff(
# #         iface=interface, prn=capture_network_data, 
# #         store=False, count=1000  # Collect 1000 packets then stop
# #     ), daemon=True).start()
    
# #     # Start memory management thread
# #     threading.Thread(target=reset_tracking_data, daemon=True).start()
    
# #     # Start monitoring thread
# #     monitor_thread = threading.Thread(target=lambda: monitor_network(interface, model_data), daemon=True)
# #     monitor_thread.start()
    
# #     # Periodically retrain the model
# #     try:
# #         while True:
# #             time.sleep(60)  # Check every minute
# #             print(".", end="", flush=True)  # Progress indicator
# #     except KeyboardInterrupt:
# #         print("\n⚠️ Monitoring stopped by user.")

# # if __name__ == "__main__":
# #     main()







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

import pandas as pd
from sklearn.ensemble import IsolationForest

# scapy imports
import scapy.all as scapy
from scapy.all import IP, TCP, UDP

# -------------------------
# CONFIG
# -------------------------
DATA_FILE = "network_traffic.csv"   # your dataset (must exist)
MODEL_FILE = "cyber_model.pkl"      # saved model + metadata
LOG_FILE = "attack_logs.txt"

# Interface to monitor (change to your active interface)
INTERFACE = "Software Loopback Interface 1"

# Detection thresholds
TIME_WINDOW = 30          # seconds window for rate counting
DDOS_PACKET_THRESHOLD = 50    # number of packets in window to consider as potential DDoS
DDOS_RATE_THRESHOLD = 8       # packets per second threshold
MALWARE_PACKET_THRESHOLD = 5  # minimum packets to consider malware detection for a host
UNCOMMON_PACKET_THRESHOLD = 3 # count of uncommon-protocol packets to trigger alert

COMMON_PROTOCOLS = {1, 6, 17, 2, 47, 50, 51, 89, 115, 80, 8080}  # expanded set (numbers)

# -------------------------
# Runtime state
# -------------------------
ip_packet_times = defaultdict(list)   # src_ip -> list of timestamps (for rate)
protocol_track = defaultdict(list)    # src_ip -> list of protocols seen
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
    print(msg)


# -------------------------
# Training & Model handling
# -------------------------
def prepare_training_dataframe(df):
    """
    Convert columns into a numeric DataFrame ready for training.
    - Will convert SrcIP/DstIP to integers if they are strings.
    - Keeps only numeric columns for training.
    Returns cleaned df (all numeric).
    """
    df = df.copy()
    # Trim whitespace from column names
    df.columns = [c.strip() for c in df.columns]

    # If IPs present as strings, convert
    for ip_col in ("SrcIP", "DstIP"):
        if ip_col in df.columns:
            # detect if column is non-numeric
            if not pd.api.types.is_numeric_dtype(df[ip_col]):
                df[ip_col] = df[ip_col].astype(str).apply(ip_to_int)
            else:
                # fill NaNs
                df[ip_col] = df[ip_col].fillna(0)

    # Convert other columns to numeric where possible
    for col in df.columns:
        if not pd.api.types.is_numeric_dtype(df[col]):
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

    # Drop columns that are entirely zeros? (No, keep them; model can handle)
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
        # Choose features: use most sensible defaults (PacketSize, Protocol, TTL, Flags, SPort, DPort, SrcIP, DstIP)
        candidate_order = ["PacketSize", "Protocol", "TTL", "Flags", "SPort", "DPort", "SrcIP", "DstIP"]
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
            # Backwards compatibility if raw model was saved
            if hasattr(loaded, "predict"):
                # We don't know features; default to PacketSize, Protocol, TTL
                print("⚠️ Loaded raw model, assuming default features PacketSize,Protocol,TTL")
                model_data = {"model": loaded, "features": ["PacketSize", "Protocol", "TTL"]}
                return model_data
            print("⚠️ MODEL_FILE does not contain expected structure. Will retrain.")
        except Exception as e:
            print("❌ Failed loading model file:", e)
            traceback.print_exc()

    # If we reach here, try training
    print("⚠️ No usable model found. Training from dataset...")
    model_data = train_model()
    return model_data


# -------------------------
# Detection Helpers
# -------------------------
def create_feature_vector_for_packet(packet, feature_list):
    """Create a dict matching model features from the live packet."""
    vec = {}
    # Default values
    packet_size = len(packet)
    protocol = packet[IP].proto if packet.haslayer(IP) and hasattr(packet[IP], "proto") else 0
    ttl = packet[IP].ttl if packet.haslayer(IP) and hasattr(packet[IP], "ttl") else 0
    flags = 0
    sport = 0
    dport = 0
    try:
        if packet.haslayer(TCP):
            flags = int(packet[TCP].flags) if hasattr(packet[TCP], "flags") else 0
            sport = int(packet[TCP].sport) if hasattr(packet[TCP], "sport") else 0
            dport = int(packet[TCP].dport) if hasattr(packet[TCP], "dport") else 0
        elif packet.haslayer(UDP):
            sport = int(packet[UDP].sport) if hasattr(packet[UDP], "sport") else 0
            dport = int(packet[UDP].dport) if hasattr(packet[UDP], "dport") else 0
    except Exception:
        pass

    # IPs
    src_ip = packet[IP].src if packet.haslayer(IP) else "0.0.0.0"
    dst_ip = packet[IP].dst if packet.haslayer(IP) else "0.0.0.0"
    src_ip_int = ip_to_int(str(src_ip))
    dst_ip_int = ip_to_int(str(dst_ip))

    # Map into vec
    for feat in feature_list:
        if feat == "PacketSize":
            vec[feat] = packet_size
        elif feat == "Protocol":
            vec[feat] = protocol
        elif feat == "TTL":
            vec[feat] = ttl
        elif feat == "Flags":
            vec[feat] = flags
        elif feat == "SPort":
            vec[feat] = sport
        elif feat == "DPort":
            vec[feat] = dport
        elif feat == "SrcIP":
            vec[feat] = src_ip_int
        elif feat == "DstIP":
            vec[feat] = dst_ip_int
        else:
            # Unknown feature: default 0
            vec[feat] = 0
    return vec, src_ip, dst_ip, protocol, ttl


def detect_malware_by_ttl(ttl):
    """Simple TTL heuristic for suspicious TTLs from malware or crafted packets."""
    return (ttl < 20) or (ttl > 220)


# -------------------------
# Main detection callback
# -------------------------
def detect_attack(packet):
    """Callback for scapy.sniff - does ML + heuristic checks and logs events."""
    global model_data, ip_packet_times, protocol_track

    if not packet.haslayer(IP):
        return

    try:
        feature_list = model_data["features"] if model_data and isinstance(model_data, dict) else ["PacketSize", "Protocol", "TTL"]
        feature_vec, src_ip, dst_ip, protocol, ttl = create_feature_vector_for_packet(packet, feature_list)

        # Convert to DataFrame for prediction
        df = pd.DataFrame([feature_vec], columns=feature_list)

        # Update windowed tracking
        now = time.time()
        with lock:
            ip_packet_times[src_ip].append(now)
            ip_packet_times[src_ip] = [t for t in ip_packet_times[src_ip] if now - t <= TIME_WINDOW]
            protocol_track[src_ip].append(protocol)
            protocol_track[src_ip] = [p for p in protocol_track[src_ip] if now - now <= TIME_WINDOW]  # keep list small

            packet_count = len(ip_packet_times[src_ip])
            # compute rate
            if packet_count >= 2:
                time_span = max(max(ip_packet_times[src_ip]) - min(ip_packet_times[src_ip]), 0.0001)
                packet_rate = packet_count / time_span
            else:
                packet_rate = 0.0

        # 1) DDoS detection (rate + count)
        if packet_count > DDOS_PACKET_THRESHOLD and packet_rate > DDOS_RATE_THRESHOLD:
            log_attack(src_ip, dst_ip, "DDOS", f"Rate: {packet_rate:.2f} pkt/s, Count: {packet_count}")
            return

        # 2) Uncommon protocol detection
        # Count uncommon protocol occurrences in recent window
        recent_protocols = protocol_track[src_ip]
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
                    # decision_function may be supported
                    score = float(model.decision_function(df)[0])
                except Exception:
                    score = None

                if pred[0] == -1:
                    # If model says anomaly, combine with TTL heuristic
                    if detect_malware_by_ttl(ttl):
                        log_attack(src_ip, dst_ip, "MALWARE", f"Anomaly + TTL {ttl} (score={score})")
                        return
                    # else if many packets -> DDoS
                    if packet_count > (DDOS_PACKET_THRESHOLD // 2):
                        log_attack(src_ip, dst_ip, "DDOS", f"Anomalous + high count {packet_count} (score={score})")
                        return
                    # otherwise generic anomaly
                    log_attack(src_ip, dst_ip, "ANOMALY", f"ML anomaly (score={score})")
                    return
            except Exception as e:
                # If prediction fails, print debug and continue with heuristics
                print("⚠️ ML prediction failed:", e)
                traceback.print_exc()

        # 4) TTL heuristic alone (if ML not flagged)
        if packet_count >= MALWARE_PACKET_THRESHOLD and detect_malware_by_ttl(ttl):
            log_attack(src_ip, dst_ip, "MALWARE", f"TTL heuristic triggered (TTL={ttl})")
            return

        # Otherwise, no alarm for this packet
        # Optionally: you can log low-priority suspiciouss here
        # print(".", end="", flush=True)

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
            protocol_track.clear()
        print("[maintenance] cleared tracking buffers")


# -------------------------
# MAIN
# -------------------------
def main():
    global model_data

    print("=== IDS + Firewall (IsolationForest) ===")
    # Load or train model
    model_data = load_model()
    if not model_data:
        print("❌ Could not obtain a usable model. Exiting.")
        return

    # Start maintenance thread
    t = threading.Thread(target=reset_tracking_data_periodically, daemon=True)
    t.start()

    # Start sniffing
    try:
        print(f"🔍 Monitoring network on interface: {INTERFACE}. Logs -> {LOG_FILE}")
        scapy.sniff(iface=INTERFACE, prn=detect_attack, store=False)
    except PermissionError:
        print("❌ Permission error: you may need to run this script with elevated privileges (sudo / Administrator).")
    except Exception as e:
        print("❌ Error while sniffing:", e)
        traceback.print_exc()


if __name__ == "__main__":
    main()