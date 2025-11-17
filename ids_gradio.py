import scapy.all as scapy
import threading
import time
import os
import joblib
import pandas as pd
from collections import defaultdict
from scapy.all import IP
from sklearn.ensemble import IsolationForest
import gradio as gr

# File paths
DATA_FILE = "network_traffic.csv"
MODEL_FILE = "cyber_model.pkl"
LOG_FILE = "attack_logs.txt"

# Thresholds
TIME_WINDOW = 10
ATTACK_THRESHOLD = 10
BLOCK_THRESHOLD = 80

ip_packet_data = defaultdict(list)
COMMON_PROTOCOLS = [0, 1, 2, 6, 17, 47, 50, 51, 88, 89, 115, 80, 8080]
model = None
INTERFACE = "Software Loopback Interface 1"  # Change as per your OS/interface

# 🔒 Log and alert utility
def log_attack(src_ip, dst_ip, message):
    log_message = f"{time.ctime()} - {message} | From: {src_ip} → To: {dst_ip}"
    with open(LOG_FILE, "a", encoding="utf-8") as log:
        log.write(log_message + "\n")
    print(log_message)

# 🧠 Packet capture for training
def capture_network_data(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        packet_size = len(packet)
        protocol = packet.proto
        ttl = packet[IP].ttl

        file_exists = os.path.exists(DATA_FILE)
        with open(DATA_FILE, "a") as file:
            if not file_exists:
                file.write("PacketSize,Protocol,TTL,SrcIP,DstIP\n")
            file.write(f"{packet_size},{protocol},{ttl},{src_ip},{dst_ip}\n")

# 🤖 Train Isolation Forest Model
def train_model():
    if not os.path.exists(DATA_FILE):
        print("🚫 No network data available for training.")
        return

    df = pd.read_csv(DATA_FILE)
    print("[DEBUG] Sample training data:")
    print(df.head())

    try:
        df["SrcIP"] = df["SrcIP"].apply(lambda ip: sum(int(x) << (8 * i) for i, x in enumerate(reversed(ip.split(".")))))
        df["DstIP"] = df["DstIP"].apply(lambda ip: sum(int(x) << (8 * i) for i, x in enumerate(reversed(ip.split(".")))))
        model_instance = IsolationForest(contamination=0.1)
        model_instance.fit(df)

        if isinstance(model_instance, IsolationForest):
            joblib.dump(model_instance, MODEL_FILE)
            print("✅ Model trained and saved!")
        else:
            print("🚫 Training did not produce a valid model")

    except Exception as e:
        print(f"❌ Training failed: {e}")

# 🚨 Live Detection Logic
def detect_attack(packet):
    global model
    if packet.haslayer(IP):
        if not model:
            print("🚫 Model not available, skipping packet...")
            return

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        packet_size = len(packet)
        protocol = packet.proto
        ttl = packet[IP].ttl
        current_time = time.time()

        ip_packet_data[src_ip].append(current_time)
        ip_packet_data[src_ip] = [t for t in ip_packet_data[src_ip] if current_time - t <= TIME_WINDOW]

        data = pd.DataFrame([[packet_size, protocol, ttl,
                              sum(int(x) << (8 * i) for i, x in enumerate(reversed(src_ip.split(".")))),
                              sum(int(x) << (8 * i) for i, x in enumerate(reversed(dst_ip.split("."))))]],
                            columns=["PacketSize", "Protocol", "TTL", "SrcIP", "DstIP"])

        prediction = model.predict(data)

        if protocol not in COMMON_PROTOCOLS:
            log_attack(src_ip, dst_ip, "❌ Unauthorized Protocol detected!")

        if prediction[0] == -1:
            if ttl < 10 or ttl > 200:
                log_attack(src_ip, dst_ip, "⚠️ Malware Attack detected!")
            elif len(ip_packet_data[src_ip]) > BLOCK_THRESHOLD:
                log_attack(src_ip, dst_ip, "🚨 DDoS Attack detected!")
            else:
                log_attack(src_ip, dst_ip, "🔴 Suspicious activity detected!")

# 🌐 Web UI (Gradio)
def get_logs():
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            return f.read()
    return "No logs yet..."

def launch_ui():
    with gr.Blocks() as demo:
        gr.Markdown("## 🚨 Live Cyber Threat Detection Logs")
        logs_output = gr.Textbox(label="Live Logs", lines=30, interactive=False)
        
        # Create button row with refresh and clear buttons
        with gr.Row():
            refresh_button = gr.Button("🔄 Refresh Logs")
            clear_button = gr.Button("🧹 Clear Display")

        def update_logs():
            return get_logs()
            
        def clear_display():
            # This only clears the frontend display, not the actual log file
            return ""

        refresh_button.click(fn=update_logs, inputs=[], outputs=logs_output)
        clear_button.click(fn=clear_display, inputs=[], outputs=logs_output)




    demo.launch(server_name="127.0.0.1", server_port=7862)

# 🔄 Background thread for packet sniffing
def start_detection():
    print("🔍 Monitoring network for cyber threats...")
    scapy.sniff(iface=INTERFACE, prn=detect_attack, store=False)

# 🚀 Main execution
if __name__ == "__main__":
    # Step 1: Capture normal traffic for training
    print("⏳ Capturing network traffic for training (30s)...")
    scapy.sniff(iface=INTERFACE, prn=capture_network_data, store=False, timeout=30)

    # Step 2: Train model
    train_model()

    # Step 3: Load model
    if os.path.exists(MODEL_FILE):
        loaded = joblib.load(MODEL_FILE)
        if hasattr(loaded, "predict"):
            model = loaded
            print(f"✅ Model loaded: {type(model)}")
        else:
            print("⚠️ Loaded model is invalid!")
    else:
        print("🚫 Model file not found.")

    # Step 4: Start detection in background
    if model:
        sniff_thread = threading.Thread(target=start_detection)
        sniff_thread.daemon = True
        sniff_thread.start()

    # Step 5: Launch Gradio UI
    launch_ui()
