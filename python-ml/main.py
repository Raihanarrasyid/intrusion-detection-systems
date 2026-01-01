# -*- coding: utf-8 -*-
import os
import json
import joblib
import torch
import torch.nn as nn
import pandas as pd
import numpy as np
from kafka import KafkaConsumer, KafkaProducer
import time # 💡 TAMBAHKAN INI

# ==========================================================
# 1️⃣ KONFIGURASI
# ==========================================================
KAFKA_TOPIC_IN = 'network-flows'
KAFKA_TOPIC_OUT = 'detection-result'
KAFKA_SERVER = 'localhost:9092'
KAFKA_GROUP_ID = 'ae-ids-prod-lat16-v1'

MODEL_DIR = "./Model/"
MODEL_NAME = "AE_lat16_lr0.001_bs1024_seed42.pth"
SCALER_NAME = "AE_lat16_lr0.001_bs1024_seed42_scaler.pkl"
TRANSFORMER_NAME = "AE_lat16_lr0.001_bs1024_seed42_transformer.pkl"
IMPUTATION_NAME = "imputation_values.json" # 💡 Nama file imputasi

# ==========================================================
# 2️⃣ TARGET COLUMNS SESUAI TRAINING
# ==========================================================
TARGET_COLUMNS = [
    'Destination Port', 'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
    'Total Length of Fwd Packets', 'Total Length of Bwd Packets', 'Fwd Packet Length Max',
    'Fwd Packet Length Min', 'Fwd Packet Length Mean', 'Fwd Packet Length Std',
    'Bwd Packet Length Max', 'Bwd Packet Length Min', 'Bwd Packet Length Mean',
    'Bwd Packet Length Std', 'Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean',
    'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min', 'Fwd IAT Total', 'Fwd IAT Mean',
    'Fwd IAT Std', 'Fwd IAT Max', 'Fwd IAT Min', 'Bwd IAT Total', 'Bwd IAT Mean',
    'Bwd IAT Std', 'Bwd IAT Max', 'Bwd IAT Min', 'Fwd PSH Flags', 'Bwd PSH Flags',
    'Fwd URG Flags', 'Bwd URG Flags', 'Fwd Header Length', 'Bwd Header Length',
    'Fwd Packets/s', 'Bwd Packets/s', 'Min Packet Length', 'Max Packet Length',
    'Packet Length Mean', 'Packet Length Std', 'Packet Length Variance',
    'FIN Flag Count', 'SYN Flag Count', 'RST Flag Count', 'PSH Flag Count',
    'ACK Flag Count', 'URG Flag Count', 'CWE Flag Count', 'ECE Flag Count',
    'Down/Up Ratio', 'Average Packet Size', 'Avg Fwd Segment Size',
    'Avg Bwd Segment Size', 'Fwd Header Length.1', 'Fwd Avg Bytes/Bulk',
    'Fwd Avg Packets/Bulk', 'Fwd Avg Bulk Rate', 'Bwd Avg Bytes/Bulk',
    'Bwd Avg Packets/Bulk', 'Bwd Avg Bulk Rate', 'Subflow Fwd Packets',
    'Subflow Fwd Bytes', 'Subflow Bwd Packets', 'Subflow Bwd Bytes',
    'Init_Win_bytes_forward', 'Init_Win_bytes_backward', 'act_data_pkt_fwd',
    'min_seg_size_forward', 'Active Mean', 'Active Std', 'Active Max',
    'Active Min', 'Idle Mean', 'Idle Std', 'Idle Max', 'Idle Min'
]

# ==========================================================
# 3️⃣ COLUMN MAPPING KAFKA -> CICIDS
# ==========================================================
COLUMN_MAP = {
    'Dst Port': 'Destination Port',
    'Total Fwd Packet': 'Total Fwd Packets',
    'Total Bwd packets': 'Total Backward Packets',
    'Total Length of Fwd Packet': 'Total Length of Fwd Packets',
    'Total Length of Bwd Packet': 'Total Length of Bwd Packets',
    'Packet Length Min': 'Min Packet Length',
    'Packet Length Max': 'Max Packet Length',
    'CWR Flag Count': 'CWE Flag Count',
    'Fwd Segment Size Avg': 'Avg Fwd Segment Size',
    'Bwd Segment Size Avg': 'Avg Bwd Segment Size',
    'Fwd Bytes/Bulk Avg': 'Fwd Avg Bytes/Bulk',
    'Fwd Packet/Bulk Avg': 'Fwd Avg Packets/Bulk',
    'Fwd Bulk Rate Avg': 'Fwd Avg Bulk Rate',
    'Bwd Bytes/Bulk Avg': 'Bwd Avg Bytes/Bulk',
    'Bwd Packet/Bulk Avg': 'Bwd Avg Packets/Bulk',
    'Bwd Bulk Rate Avg': 'Bwd Avg Bulk Rate',
    'FWD Init Win Bytes': 'Init_Win_bytes_forward',
    'Bwd Init Win Bytes': 'Init_Win_bytes_backward',
    'Fwd Act Data Pkts': 'act_data_pkt_fwd',
    'Fwd Seg Size Min': 'min_seg_size_forward'
}

# ==========================================================
# 4️⃣ MODEL AUTOENCODER
# ==========================================================
class Autoencoder(nn.Module):
    def __init__(self, input_dim=78, latent_dim=16):
        super(Autoencoder, self).__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 64),
            nn.ReLU(),
            nn.Linear(64, 32),
            nn.ReLU(),
            nn.Linear(32, latent_dim),
            nn.ReLU()
        )
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, 32),
            nn.ReLU(),
            nn.Linear(32, 64),
            nn.ReLU(),
            nn.Linear(64, input_dim),
            nn.Linear(input_dim, input_dim)
        )

    def forward(self, x):
        latent = self.encoder(x)
        reconstructed = self.decoder(latent)
        return reconstructed

# ==========================================================
# 5️⃣ LOAD MODEL & PREPROCESSOR (💡 THRESHOLD DIMODIFIKASI)
# ==========================================================
print("📂 Loading Model (Latent 16)...")
checkpoint = torch.load(os.path.join(MODEL_DIR, MODEL_NAME), map_location='cpu', weights_only=False)
scaler = joblib.load(os.path.join(MODEL_DIR, SCALER_NAME))
pt = joblib.load(os.path.join(MODEL_DIR, TRANSFORMER_NAME))

# --- 💡 MODIFIKASI THRESHOLD DI SINI ---
# 1. Ambil threshold asli dari training (untuk referensi)
original_threshold = checkpoint["hyperparams"]["threshold"]
print(f"📊 Threshold asli (dari training): {original_threshold}")

# 2. Tentukan threshold baru secara manual
NEW_THRESHOLD = 2.176543300151825  # <--- GANTI NILAI INI SESUAI KEBUTUHAN

# 3. Gunakan threshold baru
threshold = NEW_THRESHOLD
print(f"⚠️  THRESHOLD DIUBAH MANUAL MENJADI: {threshold}")
# --- SELESAI MODIFIKASI ---

model = Autoencoder(input_dim=len(TARGET_COLUMNS), latent_dim=16)
model.load_state_dict(checkpoint["model_state_dict"])
model.eval()

# --- 💡 TAMBAHAN: Muat Nilai Imputasi ---
print("📂 Loading Imputation Values...")
IMPUTATION_VALUES_PATH = os.path.join(MODEL_DIR, IMPUTATION_NAME)
try:
    with open(IMPUTATION_VALUES_PATH, 'r') as f:
        imputation_values = json.load(f)
    print("✅ Nilai imputasi (mean) berhasil dimuat.")
except FileNotFoundError:
    print(f"🚨 ERROR: File '{IMPUTATION_NAME}' tidak ditemukan di {MODEL_DIR}")
    print("Pastikan file sudah disimpan di lokasi yang benar sebelum melanjutkan.")
    exit() # Hentikan skrip jika file penting ini tidak ada
# --- SELESAI TAMBAHAN ---


# ==========================================================
# 6️⃣ NORMALISASI INPUT (Diganti total untuk imputasi)
# ==========================================================
def normalize_kafka_data(kafka_msg_dict, target_columns_list, imputation_map):
    """
    Normalisasi data Kafka masuk menggunakan imputasi berbasis mean (dari training).
    """
    df = pd.DataFrame([kafka_msg_dict])
    df.columns = df.columns.str.strip()
    df.rename(columns=COLUMN_MAP, inplace=True)

    # --- Penanganan khusus Fwd Header Length.1 (dari kode Anda) ---
    if 'Fwd Header Length' in df.columns:
        df['Fwd Header Length.1'] = df['Fwd Header Length']
    
    # --- PROSES IMPUTASI ---
    for col in target_columns_list:
        if col not in df.columns:
            df[col] = imputation_map.get(col) 
            
    df_final = df[target_columns_list]
    df_final = df_final.apply(pd.to_numeric, errors='coerce')
    df_final.fillna(value=imputation_map, inplace=True)
    df_final.fillna(0.0, inplace=True)

    return df_final

# ==========================================================
# 7️⃣ KAFKA PRODUCER & CONSUMER SETUP
# ==========================================================
consumer = KafkaConsumer(
    KAFKA_TOPIC_IN,
    bootstrap_servers=KAFKA_SERVER,
    auto_offset_reset='latest',
    value_deserializer=lambda m: json.loads(m.decode('utf-8')),
    group_id=KAFKA_GROUP_ID
)

producer = KafkaProducer(
    bootstrap_servers=KAFKA_SERVER,
    value_serializer=lambda v: json.dumps(v).encode('utf-8')
)

print(f"\n🚀 IDS (Latent 16) aktif. Membaca dari '{KAFKA_TOPIC_IN}', mengirim ke '{KAFKA_TOPIC_OUT}'...\n")

# ==========================================================
# 8️⃣ LOOP DETEKSI DAN KIRIM HASIL (💡 DIMODIFIKASI)
# ==========================================================
try:
    for message in consumer:
        
        # 💡 TAMBAHKAN INI: Timer untuk loop ML
        ml_loop_start_ns = time.time_ns()

        msg_data = message.value
        src_ip = msg_data.get('Src IP', '-')
        dst_ip = msg_data.get('Dst IP', '-')
        dst_port = msg_data.get('Dst Port', '-')

        # Normalisasi (Dimodifikasi untuk menyertakan imputasi)
        df_ready = normalize_kafka_data(msg_data, TARGET_COLUMNS, imputation_values)
        
        # --- Ini adalah logika asli Anda (yang sudah benar) ---
        df_ready_pt = pd.DataFrame(df_ready.values, columns=TARGET_COLUMNS)

        # Transform
        X_scaled = scaler.transform(df_ready_pt)
        X_pt = pt.transform(X_scaled) 
        X_tensor = torch.tensor(X_pt, dtype=torch.float32)
        # --- Selesai perbaikan ---

        # Inference
        with torch.no_grad():
            reconstructed = model(X_tensor)
            loss = torch.mean((X_tensor - reconstructed) ** 2, dim=1).item()

        status = "Anomaly" if loss > threshold else "Normal"
        
        # Gabungkan hasil ke JSON output
        output_data = msg_data.copy()  # ambil data asli Kafka
        for old, new in COLUMN_MAP.items():
            if old in output_data:
                output_data[new] = output_data.pop(old)
        output_data["label"] = status
        output_data["score"] = loss

        # 💡 TAMBAHKAN INI: Hitung waktu proses & tambahkan ke output
        ml_loop_end_ns = time.time_ns()
        ml_processing_time_ms = (ml_loop_end_ns - ml_loop_start_ns) / 1_000_000
        output_data["ml_processing_time_ms"] = ml_processing_time_ms

        # 💡 UBAH INI: Modifikasi log print
        print(f"[{status}] Loss={loss:.6f} | {src_ip} -> {dst_ip}:{dst_port} | (ML Time: {ml_processing_time_ms:.2f} ms)")

        # Kirim ke Kafka
        producer.send(KAFKA_TOPIC_OUT, value=output_data)
        producer.flush()

except KeyboardInterrupt:
    print("\n🛑 Dihentikan manual.")
finally:
    consumer.close()
    producer.close()
    print("Kafka consumer and producer ditutup.")