from kafka import KafkaConsumer
from elasticsearch import Elasticsearch
import json
import pandas as pd
import time
from datetime import datetime

# === KONFIGURASI ===
KAFKA_TOPIC = "detection-result"
KAFKA_SERVER = "localhost:9092"
KAFKA_GROUP_ID = "elk-ingest-v1"
ELASTIC_HOST = "localhost"
ELASTIC_PORT = 9200
INDEX_NAME = "detection-result"

# === KONEKSI KE ELASTICSEARCH ===
print("🔍 Mencoba koneksi ke Elasticsearch...")
ELASTIC_URL = f"http://{ELASTIC_HOST}:{ELASTIC_PORT}"

try:
    es = Elasticsearch([ELASTIC_URL], verify_certs=False)
    for attempt in range(10):
        try:
            resp = es.perform_request("GET", "/")
            print("✅ Terhubung ke Elasticsearch!")
            print(f"🧩 Cluster Name : {resp['cluster_name']}")
            print(f"📦 Node Name    : {resp['name']}")
            print(f"🧱 Version      : {resp['version']['number']}\n")
            break
        except Exception:
            print(f"⏳ Menunggu Elasticsearch siap... (percobaan {attempt + 1}/10)")
            time.sleep(3)
    else:
        raise Exception("❌ Gagal konek ke Elasticsearch setelah 10 percobaan.")
except Exception as e:
    print(f"❌ Gagal inisialisasi koneksi Elasticsearch: {e}")
    exit(1)

# === 💡 CEK & BUAT INDEX (DIMODIFIKASI UNTUK METRIK BARU) ===
try:
    es.indices.create(
        index=INDEX_NAME,
        mappings={
            "properties": {
                "@timestamp": {"type": "date"},
                "score": {"type": "float"},
                "label": {"type": "keyword"},
                "src_ip": {"type": "ip"},
                "dst_ip": {"type": "ip"},
                "protocol": {"type": "keyword"},
                
                # 💡 TAMBAHKAN MAPPING UNTUK METRIK BARU
                "processing_latency_ms": {"type": "float"},
                "ml_processing_time_ms": {"type": "float"},
                "es_ingest_time_ms": {"type": "float"}
            }
        }
    )
    print(f"✅ Index '{INDEX_NAME}' berhasil dibuat!\n")
except Exception as e:
    if "resource_already_exists_exception" in str(e):
        print(f"📁 Index '{INDEX_NAME}' sudah ada, lanjut...\n")
    else:
        print(f"⚠️ Gagal cek/buat index: {e}")
        pass 

# === KONEKSI KE KAFKA ===
print("🔌 Mencoba koneksi ke Kafka...")
try:
    consumer = KafkaConsumer(
        KAFKA_TOPIC,
        bootstrap_servers=KAFKA_SERVER,
        auto_offset_reset="latest",
        enable_auto_commit=False,         
        group_id=KAFKA_GROUP_ID,
        value_deserializer=lambda m: json.loads(m.decode("utf-8")),
    )
    print(f"📡 Menunggu data real-time dari topic '{KAFKA_TOPIC}'...\n")
except Exception as e:
    print(f"❌ Gagal konek ke Kafka: {e}")
    exit(1)


# === 💡 LOOP KONSUMSI DIMODIFIKASI TOTAL ===
try:
    for i, msg in enumerate(consumer, start=1):
        try:
            # 💡 Timer untuk loop ELK (termasuk kalkulasi)
            elk_loop_start_ns = time.time_ns()

            data = msg.value
            
            # --- 💡 PERHITUNGAN LATENSI END-TO-END (METRIK EMAS) ---
            start_time_ns = data.get("pipeline_start_time_unix_nano")
            end_time_ns = time.time_ns()
            latency_ms = 0.0
            
            if start_time_ns:
                # Hitung latensi total dari Go -> sekarang
                latency_ms = (end_time_ns - int(start_time_ns)) / 1_000_000
                data["processing_latency_ms"] = latency_ms

            # Timestamp untuk ES
            data["@timestamp"] = datetime.now().astimezone().isoformat() 

            # --- 💡 PERHITUNGAN WAKTU INGEST ES ---
            # Kita hanya ukur waktu kirim `es.index()`
            es_ingest_start_ns = time.time_ns()
            res = es.index(index=INDEX_NAME, document=data)
            es_ingest_end_ns = time.time_ns()
            
            # Hitung waktu ingest ES
            es_ingest_time_ms = (es_ingest_end_ns - es_ingest_start_ns) / 1_000_000
            
            # (Catatan: kita tidak bisa menambahkan es_ingest_time_ms ke 'data' 
            # karena 'data' sudah terkirim. Tapi kita bisa log)
            
            # --- 💡 LOG PRINT BARU ---
            print(f"✅ [{i}] Data tersimpan (ID: {res['_id']}) | Latency: {latency_ms:.2f} ms | ES Ingest: {es_ingest_time_ms:.2f} ms")
            
            # Beri tahu Kafka bahwa pesan ini SUKSES diproses
            consumer.commit()

        except Exception as e:
            print(f"⚠️ Error saat memproses pesan ke-{i}: {e}")
            time.sleep(2)  # jeda sebelum lanjut
            
except KeyboardInterrupt:
    print("\n🛑 Dihentikan manual.")
finally:
    print("Menutup koneksi Kafka...")
    consumer.close()