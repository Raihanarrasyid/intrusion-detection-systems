package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"time"

	"github.com/confluentinc/confluent-kafka-go/v2/kafka"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
)

// ==========================================================
// KONFIGURASI (WAJIB DISESUAIKAN)
// ==========================================================
const KafkaServer = "kafka:29092"
const KafkaTopic = "network-flows"
const CAPTURE_DURATION = 10 * time.Second // Interval penangkapan
const CAPTURE_DEVICE = "eth0"
const CICFLOWMETER_JAR_PATH = "/app/CICFlowMeter.jar"
const CICFLOWMETER_LIB_PATH = "/usr/lib"
const PCAP_DIR = "/app/pcap_temp/"
const CSV_DIR = "/app/csv_temp/"
// ==========================================================

// listDevices: Helper untuk menampilkan semua interface jaringan
func listDevices() {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Interface jaringan yang ditemukan:")
	for _, device := range devices {
		fmt.Printf(" - Nama: %s\n", device.Name)
		fmt.Printf("   Deskripsi: %s\n", device.Description)
		for _, addr := range device.Addresses {
			fmt.Printf("   IP: %s\n", addr.IP)
		}
	}
}

// -------------------------------------------------------------------
// FUNGSI INTI PIPELINE
// -------------------------------------------------------------------

// sniffPackets: (Tidak ada perubahan)
func sniffPackets(device, pcapDir string, duration time.Duration) (string, int, error) {
	timestamp := time.Now().Format("20060102-150405")
	pcapFilename := fmt.Sprintf("capture_%s.pcap", timestamp)
	pcapFilepath := filepath.Join(pcapDir, pcapFilename)

	log.Printf("SNIFFER: Mulai menangkap paket di '%s' selama %s...", device, duration)
	handle, err := pcap.OpenLive(device, 1600, true, pcap.BlockForever)
	if err != nil {
		return "", 0, fmt.Errorf("error membuka device %s: %v", device, err)
	}
	defer handle.Close()

	f, err := os.Create(pcapFilepath)
	if err != nil {
		return "", 0, fmt.Errorf("error membuat file pcap: %v", err)
	}
	defer f.Close()

	pcapWriter := pcapgo.NewWriter(f)
	if err := pcapWriter.WriteFileHeader(1600, layers.LinkTypeEthernet); err != nil {
		return "", 0, fmt.Errorf("error menulis header pcap: %v", err)
	}

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	timeout := time.After(duration)

	packetCount := 0
	for {
		select {
		case packet := <-packetSource.Packets():
			if err := pcapWriter.WritePacket(packet.Metadata().CaptureInfo, packet.Data()); err != nil {
				log.Printf("Warning: Gagal menulis paket: %v", err)
			}
			packetCount++
		case <-timeout:
			log.Printf("SNIFFER: Selesai menangkap. Total %d paket ditangkap, disimpan ke %s", packetCount, pcapFilepath)
			return pcapFilepath, packetCount, nil
		}
	}
}

// convertToCSV: (Tidak ada perubahan)
func convertToCSV(pcapFilepath, csvOutDir string) (string, error) {
	log.Printf("WORKER: Menjalankan CICFlowMeter untuk %s...", filepath.Base(pcapFilepath))
	pcapInDir := filepath.ToSlash(filepath.Dir(pcapFilepath)) + "/"
	csvOutDir = filepath.ToSlash(csvOutDir) + "/"

	cmd := exec.Command("java",
		fmt.Sprintf("-Djava.library.path=%s", CICFLOWMETER_LIB_PATH),
		"-jar",
		CICFLOWMETER_JAR_PATH,
		pcapInDir,
		csvOutDir,
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		log.Printf("WORKER: CICFlowMeter GAGAL:\n--- Output ---\n%s\n--------------\nError: %v\n", string(output), err)
		return "", fmt.Errorf("gagal menjalankan CICFlowMeter: %v", err)
	}

	log.Printf("WORKER: CICFlowMeter Selesai.\n")
	pcapFilename := filepath.Base(pcapFilepath)
	baseCsvName := fmt.Sprintf("%s_ISCX.csv", pcapFilename)
	csvFilepath := filepath.Join(csvOutDir, baseCsvName)

	if _, err := os.Stat(csvFilepath); os.IsNotExist(err) {
		log.Printf("Output CICFlowMeter:\n%s\n", string(output))
		return "", fmt.Errorf("file CSV %s tidak ditemukan. Periksa nama output CICFlowMeter.", csvFilepath)
	}
	return csvFilepath, nil
}

// sendToKafka: (Tidak ada perubahan)
func sendToKafka(csvFilepath string, p *kafka.Producer) (int, error) {
	log.Printf("WORKER: Membuka file CSV: %s\n", csvFilepath)
	inputFile, err := os.Open(csvFilepath)
	if err != nil {
		return 0, fmt.Errorf("error membuka file csv %s: %v", csvFilepath, err)
	}
	defer inputFile.Close()

	reader := csv.NewReader(inputFile)
	header, err := reader.Read()
	if err != nil {
		if err == io.EOF {
			log.Println("WORKER: File CSV kosong.")
			return 0, nil
		}
		return 0, fmt.Errorf("error membaca header csv: %v", err)
	}
	reader.FieldsPerRecord = len(header)

	log.Printf("WORKER: Header CSV dibaca (%d kolom), memulai proses kirim ke Kafka...\n", len(header))
	lineCount := 1
	processedDataCount := 0
	for {
		record, err := reader.Read()
		if err == io.EOF {
			break
		}
		lineCount++
		if err != nil {
			log.Printf("WORKER Error parsing baris %d: %v. Baris dilewati.\n", lineCount, err)
			continue
		}
		if reflect.DeepEqual(record, header) {
			log.Printf("WORKER: Header duplikat ditemukan dan dilewati di baris %d\n", lineCount)
			continue
		}

		// 💡 MODIFIKASI DISINI: Panggil fungsi yang sudah diubah
		jsonData, err := createJsonFromRecord(record, header)
		if err != nil {
			log.Printf("WORKER Error mengubah baris %d ke JSON: %v. Baris dilewati.\n", lineCount, err)
			continue
		}

		topic := KafkaTopic
		p.Produce(&kafka.Message{
			TopicPartition: kafka.TopicPartition{Topic: &topic, Partition: kafka.PartitionAny},
			Value:          jsonData,
		}, nil)
		processedDataCount++
	}
	log.Printf("WORKER: Selesai memproses CSV. Total %d baris data bersih dikirim ke Kafka.\n", processedDataCount)
	return processedDataCount, nil
}

// 💡 FUNGSI INI DIMODIFIKASI
// createJsonFromRecord: Helper (MODIFIKASI: Tambah timestamp & ganti tipe map)
func createJsonFromRecord(record []string, header []string) ([]byte, error) {
	if len(record) != len(header) {
		return nil, fmt.Errorf("record length (%d) does not match header length (%d)", len(record), len(header))
	}
	// 💡 UBAH INI: dari string ke interface{}
	dataMap := make(map[string]interface{})
	for i, key := range header {
		dataMap[key] = record[i]
	}

	// 💡 TAMBAHKAN INI: Timestamp awal pipeline (dalam nanodetik)
	dataMap["pipeline_start_time_unix_nano"] = time.Now().UnixNano()

	return json.Marshal(dataMap)
}

// -------------------------------------------------------------------
// FUNGSI UTAMA / MAIN LOOP (REFACTOR)
// -------------------------------------------------------------------

// 💡 FUNGSI INI DIMODIFIKASI
// FUNGSI BARU: runFileProcessor
// Ini adalah "Pelayan" (worker) yang berjalan di Goroutine-nya sendiri.
func runFileProcessor(pcapJobs <-chan string, csvOutDir string, p *kafka.Producer) {
	log.Println("✅ WORKER: Siap menerima pekerjaan pemrosesan...")

	for pcapFilepath := range pcapJobs {

		// 💡 TAMBAHKAN INI: Timer untuk seluruh pekerjaan
		job_start_time := time.Now()

		log.Printf("WORKER: Menerima job -> %s", filepath.Base(pcapFilepath))
		var csvFilepath string
		var err error

		// 2. Convert to CSV
		// 💡 TAMBAHKAN INI: Timer untuk konversi CSV
		csv_start_time := time.Now()
		csvFilepath, err = convertToCSV(pcapFilepath, csvOutDir)
		csv_duration_ms := time.Since(csv_start_time).Milliseconds() // 💡

		if err != nil {
			log.Printf("WORKER Error (ConvertToCSV): %v. File: %s", err, pcapFilepath)
			os.Remove(pcapFilepath)
			continue
		}

		// 3. Process to Kafka
		// 💡 TAMBAHKAN INI: Timer untuk pengiriman Kafka
		kafka_start_time := time.Now()
		_, err = sendToKafka(csvFilepath, p)
		kafka_duration_ms := time.Since(kafka_start_time).Milliseconds() // 💡

		if err != nil {
			log.Printf("WORKER Error (SendToKafka): %v. File: %s", err, csvFilepath)
		}

		// 4. Bersih-bersih file yang sudah diproses
		log.Printf("WORKER: Selesai memproses, membersihkan file...")
		os.Remove(pcapFilepath)
		os.Remove(csvFilepath)
		p.Flush(2000)

		// 💡 TAMBAHKAN LOG STATISTIK INI
		job_duration_ms := time.Since(job_start_time).Milliseconds()
		log.Printf("📊 WORKER STATS: CSV Conversion=%d ms, Kafka Send=%d ms, Total Job=%d ms",
			csv_duration_ms,
			kafka_duration_ms,
			job_duration_ms)
	}
}

// main: (Tidak ada perubahan)
func main() {
	// listDevices()
	// return

	log.Println("PERHATIAN: Program ini perlu hak akses super-user (root/Administrator) untuk menangkap paket.")
	log.Printf("Menggunakan device: %s (Pastikan ini benar!)\n", CAPTURE_DEVICE)

	p, err := kafka.NewProducer(&kafka.ConfigMap{"bootstrap.servers": KafkaServer})
	if err != nil {
		log.Fatalf("Gagal membuat Kafka Producer: %v\n", err)
	}
	defer p.Close()
	log.Printf("Berhasil terhubung ke Kafka di %s\n", KafkaServer)

	go func() {
		for e := range p.Events() {
			switch ev := e.(type) {
			case *kafka.Message:
				if ev.TopicPartition.Error != nil {
					// log.Printf("Gagal kirim pesan: %v\n", ev.TopicPartition.Error)
				}
			}
		}
	}()

	os.MkdirAll(PCAP_DIR, os.ModePerm)
	os.MkdirAll(CSV_DIR, os.ModePerm)

	pcapJobs := make(chan string, 10)
	go runFileProcessor(pcapJobs, CSV_DIR, p)
	log.Println("Memulai siklus penangkapan (sniffing) tanpa henti...")

	for {
		log.Println("================ SIKLUS SNIFFING DIMULAI ================")

		pcapFilepath, packetCount, err := sniffPackets(CAPTURE_DEVICE, PCAP_DIR, CAPTURE_DURATION)

		if err != nil {
			log.Printf("Error saat menangkap paket: %v. Melewatkan siklus ini.", err)
			if pcapFilepath != "" {
				os.Remove(pcapFilepath)
			}
			time.Sleep(2 * time.Second)
			continue
		}

		if packetCount == 0 {
			log.Println("SNIFFER: 0 paket ditangkap. Tidak ada pekerjaan untuk worker.")
			log.Println("SNIFFER: Membersihkan file pcap kosong.")
			os.Remove(pcapFilepath)
			continue
		}

		log.Printf("SNIFFER: Menyerahkan %s (%d paket) ke worker...", filepath.Base(pcapFilepath), packetCount)
		pcapJobs <- pcapFilepath
	}
}