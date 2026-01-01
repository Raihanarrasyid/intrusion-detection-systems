# =====================================================
# Tahap 1: Build aplikasi Go
# =====================================================
FROM golang:1.23-bullseye AS builder

# Instal dependensi build (libpcap-dev untuk CGO)
RUN apt-get update && apt-get install -y \
    libpcap-dev build-essential pkg-config && \ 
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy module files dan download dependencies
COPY go.mod go.sum ./ 
RUN go mod download

# Copy source code dan build
COPY main.go . 
RUN CGO_ENABLED=1 go build -o /app/producer . 

# =====================================================
# Tahap 2: Image runtime final
# =====================================================
FROM debian:bullseye-slim

# Install runtime dependencies: libpcap, Java, libstdc++6
RUN apt-get update && apt-get install -y \
    libpcap0.8 \ 
    libpcap0.8-dev \ 
    openjdk-11-jre-headless \
    libstdc++6 \ 
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy biner Go dari builder
COPY --from=builder /app/producer /app/producer

# Copy CICFlowMeter JAR
COPY CICFlowMeterV4-0.0.4-SNAPSHOT.jar /app/CICFlowMeter.jar

# Copy Linux libjnetpcap
COPY linux_libs/libjnetpcap.so /usr/lib/ 

# Set environment variable library path agar Java bisa load libjnetpcap.so
ENV LD_LIBRARY_PATH=/usr/lib 

# Buat folder temporary
RUN mkdir -p /app/pcap_temp /app/csv_temp 

# Jalankan Go producer sebagai default CMD
CMD ["/app/producer"]
