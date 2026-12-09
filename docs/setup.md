# Setup Guide

## Environment
- Windows 11 + WSL2 (Ubuntu) + Docker Desktop
- Container: ubuntu:26.04 | Zeek 9.0.2 | Python 3.14.4

## 1. Create container (from WSL)
~~~
docker run -it --name zeek-ubuntu -v ~/zeek-nids:/project ubuntu:26.04 bash
~~~

## 2. Install tools (inside container)
~~~
apt update
DEBIAN_FRONTEND=noninteractive apt install -y python3 python3-venv python3-pip iputils-ping curl gnupg
~~~

## 3. Install Zeek from official OBS repo (inside container)
Zeek is not in Ubuntu 26.04 default repos.
~~~
echo 'deb https://download.opensuse.org/repositories/security:/zeek/xUbuntu_26.04/ /' > /etc/apt/sources.list.d/security_zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:/zeek/xUbuntu_26.04/Release.key | gpg --dearmor > /etc/apt/trusted.gpg.d/security_zeek.gpg
apt update
DEBIAN_FRONTEND=noninteractive apt install -y zeek
echo 'export PATH=/opt/zeek/bin:$PATH' >> ~/.bashrc
~~~

## 4. Start / enter container later
~~~
docker start zeek-ubuntu
docker exec -it zeek-ubuntu bash
~~~

## 5. Live capture
~~~
cd /project/logs
zeek -C -i eth0 LogAscii::use_json=T
~~~

## 6. OT traffic analysis (Modbus, DNP3) using sample pcaps
Sample pcaps from CISA ICSNPP project.
~~~
cd /tmp
git clone --depth 1 https://github.com/cisagov/icsnpp-modbus.git
git clone --depth 1 https://github.com/cisagov/icsnpp-dnp3.git
cp /tmp/icsnpp-modbus/testing/traces/modbus_example.pcap /project/pcaps/
cp /tmp/icsnpp-dnp3/testing/traces/dnp3_example.pcap /project/pcaps/

mkdir -p /project/logs/modbus /project/logs/dnp3
cd /project/logs/modbus && zeek -C -r /project/pcaps/modbus_example.pcap LogAscii::use_json=T
cd /project/logs/dnp3 && zeek -C -r /project/pcaps/dnp3_example.pcap LogAscii::use_json=T
~~~
Output: modbus.log (port 502), dnp3.log (port 20000)

## 7. Python venv + ChromaDB (inside container)
~~~
cd /project
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
~~~

## 8. Parse Zeek logs and store in ChromaDB
~~~
python parser/zeek_parser.py     # conn.log -> logs/conn_parsed.json (ids, documents, metadatas)
python parser/store_chroma.py    # store in ChromaDB + test search
~~~
Embedding model: all-MiniLM-L6-v2 (ChromaDB default)

## 9. Run full pipeline (inside container, venv active)
~~~
cd /project
python run_pipeline.py
~~~
Pipeline order:
1. Parse conn.log -> ChromaDB `zeek_logs`
2. Port scan detection (T1046) on every conn.log -> ChromaDB `alerts`
3. CVE detection (Log4Shell, Shellshock) on every http.log -> ChromaDB `alerts`

Alerts are stored after every detection run, so ChromaDB keeps full alert history (no duplicates via upsert).
