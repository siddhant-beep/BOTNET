import threading

from flask import Flask, jsonify
from scapy.all import IP, sniff

from history import PacketHistory

app = Flask(__name__)
history = PacketHistory()


def process_packet(packet):
    if packet.haslayer(IP):
        history.record(packet[IP].src, packet[IP].dst)


@app.get("/api/packets")
def get_packets():
    return jsonify(history.snapshot())


if __name__ == "__main__":
    threading.Thread(
        target=sniff, kwargs={"prn": process_packet, "store": False}, daemon=True
    ).start()
    app.run(host="127.0.0.1", port=5000, debug=False)
