# Network traffic monitor

A local Flask prototype that shows recent IPv4 source and destination addresses. It does not classify traffic or identify infected devices.

## Local use

Install Flask and Scapy in a fresh Python environment. With permission to capture traffic on your own test network, run `python app.py` and open [the packet endpoint](http://127.0.0.1:5000/api/packets). Capture requires platform-specific packet capture support and permissions.

The API returns up to 500 recent address pairs in arrival order. Records live in memory and are discarded on restart. Keep the service local because the addresses may be sensitive.

Run `python -m unittest test_history` to check retention and ordering without network access or packet capture.
