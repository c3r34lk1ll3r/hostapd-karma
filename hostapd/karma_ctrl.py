#!/usr/bin/env python3
"""
karma_ctrl.py - Hostapd Karma Control & Monitoring Client

Connects to hostapd's control interface to monitor karma events
and send commands in real-time.

Usage:
    ./karma_ctrl.py [ctrl_iface_path]

    ctrl_iface_path: Path to hostapd control interface socket
                     (default: /var/run/hostapd/wlan0)

Interactive commands:
    status   - Show karma status
    clients  - List connected clients
    stop     - Graceful shutdown of hostapd
    quit     - Exit this client
"""

import atexit
import os
import select
import socket
import sys
import tempfile
import time


class HostapdCtrl:
	"""Control interface client for hostapd (SOCK_DGRAM protocol)."""

	def __init__(self, ctrl_path):
		self.ctrl_path = ctrl_path
		self.local_path = os.path.join(
			tempfile.gettempdir(),
			"karma_ctrl_%d_%d" % (os.getpid(), int(time.time()))
		)
		self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
		self.sock.bind(self.local_path)
		atexit.register(self.cleanup)
		self.sock.connect(self.ctrl_path)

	def cleanup(self):
		try:
			self.sock.close()
		except Exception:
			pass
		try:
			os.unlink(self.local_path)
		except Exception:
			pass

	def request(self, cmd, timeout=5):
		"""Send a command and wait for a response."""
		self.sock.send(cmd.encode())
		self.sock.settimeout(timeout)
		try:
			resp = self.sock.recv(8192)
			return resp.decode(errors="replace")
		except socket.timeout:
			return None
		finally:
			self.sock.settimeout(None)

	def attach(self):
		"""Register as event monitor."""
		resp = self.request("ATTACH")
		return resp and resp.strip() == "OK"

	def detach(self):
		"""Unregister as event monitor."""
		resp = self.request("DETACH")
		return resp and resp.strip() == "OK"

	def fileno(self):
		return self.sock.fileno()


# ANSI color codes
C_RESET = "\033[0m"
C_RED = "\033[91m"
C_GREEN = "\033[92m"
C_YELLOW = "\033[93m"
C_CYAN = "\033[96m"
C_MAGENTA = "\033[95m"
C_BOLD = "\033[1m"
C_DIM = "\033[2m"


def format_event(line):
	"""Parse and colorize a hostapd event line."""
	# Strip priority prefix like <3>
	if line.startswith("<"):
		idx = line.find(">")
		if idx > 0:
			line = line[idx + 1:]

	ts = time.strftime("%H:%M:%S")

	if line.startswith("KARMA-PROBE-RESP "):
		fields = parse_fields(line[len("KARMA-PROBE-RESP "):])
		ssid = fields.get("spoofed_ssid", fields.get("ssid", "?"))
		return (
			"%s[%s]%s %s[PROBE-RESP]%s %s -> spoofed '%s%s%s' "
			"(signal %s)" % (
				C_DIM, ts, C_RESET,
				C_CYAN, C_RESET,
				fields.get("sa", "?"),
				C_BOLD, ssid, C_RESET,
				fields.get("signal", "?")
			)
		)

	if line.startswith("KARMA-AUTH "):
		fields = parse_fields(line[len("KARMA-AUTH "):])
		return (
			"%s[%s]%s %s[AUTH]%s %s auth_alg=%s" % (
				C_DIM, ts, C_RESET,
				C_YELLOW, C_RESET,
				fields.get("sa", "?"),
				fields.get("auth_alg", "?")
			)
		)

	if line.startswith("KARMA-ASSOC "):
		fields = parse_fields(line[len("KARMA-ASSOC "):])
		ssid = fields.get("ssid", "")
		aid = fields.get("aid", "")
		detail = "ssid='%s'" % ssid if ssid else "aid=%s" % aid
		return (
			"%s[%s]%s %s[ASSOC]%s %s %s" % (
				C_DIM, ts, C_RESET,
				C_GREEN, C_RESET,
				fields.get("sa", "?"),
				detail
			)
		)

	if line.startswith("KARMA-EAP-IDENTITY "):
		fields = parse_fields(line[len("KARMA-EAP-IDENTITY "):])
		return (
			"%s[%s]%s %s[EAP-ID]%s %s identity='%s%s%s'" % (
				C_DIM, ts, C_RESET,
				C_MAGENTA, C_RESET,
				fields.get("sa", "?"),
				C_BOLD, fields.get("identity", "?"), C_RESET
			)
		)

	if line.startswith("KARMA-EAP-CRED "):
		fields = parse_fields(line[len("KARMA-EAP-CRED "):])
		sa = fields.get("sa", "?")
		# Check for hashcat format (MSCHAPV2 credential with challenge/response)
		rest = line[len("KARMA-EAP-CRED "):]
		if "hashcat=" in rest:
			hashcat_part = rest[rest.find("hashcat=") + len("hashcat="):]
			hashcat_val = hashcat_part.split(" ")[0]
			return (
				"%s[%s]%s %s[EAP-CRED]%s %s %s%s%s" % (
					C_DIM, ts, C_RESET,
					C_RED, C_RESET,
					sa,
					C_BOLD, hashcat_val, C_RESET
				)
			)
		method = fields.get("method", fields.get("source", ""))
		pwd = fields.get("password", "")
		if pwd:
			return (
				"%s[%s]%s %s[EAP-CRED]%s %s method=%s "
				"password='%s%s%s'" % (
					C_DIM, ts, C_RESET,
					C_RED, C_RESET,
					sa, method,
					C_BOLD, pwd, C_RESET
				)
			)
		return (
			"%s[%s]%s %s[EAP-CRED]%s %s %s" % (
				C_DIM, ts, C_RESET,
				C_RED, C_RESET,
				sa, rest
			)
		)

	if line.startswith("AP-STA-CONNECTED "):
		mac = line[len("AP-STA-CONNECTED "):].split()[0]
		return (
			"%s[%s]%s %s[CONNECTED]%s %s" % (
				C_DIM, ts, C_RESET,
				C_GREEN, C_RESET,
				mac
			)
		)

	if line.startswith("AP-STA-DISCONNECTED "):
		mac = line[len("AP-STA-DISCONNECTED "):].split()[0]
		return (
			"%s[%s]%s %s[DISCONNECTED]%s %s" % (
				C_DIM, ts, C_RESET,
				C_RED, C_RESET,
				mac
			)
		)

	if line.startswith("RX-PROBE-REQUEST "):
		fields = parse_fields(line[len("RX-PROBE-REQUEST "):])
		return (
			"%s[%s]%s %s[PROBE-REQ]%s %s signal=%s" % (
				C_DIM, ts, C_RESET,
				C_DIM, C_RESET,
				fields.get("sa", "?"),
				fields.get("signal", "?")
			)
		)

	# Fallback: print as-is
	return "%s[%s]%s %s" % (C_DIM, ts, C_RESET, line)


def parse_fields(s):
	"""Parse 'key=value key2=value2' into a dict.
	Handles values without quotes that may contain spaces in some cases."""
	fields = {}
	parts = s.split()
	for part in parts:
		if "=" in part:
			k, v = part.split("=", 1)
			fields[k] = v
	return fields


def cmd_status(ctrl):
	resp = ctrl.request("KARMA_STATUS")
	if resp is None:
		print("  No response from hostapd")
		return
	if resp.strip() == "FAIL":
		# Fallback to basic STATUS if KARMA_STATUS not available
		resp = ctrl.request("STATUS")
		if resp is None:
			print("  No response from hostapd")
			return
	print()
	for line in resp.strip().splitlines():
		if "=" in line:
			k, v = line.split("=", 1)
			print("  %-25s %s" % (k + ":", v))
		else:
			print("  %s" % line)
	print()


def cmd_clients(ctrl):
	"""Iterate STA list via STA-FIRST / STA-NEXT."""
	resp = ctrl.request("STA-FIRST")
	if resp is None or resp.strip() in ("", "FAIL"):
		print("  No connected clients")
		return

	print()
	count = 0
	while resp and resp.strip() and resp.strip() != "FAIL":
		lines = resp.strip().splitlines()
		if not lines:
			break
		mac = lines[0].strip()
		if not mac or len(mac) < 17:
			break
		count += 1
		fields = {}
		for line in lines[1:]:
			if "=" in line:
				k, v = line.split("=", 1)
				fields[k] = v

		flags = fields.get("flags", "")
		aid = fields.get("aid", "?")
		print("  %s[%d]%s %s%s%s  aid=%s  flags=%s" % (
			C_BOLD, count, C_RESET,
			C_CYAN, mac, C_RESET,
			aid, flags
		))

		# Additional details if available
		rates = fields.get("supported_rates", "")
		if rates:
			print("       rates: %s" % rates)
		idle = fields.get("idle_msec", "")
		if idle:
			print("       idle: %s ms" % idle)

		resp = ctrl.request("STA-NEXT %s" % mac)

	print("\n  Total: %d client(s)\n" % count)


def cmd_stop(ctrl):
	print("\n  Sending TERMINATE to hostapd...")
	resp = ctrl.request("TERMINATE")
	if resp and resp.strip() == "OK":
		print("  Hostapd is shutting down gracefully.")
	else:
		print("  Response: %s" % (resp.strip() if resp else "no response"))
	print()


def print_banner():
	print("""
%s============================================
  Karma Control - Hostapd Monitor
============================================%s

Commands: %sstatus%s | %sclients%s | %sstop%s | %squit%s
""" % (
		C_BOLD, C_RESET,
		C_CYAN, C_RESET,
		C_CYAN, C_RESET,
		C_RED, C_RESET,
		C_DIM, C_RESET
	))


def main():
	if len(sys.argv) > 1:
		ctrl_path = sys.argv[1]
	else:
		ctrl_path = "/var/run/hostapd/wlan0"

	if not os.path.exists(ctrl_path):
		print("Error: Control interface not found: %s" % ctrl_path)
		print("Usage: %s [ctrl_iface_path]" % sys.argv[0])
		sys.exit(1)

	try:
		ctrl = HostapdCtrl(ctrl_path)
	except Exception as e:
		print("Error connecting to hostapd: %s" % e)
		sys.exit(1)

	# Verify connection
	resp = ctrl.request("PING")
	if resp is None or resp.strip() != "PONG":
		print("Error: hostapd not responding (got: %s)" % resp)
		sys.exit(1)

	# Subscribe to events
	if not ctrl.attach():
		print("Error: Failed to attach to event monitor")
		sys.exit(1)

	print_banner()
	print("  Connected to %s" % ctrl_path)
	print("  Listening for events... (type a command or Ctrl+C to quit)\n")

	try:
		while True:
			# Wait for either socket data or stdin input
			readable, _, _ = select.select(
				[ctrl.fileno(), sys.stdin.fileno()], [], [], 1.0
			)

			for fd in readable:
				if fd == ctrl.fileno():
					# Event from hostapd
					try:
						data = ctrl.sock.recv(8192)
						line = data.decode(errors="replace").strip()
						if line:
							print(format_event(line))
					except Exception:
						pass

				elif fd == sys.stdin.fileno():
					# User command
					cmd = sys.stdin.readline().strip().lower()
					if not cmd:
						continue
					if cmd == "quit" or cmd == "exit" or cmd == "q":
						raise KeyboardInterrupt
					elif cmd == "status":
						cmd_status(ctrl)
					elif cmd == "clients":
						cmd_clients(ctrl)
					elif cmd == "stop":
						cmd_stop(ctrl)
						return
					elif cmd == "help":
						print("\n  Commands: status | "
						      "clients | stop | quit\n")
					else:
						# Send raw command
						resp = ctrl.request(cmd)
						if resp:
							print(resp.strip())

	except KeyboardInterrupt:
		print("\n\n  Detaching...")
	finally:
		ctrl.detach()
		ctrl.cleanup()
		print("  Bye.\n")


if __name__ == "__main__":
	main()
