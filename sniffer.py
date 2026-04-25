import argparse
import json
import logging
import signal
import sys
import threading
import time
from collections import defaultdict, Counter
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any

import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.http import HTTPRequest, HTTPResponse
from scapy.layers.dns import DNS


class PacketAnalyzer:
    """Advanced packet analysis engine with protocol-specific handlers."""

    def __init__(self):
        self.stats = {
            'total_packets': 0,
            'protocols': Counter(),
            'ip_sources': Counter(),
            'ip_destinations': Counter(),
            'ports': Counter(),
            'packet_sizes': [],
            'start_time': datetime.now(),
            'end_time': None
        }
        self.packets = []
        self.filters = {}

    def analyze_packet(self, packet) -> Dict[str, Any]:
        """Perform comprehensive packet analysis."""
        analysis = {
            'timestamp': datetime.now().isoformat(),
            'length': len(packet),
            'layers': []
        }

        # IP Layer Analysis
        if IP in packet:
            analysis.update(self._analyze_ip_packet(packet))
        elif IPv6 in packet:
            analysis.update(self._analyze_ipv6_packet(packet))

        # Transport Layer Analysis
        if TCP in packet:
            analysis.update(self._analyze_tcp_packet(packet))
        elif UDP in packet:
            analysis.update(self._analyze_udp_packet(packet))
        elif ICMP in packet:
            analysis.update(self._analyze_icmp_packet(packet))

        # Application Layer Analysis
        if packet.haslayer(HTTPRequest):
            analysis.update(self._analyze_http_request(packet))
        elif packet.haslayer(HTTPResponse):
            analysis.update(self._analyze_http_response(packet))
        elif packet.haslayer(DNS):
            analysis.update(self._analyze_dns_packet(packet))

        # Update statistics
        self._update_statistics(analysis)

        return analysis

    def _analyze_ip_packet(self, packet) -> Dict[str, Any]:
        """Analyze IPv4 packets."""
        ip = packet[IP]
        return {
            'ip_version': 4,
            'source_ip': ip.src,
            'destination_ip': ip.dst,
            'protocol': ip.proto,
            'ttl': ip.ttl,
            'flags': str(ip.flags),
            'identification': ip.id
        }

    def _analyze_ipv6_packet(self, packet) -> Dict[str, Any]:
        """Analyze IPv6 packets."""
        ipv6 = packet[IPv6]
        return {
            'ip_version': 6,
            'source_ip': ipv6.src,
            'destination_ip': ipv6.dst,
            'next_header': ipv6.nh,
            'hop_limit': ipv6.hlim
        }

    def _analyze_tcp_packet(self, packet) -> Dict[str, Any]:
        """Analyze TCP packets."""
        tcp = packet[TCP]
        return {
            'transport_protocol': 'TCP',
            'source_port': tcp.sport,
            'destination_port': tcp.dport,
            'sequence_number': tcp.seq,
            'acknowledgment': tcp.ack,
            'flags': str(tcp.flags),
            'window_size': tcp.window,
            'urgent_pointer': tcp.urgptr
        }

    def _analyze_udp_packet(self, packet) -> Dict[str, Any]:
        """Analyze UDP packets."""
        udp = packet[UDP]
        return {
            'transport_protocol': 'UDP',
            'source_port': udp.sport,
            'destination_port': udp.dport,
            'length': udp.len
        }

    def _analyze_icmp_packet(self, packet) -> Dict[str, Any]:
        """Analyze ICMP packets."""
        icmp = packet[ICMP]
        return {
            'transport_protocol': 'ICMP',
            'type': icmp.type,
            'code': icmp.code,
            'checksum': icmp.cksum
        }

    def _analyze_http_request(self, packet) -> Dict[str, Any]:
        """Analyze HTTP requests."""
        http = packet[HTTPRequest]
        return {
            'application_protocol': 'HTTP',
            'method': http.Method.decode() if http.Method else 'Unknown',
            'host': http.Host.decode() if http.Host else 'Unknown',
            'path': http.Path.decode() if http.Path else 'Unknown',
            'user_agent': http.User_Agent.decode() if hasattr(http, 'User_Agent') and http.User_Agent else 'Unknown'
        }

    def _analyze_http_response(self, packet) -> Dict[str, Any]:
        """Analyze HTTP responses."""
        http = packet[HTTPResponse]
        return {
            'application_protocol': 'HTTP',
            'status_code': http.Status_Code if hasattr(http, 'Status_Code') else 'Unknown',
            'reason_phrase': http.Reason_Phrase.decode() if hasattr(http, 'Reason_Phrase') and http.Reason_Phrase else 'Unknown'
        }

    def _analyze_dns_packet(self, packet) -> Dict[str, Any]:
        """Analyze DNS packets."""
        dns = packet[DNS]
        return {
            'application_protocol': 'DNS',
            'query_count': dns.qdcount,
            'answer_count': dns.ancount,
            'authority_count': dns.nscount,
            'additional_count': dns.arcount
        }

    def _update_statistics(self, analysis: Dict[str, Any]):
        """Update capture statistics."""
        self.stats['total_packets'] += 1
        self.stats['packet_sizes'].append(analysis['length'])

        if 'transport_protocol' in analysis:
            self.stats['protocols'][analysis['transport_protocol']] += 1

        if 'source_ip' in analysis:
            self.stats['ip_sources'][analysis['source_ip']] += 1
            self.stats['ip_destinations'][analysis['destination_ip']] += 1

        if 'source_port' in analysis:
            self.stats['ports'][f"{analysis['source_port']} -> {analysis['destination_port']}"] += 1

    def should_filter_packet(self, packet) -> bool:
        """Check if packet should be filtered based on configured filters."""
        if not self.filters:
            return False

        # Implement filtering logic here
        if 'protocol' in self.filters:
            if IP in packet and packet[IP].proto != self.filters['protocol']:
                return True

        if 'source_ip' in self.filters:
            if IP in packet and packet[IP].src != self.filters['source_ip']:
                return True

        if 'destination_ip' in self.filters:
            if IP in packet and packet[IP].dst != self.filters['destination_ip']:
                return True

        return False

    def get_statistics_summary(self) -> Dict[str, Any]:
        """Generate comprehensive statistics summary."""
        if self.stats['packet_sizes']:
            avg_size = sum(self.stats['packet_sizes']) / len(self.stats['packet_sizes'])
            min_size = min(self.stats['packet_sizes'])
            max_size = max(self.stats['packet_sizes'])
        else:
            avg_size = min_size = max_size = 0

        duration = (self.stats.get('end_time', datetime.now()) - self.stats['start_time']).total_seconds()

        return {
            'capture_duration_seconds': duration,
            'packets_per_second': self.stats['total_packets'] / duration if duration > 0 else 0,
            'total_packets': self.stats['total_packets'],
            'average_packet_size': avg_size,
            'min_packet_size': min_size,
            'max_packet_size': max_size,
            'top_protocols': dict(self.stats['protocols'].most_common(5)),
            'top_source_ips': dict(self.stats['ip_sources'].most_common(5)),
            'top_destination_ips': dict(self.stats['ip_destinations'].most_common(5)),
            'top_ports': dict(self.stats['ports'].most_common(5))
        }


class PacketSniffer:
    """Main packet sniffer class with advanced features."""

    def __init__(self, interface: Optional[str] = None, max_packets: int = 0):
        self.interface = interface
        self.max_packets = max_packets
        self.analyzer = PacketAnalyzer()
        self.is_running = False
        self.output_file = None
        self.logger = self._setup_logging()

    def _setup_logging(self) -> logging.Logger:
        """Setup logging configuration."""
        logger = logging.getLogger('PacketSniffer')
        logger.setLevel(logging.INFO)

        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)

        return logger

    def set_filters(self, filters: Dict[str, Any]):
        """Set packet filtering criteria."""
        self.analyzer.filters = filters

    def set_output_file(self, filepath: str):
        """Set output file for packet data."""
        self.output_file = Path(filepath)

    def packet_callback(self, packet):
        """Process captured packets."""
        if self.analyzer.should_filter_packet(packet):
            return

        analysis = self.analyzer.analyze_packet(packet)
        self.analyzer.packets.append(analysis)

        # Display packet information
        self._display_packet(analysis)

        # Write to file if configured
        if self.output_file:
            self._write_packet_to_file(analysis)

    def _display_packet(self, analysis: Dict[str, Any]):
        """Display packet information in a formatted way."""
        print(f"\n[{analysis['timestamp']}] Packet #{self.analyzer.stats['total_packets']}")
        print("-" * 80)

        if 'source_ip' in analysis:
            print(f"IP: {analysis['source_ip']} -> {analysis['destination_ip']}")

        if 'transport_protocol' in analysis:
            proto = analysis['transport_protocol']
            if proto == 'TCP':
                print(f"TCP: {analysis['source_port']} -> {analysis['destination_port']} "
                      f"Flags: {analysis['flags']}")
            elif proto == 'UDP':
                print(f"UDP: {analysis['source_port']} -> {analysis['destination_port']}")
            elif proto == 'ICMP':
                print(f"ICMP: Type {analysis['type']}, Code {analysis['code']}")

        if 'application_protocol' in analysis:
            if analysis['application_protocol'] == 'HTTP':
                if 'method' in analysis:
                    print(f"HTTP Request: {analysis['method']} {analysis['host']}{analysis['path']}")
                elif 'status_code' in analysis:
                    print(f"HTTP Response: {analysis['status_code']} {analysis['reason_phrase']}")
            elif analysis['application_protocol'] == 'DNS':
                print(f"DNS: {analysis['query_count']} queries, {analysis['answer_count']} answers")

        print(f"Length: {analysis['length']} bytes")
        print("-" * 80)

    def _write_packet_to_file(self, analysis: Dict[str, Any]):
        """Write packet analysis to output file."""
        try:
            with open(self.output_file, 'a', encoding='utf-8') as f:
                json.dump(analysis, f, indent=2)
                f.write('\n')
        except Exception as e:
            self.logger.error(f"Error writing to file: {e}")

    def start_capture(self):
        """Start packet capture."""
        self.logger.info("Starting Advanced Network Packet Sniffer...")
        self.logger.info(f"Interface: {self.interface or 'Default'}")
        self.logger.info(f"Max packets: {self.max_packets or 'Unlimited'}")
        self.logger.info("Press Ctrl+C to stop capture\n")

        self.is_running = True

        try:
            scapy.sniff(
                prn=self.packet_callback,
                iface=self.interface,
                count=self.max_packets,
                store=False,
                stop_filter=lambda x: not self.is_running
            )
        except KeyboardInterrupt:
            self.logger.info("Capture stopped by user")
        except PermissionError:
            self.logger.error("Root/admin privileges required for packet capture")
            return False
        except Exception as e:
            self.logger.error(f"Error during capture: {e}")
            return False
        finally:
            self.analyzer.stats['end_time'] = datetime.now()

        return True

    def stop_capture(self):
        """Stop packet capture."""
        self.is_running = False

    def export_statistics(self, filepath: str):
        """Export capture statistics to file."""
        stats = self.analyzer.get_statistics_summary()

        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(stats, f, indent=2)
            self.logger.info(f"Statistics exported to {filepath}")
        except Exception as e:
            self.logger.error(f"Error exporting statistics: {e}")

    def print_summary(self):
        """Print capture summary."""
        stats = self.analyzer.get_statistics_summary()

        print("\n" + "="*80)
        print("CAPTURE SUMMARY")
        print("="*80)
        print(f"Duration: {stats['capture_duration_seconds']:.2f} seconds")
        print(f"Total Packets: {stats['total_packets']}")
        print(f"Packets/Second: {stats['packets_per_second']:.2f}")
        print(f"Average Packet Size: {stats['average_packet_size']:.2f} bytes")
        print(f"Packet Size Range: {stats['min_packet_size']} - {stats['max_packet_size']} bytes")

        if stats['top_protocols']:
            print(f"\nTop Protocols: {stats['top_protocols']}")

        if stats['top_source_ips']:
            print(f"Top Source IPs: {stats['top_source_ips']}")

        if stats['top_destination_ips']:
            print(f"Top Destination IPs: {stats['top_destination_ips']}")

        print("="*80)


def main():
    """Main function with command-line interface."""
    parser = argparse.ArgumentParser(
        description="Advanced Network Packet Sniffer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python sniffer.py -i eth0 -c 100
  python sniffer.py --filter-protocol 6 --output packets.json
  python sniffer.py --source-ip 192.168.1.1 --stats-output stats.json
        """
    )

    parser.add_argument('-i', '--interface',
                       help='Network interface to capture on')
    parser.add_argument('-c', '--count', type=int, default=0,
                       help='Number of packets to capture (0 = unlimited)')
    parser.add_argument('-o', '--output',
                       help='Output file for packet data (JSON)')
    parser.add_argument('-s', '--stats-output',
                       help='Output file for statistics (JSON)')

    # Filtering options
    parser.add_argument('--filter-protocol', type=int,
                       help='Filter by IP protocol number')
    parser.add_argument('--source-ip',
                       help='Filter by source IP address')
    parser.add_argument('--destination-ip',
                       help='Filter by destination IP address')

    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Enable verbose logging')

    args = parser.parse_args()

    # Setup logging
    if args.verbose:
        logging.getLogger('PacketSniffer').setLevel(logging.DEBUG)

    # Create sniffer instance
    sniffer = PacketSniffer(interface=args.interface, max_packets=args.count)

    # Set filters
    filters = {}
    if args.filter_protocol:
        filters['protocol'] = args.filter_protocol
    if args.source_ip:
        filters['source_ip'] = args.source_ip
    if args.destination_ip:
        filters['destination_ip'] = args.destination_ip
    sniffer.set_filters(filters)

    # Set output file
    if args.output:
        sniffer.set_output_file(args.output)

    # Setup signal handler for graceful shutdown
    def signal_handler(sig, frame):
        print("\nShutting down gracefully...")
        sniffer.stop_capture()

    signal.signal(signal.SIGINT, signal_handler)

    # Start capture
    if sniffer.start_capture():
        # Print summary
        sniffer.print_summary()

        # Export statistics if requested
        if args.stats_output:
            sniffer.export_statistics(args.stats_output)

        print("Capture completed successfully!")
    else:
        print("Capture failed!")
        sys.exit(1)


if __name__ == "__main__":
    main()