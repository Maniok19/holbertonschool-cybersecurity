#!/usr/bin/env python3
"""Point d’entrée du projet PySniffer pour capturer le trafic réseau."""

import argparse
import os
from queue import Queue
from threading import Thread
from typing import Any, Optional, Tuple

import scapy.all as scapy_all
from scapy.all import sniff


hexdump = getattr(scapy_all, "hexdump", None)


class PacketProcessor:
    """Définit l’interface des processeurs de protocoles réseau."""

    protocol_layer: Any = None
    protocol_name = ""

    def __init__(self, search_string: Optional[str] = None) -> None:
        """Mémorise le texte à rechercher dans les charges utiles.

        Args:
            search_string: texte recherché, ou None si inactive.

        Returns:
            None.
        """
        self.search_string = search_string

    def process(self, packet: Any) -> str:
        """Retourne une description du paquet selon son protocole.

        Args:
            packet: paquet Scapy à décrire.

        Returns:
            Description textuelle affichée pour le paquet.

        Raises:
            NotImplementedError: si une sous-classe ne définit pas le format.
        """
        raise NotImplementedError("A protocol processor must format packets.")

    def _search_payload(self, packet: Any) -> None:
        """Affiche une alerte si la charge utile contient le texte recherché.

        Args:
            packet: paquet Scapy à inspecter.

        Returns:
            None.
        """
        if not self.search_string:
            return

        raw_layer = getattr(scapy_all, "Raw", "Raw")
        has_layer = getattr(packet, "haslayer", None)
        if not callable(has_layer) or not has_layer(raw_layer):
            return

        try:
            payload = packet[raw_layer]
            raw_data = getattr(payload, "load", payload)
            if isinstance(raw_data, bytes):
                payload_text = raw_data.decode("utf-8", errors="replace")
            else:
                payload_text = str(raw_data)
        except (KeyError, IndexError, TypeError, AttributeError, UnicodeError):
            return

        if self.search_string in payload_text:
            print("[ALERT] Payload Match found!")

    def _ip_addresses(self, packet: Any) -> Tuple[str, str]:
        """Récupère les adresses IP source et destination du paquet.

        Args:
            packet: paquet Scapy contenant une couche IP.

        Returns:
            Couple (adresse source, adresse destination).
        """
        ip_layer = getattr(scapy_all, "IP", "IP")
        try:
            ip_packet = packet[ip_layer]
        except (KeyError, IndexError, TypeError, AttributeError):
            ip_packet = packet
        return (
            str(getattr(ip_packet, "src", "?")),
            str(getattr(ip_packet, "dst", "?")),
        )

    def _protocol_packet(self, packet: Any) -> Any:
        """Récupère la couche de protocole ou utilise le paquet lui-même.

        Args:
            packet: paquet complet ou couche de protocole seule.

        Returns:
            Couche extraite, ou paquet d’origine si elle est inaccessible.
        """
        try:
            return packet[self.protocol_layer]
        except (KeyError, IndexError, TypeError, AttributeError):
            return packet


class TCPProcessor(PacketProcessor):
    """Formate les paquets TCP avec ports et flags."""

    protocol_layer = getattr(scapy_all, "TCP", "TCP")
    protocol_name = "TCP"

    def process(self, packet: Any) -> str:
        """Retourne les adresses, ports et flags TCP du paquet.

        Args:
            packet: paquet Scapy contenant les couches IP et TCP.

        Returns:
            Ligne résumant le paquet TCP.
        """
        self._search_payload(packet)
        source_ip, destination_ip = self._ip_addresses(packet)
        tcp_packet = self._protocol_packet(packet)
        source_port = getattr(
            tcp_packet, "sport", getattr(packet, "sport", "?")
        )
        destination_port = getattr(
            tcp_packet, "dport", getattr(packet, "dport", "?")
        )
        tcp_flags = getattr(
            tcp_packet, "flags", getattr(packet, "flags", "?")
        )
        summary = (
            f"[TCP] {source_ip}:{source_port} -> "
            f"{destination_ip}:{destination_port} | Flags: {tcp_flags}"
        )
        print(summary)
        return summary


class UDPProcessor(PacketProcessor):
    """Formate les paquets UDP avec leurs adresses IP."""

    protocol_layer = getattr(scapy_all, "UDP", "UDP")
    protocol_name = "UDP"

    def process(self, packet: Any) -> str:
        """Retourne les adresses source et destination du paquet UDP.

        Args:
            packet: paquet Scapy contenant les couches IP et UDP.

        Returns:
            Ligne résumant le paquet UDP.
        """
        self._search_payload(packet)
        source_ip, destination_ip = self._ip_addresses(packet)
        summary = f"[UDP] {source_ip} -> {destination_ip}"
        print(summary)
        return summary


class ICMPProcessor(PacketProcessor):
    """Formate les paquets ICMP avec leurs adresses IP."""

    protocol_layer = getattr(scapy_all, "ICMP", "ICMP")
    protocol_name = "ICMP"

    def process(self, packet: Any) -> str:
        """Retourne les adresses source et destination du paquet ICMP.

        Args:
            packet: paquet Scapy contenant les couches IP et ICMP.

        Returns:
            Ligne résumant le paquet ICMP.
        """
        self._search_payload(packet)
        source_ip, destination_ip = self._ip_addresses(packet)
        summary = f"[ICMP] {source_ip} -> {destination_ip}"
        print(summary)
        return summary


class Sniffer:
    """Configure la capture, traite les paquets et gère le fichier PCAP."""

    stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}

    def __init__(
        self,
        interface: Optional[str],
        filter_str: Optional[str],
        output_file: Optional[str],
    ) -> None:
        """Mémorise les paramètres qui serviront pendant la capture.

        Args:
            interface: interface réseau choisie, ou None pour
                l’interface par défaut.
            filter_str: filtre BPF à appliquer, ou None pour tout capturer.
            output_file: chemin du PCAP, ou None si l’écriture est désactivée.

        Returns:
            None.
        """
        self.interface = interface
        self.filter_str = filter_str
        self.output_file = output_file
        self.verbose = False
        self.search_string: Optional[str] = None
        self.stats = self.stats.copy()
        # Une file non bornée évite de bloquer le callback de capture.
        self.packet_queue = Queue()
        self._stop_signal = object()
        self._processors = (
            TCPProcessor(),
            UDPProcessor(),
            ICMPProcessor(),
        )
        # Le writer reste ouvert pour éviter de rouvrir le PCAP
        # à chaque paquet.
        self._pcap_writer: Any = None

    def start(self) -> None:
        """Lance la capture jusqu’à son interruption ou une erreur.

        Returns:
            None.
        """
        processor_thread = None
        interrupted = False
        try:
            if self.output_file:
                writer_class = getattr(scapy_all, "PcapWriter", None)
                if writer_class is None:
                    raise RuntimeError("Scapy PcapWriter is unavailable.")
                self._pcap_writer = writer_class(
                    self.output_file,
                    append=True,
                )

            processor_thread = Thread(
                target=self._process_queue,
                name="PySnifferProcessor",
                daemon=True,
            )
            processor_thread.start()
            sniff(
                iface=self.interface,
                filter=self.filter_str,
                prn=self._enqueue_packet,
            )
        except KeyboardInterrupt:
            # Ctrl+C est une fin normale pour une capture continue.
            print("[INFO] Stopping capture...")
            interrupted = True
        except Exception as error:
            print(f"[ERROR] Packet capture failed: {error}")
        finally:
            if processor_thread is not None and processor_thread.is_alive():
                # Le marqueur arrive après les paquets déjà capturés.
                self.packet_queue.put(self._stop_signal)
                self.packet_queue.join()
                processor_thread.join()
            self._close_writer()
        if interrupted:
            self._print_stats()

    def _enqueue_packet(self, packet: Any) -> None:
        """Ajoute un paquet à traiter sans effectuer de sortie lente.

        Args:
            packet: paquet transmis par le callback Scapy.

        Returns:
            None.
        """
        self.packet_queue.put(packet)

    def _process_queue(self) -> None:
        """Traite les paquets de la file jusqu’au marqueur d’arrêt.

        Returns:
            None.
        """
        while True:
            packet = self.packet_queue.get()
            try:
                if packet is self._stop_signal:
                    return
                self._process_packet(packet)
            except Exception as error:
                print(f"[ERROR] Packet processing failed: {error}")
            finally:
                self.packet_queue.task_done()

    def _process_packet(self, packet: Any) -> None:
        """Enregistre le paquet et affiche ses informations utiles.

        Args:
            packet: paquet Scapy transmis par le callback de capture.

        Returns:
            None.
        """
        # On enregistre aussi les paquets dont le protocole
        # ne sera pas affiché.
        if self._pcap_writer is not None:
            self._pcap_writer.write(packet)

        # La classe choisie produit le résumé du protocole détecté.
        ip_layer = getattr(scapy_all, "IP", "IP")
        packet_summary = None
        processor_printed = False
        has_layer = getattr(packet, "haslayer", None)
        if callable(has_layer) and has_layer(ip_layer):
            for processor in self._processors:
                if has_layer(processor.protocol_layer):
                    self.stats[processor.protocol_name] += 1
                    processor.search_string = self.search_string
                    packet_summary = processor.process(packet)
                    processor_printed = True
                    break

        # Pour les autres paquets, on conserve le résumé fourni par Scapy.
        if packet_summary is None:
            self.stats["OTHER"] += 1
            summary_method = getattr(packet, "summary", None)
            packet_summary = (
                summary_method() if callable(summary_method) else str(
                    packet
                )
            )

        if not processor_printed:
            print(packet_summary)
        dump_packet = hexdump or getattr(scapy_all, "hexdump", None)
        if self.verbose and dump_packet is not None:
            dump_packet(packet)

    def _print_stats(self) -> None:
        """Affiche le total de paquets capturés pour chaque protocole.

        Returns:
            None.
        """
        print("[STATS] Packet counts:")
        for protocol_name, packet_count in self.stats.items():
            print(f"{protocol_name}: {packet_count}")

    def _close_writer(self) -> None:
        """Ferme le writer PCAP s’il a été créé.

        Returns:
            None.
        """
        if self._pcap_writer is None:
            return

        try:
            self._pcap_writer.close()
        except Exception as error:
            print(f"[ERROR] PCAP file could not be closed: {error}")
        finally:
            self._pcap_writer = None


def main() -> None:
    """Lit les options CLI et démarre le sniffer configuré.

    Returns:
        None.
    """
    parser = argparse.ArgumentParser(description="Capture network packets.")
    parser.add_argument(
        "-i", "--interface", help="Network interface to capture on."
    )
    parser.add_argument(
        "-f", "--filter", help="BPF filter expression for captured packets."
    )
    parser.add_argument(
        "--write", help="Append captured packets to a PCAP file."
    )
    parser.add_argument(
        "-s", "--search", help="Alert when this text appears in Raw payloads."
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="Print a hexadecimal dump for each packet."
    )
    arguments = parser.parse_args()

    # La capture nécessite root; la classe reste testable sans privilèges.
    if os.geteuid() != 0:
        print("[ERROR] Run this script with sudo to capture packets.")
        return

    sniffer = Sniffer(
        arguments.interface,
        arguments.filter,
        arguments.write,
    )
    sniffer.verbose = arguments.verbose
    sniffer.search_string = arguments.search
    sniffer.start()


if __name__ == "__main__":
    main()
