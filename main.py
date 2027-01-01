import ctypes
import os
import sys
import socket
import time 
from urllib.parse import urlparse
import ipaddress

COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 1900: "UPnP", 3306: "MySQL", 3389: "RDP",
    5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Proxy", 8443: "HTTPS-Alt"
}

class Scanmonitor(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("port", ctypes.c_uint16),
                ("is_open", ctypes.c_uint8),
                ("latency_ms", ctypes.c_uint32),
                ("banner", ctypes.c_char * 256)]
    
def get_dll(dll_name : str) -> str:
    base_dir = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base_dir, dll_name)
    
    
def main():
    dll_path = get_dll("scanner_ports.dll")
    if not os.path.exists(dll_path):
        print(f"Библиотека {dll_path} не найдена.")
        return
    
    lib = ctypes.CDLL(dll_path)
    lib.scan_range.argtypes = [
        ctypes.c_char_p,
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.POINTER(Scanmonitor),
        ctypes.c_int,
    ]
    lib.scan_range.restype = ctypes.c_int
    
    target_input = input("Введите IP-адрес или домен для сканирования: ").strip()
    if not target_input:
        print("Строка не может быть пустой")
        return

    try:
        if "://" in target_input:
            target = urlparse(target_input).hostname or ""
        else:
            target = target_input.split("/")[0].split(":")[0].strip()

        if not target:
            print(f"Не удалось извлечь домен или IP из '{target_input}'")
            return

        target_res = socket.gethostbyname(target)
    except socket.gaierror:
        print(f"IP-адрес или домен не найден для '{target}'")
        return
    except Exception:
        print(f"Некорректный формат адреса: '{target_input}'")
        return

    
    local_ip = ipaddress.ip_address(target_res).is_private
    
    try:    
        start_port = int(input("Введите начальный порт (1-65535): ").strip() or 1)
        end_port = int(input("Введите конечный порт (1-65535): ").strip() or 8080)
            
    except ValueError:
        print("Числа должны быть целыми!")
        return
        
    if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535):
        print("Неправильно задан диапозон проверки.")
        return
    
    if start_port > end_port:
        print("Начальный диапозон больше конечного")
        return
    
    threads = 550 if local_ip else 150
    timeout = 250 if local_ip else 750
    
    max_ports = (end_port - start_port) + 1
    results = (Scanmonitor * max_ports)()
    
    print(f"\n[*] Сканирую {target_res} ({target_res}) | Порты: {start_port}-{end_port} | Потоков: {threads}...")
    t0 = time.perf_counter()
    
    scanned_ports = lib.scan_range(
        target_res.encode('utf-8'),
        start_port,
        end_port,
        timeout,
        threads,
        results,
        max_ports
    )
    
    elapsed_time = time.perf_counter() - t0
    if scanned_ports < 0:
        print("Ошибка при сканировании портов.")
        return
    
    found_ports = sorted(results[:scanned_ports], key=lambda x: x.port)
    
    print(f"\n{'ПОРТ':<8} {'СТАТУС':<10} {'ПИНГ':<10} {'СЕРВИС / БАННЕР'}")
    print("-" * 65)
    
    for item in found_ports:
        banner_str = item.banner.decode('utf-8', errors='ignore').strip()
        service_guess = COMMON_SERVICES.get(item.port, "Неизвестно")
        info = f"{service_guess} | {banner_str}" if banner_str else service_guess
        print(f"{item.port:<8} {'OPEN':<10} {item.latency_ms} ms{'':<5} {info}")
    
    print("-" * 65)
    print(f"\n[*] Сканирование завершено за {elapsed_time:.2f} секунд. Найдено открытых портов: {scanned_ports}\n")
    
if __name__ == "__main__":
    main()
    exit = input("Нажмите Enter для выхода...")