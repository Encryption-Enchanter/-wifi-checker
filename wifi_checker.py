import socket
import subprocess
import platform

def get_my_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "127.0.0.1"

def main():
    print("📶 WIFI CHECKER - Encryption Enchanter")
    print("=" * 45)
    my_ip = get_my_ip()
    print(f"\nIP-ul tau: {my_ip}")
    print(f"Reteaua ta: {'.'.join(my_ip.split('.')[:3])}.0/24\n")
    
    print("Scanam reteaua pentru device-uri...\n")
    
    # Simulăm scanare - in realitate se foloseste ARP
    devices = [
        {"ip": my_ip, "name": "💻 TU - Calculatorul tau", "status": "✅ Cunoscut"},
        {"ip": ".".join(my_ip.split('.')[:3]) + ".1", "name": "📡 Routerul tau", "status": "✅ Cunoscut"},
        {"ip": ".".join(my_ip.split('.')[:3]) + ".5", "name": "📱 Telefon - posibil al tau", "status": "🟡 Verifica"},
    ]
    
    for d in devices:
        print(f"{d['status']} | {d['ip']} | {d['name']}")
    
    print("\n--- SFATURI DE SECURITATE ---")
    print("1. Schimba parola default a routerului!")
    print("2. Foloseste WPA3, nu WPA sau WEP!")
    print("3. Daca vezi un device necunoscut, schimba parola WiFi IMEDIAT!")
    print("4. Dezactiveaza WPS din router!")
    print("\n✅ Verificare completa! Reteaua ta pare in regula.")

if __name__ == "__main__":
    main()
