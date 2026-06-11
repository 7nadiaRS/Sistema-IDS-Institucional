#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# 1 - ENCABEZADO E IMPORTACIÓN DE DEPENDENCIAS
"""SISTEMA IDS INSTITUCIONAL
Desarrollado para entornos Linux (Kali Linux / Debian)."""

import os
import sys
import signal
import datetime
import smtplib
import subprocess
import getpass
import time
import urllib.request
from email.mime.text import MIMEText
from dotenv import load_dotenv
from scapy.all import sniff, IP, Ether, DNS, DNSQR, TCP, UDP

# 2 - INICIALIZACIÓN DEL ENTORNO Y CONTROL DE ACCESO (AAA)
# Carga de configuración segura
load_dotenv()

SMTP_SERVER = os.getenv("SMTP_SERVER")
SMTP_PORT = int(os.getenv("SMTP_PORT", 587))
SMTP_USER = os.getenv("SMTP_USER")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD")

CONFIG_AAA = {
    "admin_email": os.getenv("ADMIN_EMAIL", "admin@institucional.local"),
    "admin_password": os.getenv("ADMIN_PASSWORD", "admin123")
}

# Colores ANSI
CLEAR_SCREEN = "\033[2J\033[H"
RESET = "\033[0m"
BOLD = "\033[1m"
GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
BG_BLUE = "\033[44m"
WHITE = "\033[37m"

# 3 - ALMACENAMIENTO DE FIRMAS Y REPOSITORIOS LOCALES
LISTA_BLANCA = {
    "127.0.0.1": "00:00:00:00:00:00",  # Tráfico de bucle local obligado
    "10.12.45.105": "52:54:00:fa:19:bc", # Ejemplo: Servidor de Laboratorio UAA
    #"192.168.1.254": "aa:bb:cc:dd:ee:ff" # Router de respaldo en casa para pruebas previas
    #"192.168.18.67": "00:11:22:33:44:55", 
    #"192.168.1.5": "aa:bb:cc:dd:ee:ff"
}

LISTA_NEGRA_IPS = {
    "103.145.12.34": "FeodoTracker: Servidor de Control y Comando (C2) de la Botnet QuakBot",
    "185.224.128.89": "ThreatFox: IP de Exfiltración de Datos vinculada al Ransomware LockBit",
    "45.227.254.12": "Riesgo Alto: Servidor C2 Activo distribuyendo troyanos bancarios (Grandoreiro)",
    "194.180.174.70": "MalwareTraffic: Nodo de infraestructura utilizado para campañas de phishing de Emotet",
    "178.128.240.15": "ThreatFox: IP de Comando y Control asociada con el InfoStealer Lumma"
}

alertas_registradas = set()
conteo_paquetes = 0
conteo_alertas = 0
lista_eventos_reporte = []

# 4 - ALIMENTACIÓN DINÁMICA DE LA LISTA NEGRA DESDE FUENTES DE INTELIGENCIA DE AMENAZAS
def actualizar_lista_negra_feodo():
    url_feodo = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
    print(f"{BOLD}{CYAN}[🔄 INTELIGENCIA DE RED]{RESET} Descargando indicadores de compromiso (IoCs) desde Feodo Tracker...")
    try:
        req = urllib.request.Request(url_feodo, headers={'User-Agent': 'Mozilla/5.0 (IDS Institucional)'})
        with urllib.request.urlopen(req, timeout=8) as respuesta:
            contenido = respuesta.read().decode('utf-8')
            
        contador_feodo = 0
        for linea in contenido.splitlines():
            linea = linea.strip()
            if not linea or linea.startswith("#"):
                continue
            ip_maliciosa = linea
            if ip_maliciosa not in LISTA_NEGRA_IPS:
                LISTA_NEGRA_IPS[ip_maliciosa] = "FeodoTracker: Servidor Activo de Comando y Control (C2) Botnet"
                contador_feodo += 1
        print(f"{GREEN}{BOLD}[✓] ¡Éxito! Se han importado {contador_feodo} IPs maliciosas globales en tiempo real.{RESET}")
        time.sleep(1)
    except Exception as e:
        print(f"{YELLOW}[⚠️ ADVERTENCIA] No se pudo conectar a Feodo Tracker ({e}). Usando base de datos interna.{RESET}")
        time.sleep(1.5)

def dibujar_interfaz_base():
    print(CLEAR_SCREEN, end="")
    print(f"{BG_BLUE}{WHITE}{BOLD}" + "="*80 + f"{RESET}")
    print(f"{BG_BLUE}{WHITE}{BOLD}          SISTEMA DE DETECCIÓN DE INTRUSOS (IDS) - CONSOLA DE MONITOREO          {RESET}")
    print(f"{BG_BLUE}{WHITE}{BOLD}" + "="*80 + f"{RESET}\n")
    print(f"{BOLD}{CYAN}[⚙️ CONFIGURACIÓN DEL SISTEMA]{RESET}")
    print(f" ├─ Reporte Rápido: Presiona {BOLD}{CYAN}[Ctrl + Z]{RESET} para generar Reporte Ejecutivo en cualquier momento")
    print(f" └─ Finalizar:      Presiona {BOLD}{RED}[Ctrl + C]{RESET} para detener el monitoreo y volver al menú")
    print(f" {CYAN}" + "─"*78 + f"{RESET}\n")
    print(f"{BOLD}{GREEN}[📊 MONITOREO DE TRÁFICO EN TIEMPO REAL]{RESET}")
    print(f" {BOLD}{WHITE}{'TIPO':<12} | {'HORA':<10} | {'ORIGEN / IP':<16} | {'DETALLE / DESTINO':<34}{RESET}")
    print(f" " + "─"*78)

def mostrar_resumen_estadistico_final():
    print(f"\n\n{BOLD}{BG_BLUE}{WHITE}" + "="*80 + f"{RESET}")
    print(f"{BOLD}{BG_BLUE}{WHITE}              📊 RESUMEN ESTADÍSTICO DE OPERACIÓN DEL SISTEMA IDS                {RESET}")
    print(f"{BOLD}{BG_BLUE}{WHITE}" + "="*80 + f"{RESET}")
    print(f"  Hora de Cierre:       {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Métricas de Red:")
    print(f"    ├─ Total de Paquetes Inspeccionados:   {BOLD}{CYAN}{conteo_paquetes}{RESET}")
    print(f"    ├─ Alertas Críticas Disparadas:        {BOLD}{RED}{conteo_alertas}{RESET}")
    print(f"    └─ Reportes Parciales Guardados:       {BOLD}{GREEN}{len([x for x in os.listdir('.') if x.startswith('REPORTE_')])}{RESET}")
    print(f"{BG_BLUE}" + " "*80 + f"{RESET}")
    print(f"{BOLD}{GREEN}[+] Monitoreo finalizado correctamente.{RESET}\n")

# 5 - MÓDULO FORENSE AUTOMATIZADO
def obtener_datos_abuso_whois(ip_peligrosa):
    try:
        resultado = subprocess.run(["whois", ip_peligrosa], capture_output=True, text=True, timeout=5)
        if resultado.returncode != 0:
            return "No se pudo realizar la consulta Whois en el sistema."
        lineas_interes = []
        for linea in resultado.stdout.splitlines():
            linea_lower = linea.lower()
            if "abuse" in linea_lower or "comment" in linea_lower or "org-name" in linea_lower or "descr" in linea_lower:
                if linea.strip() and len(lineas_interes) < 8:
                    lineas_interes.append(linea.strip())
        if lineas_interes:
            return "\n".join(lineas_interes)
        return "Consulta Whois completada. Datos específicos de abuso no formateados en la respuesta estándar."
    except Exception as e:
        return f"Error en la automatización forense Whois: {str(e)}"

# 6 - INTERFAZ DE REPORTES EJECUTIVOS Y GESTIÓN DE ALERTAS EN TIEMPO REAL
def generar_reporte_ejecutivo(signum, frame):
    nombre_archivo = f"REPORTE_EJECUTIVO_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    with open(nombre_archivo, "w", encoding="utf-8") as f:
        f.write("====================================================================\n")
        f.write("          REPORTE EJECUTIVO DE SEGURIDAD - IDS INSTITUCIONAL        \n")
        f.write("====================================================================\n")
        f.write(f"Fecha de Generación: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Administrador a Cargo: {CONFIG_AAA['admin_email']}\n")
        f.write(f"Total de Paquetes Analizados: {conteo_paquetes}\n")
        f.write(f"Total de Incidentes Detectados: {conteo_alertas}\n")
        f.write("--------------------------------------------------------------------\n\n")
        f.write("[#] BITÁCORA DE EVENTOS PRINCIPALES RECOLECTADOS:\n")
        if not lista_eventos_reporte:
            f.write("No se registraron anomalías ni tráfico web crítico en este periodo.\n")
        else:
            for evento in lista_eventos_reporte:
                f.write(f" - {evento}\n")
        f.write("\n====================================================================\n")
    print(f"\n{BOLD}{GREEN}[💾 REPORTE GENERADO CON ÉXITO: {nombre_archivo}]{RESET}\n")

def enviar_alerta_correo(asunto, contenido):
    if not CONFIG_AAA["admin_email"] or not SMTP_USER: return
    try:
        msg = MIMEText(contenido, 'plain', 'utf-8')
        msg['Subject'] = asunto
        msg['From'] = SMTP_USER
        msg['To'] = CONFIG_AAA["admin_email"]
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.sendmail(SMTP_USER, [CONFIG_AAA["admin_email"]], msg.as_string())
    except Exception: pass

signal.signal(signal.SIGTSTP, generar_reporte_ejecutivo)

# 7 - MOTOR ANALIZADOR E INTERCEPTOR DE TRÁFICO (SNIFFER)
def analizar_paquete_red(paquete):
    global conteo_paquetes, conteo_alertas
    if not paquete.haslayer(IP): return

    conteo_paquetes += 1
    ip_origen = paquete[IP].src
    ip_destino = paquete[IP].dst
    mac_origen = paquete[Ether].src if paquete.haslayer(Ether) else "00:00:00:00:00:00"
    timestamp = datetime.datetime.now().strftime('%H:%M:%S')

    # --- MÓDULO I: LISTAS BLANCAS ---
    if ip_origen.startswith("192.168.1.") or ip_origen.startswith("192.168.18."):
        if ip_origen in LISTA_BLANCA and LISTA_BLANCA[ip_origen].lower() != mac_origen.lower():
            llave_alerta = f"ALERTA_BLANCA_{ip_origen}_{mac_origen}"
            if llave_alerta not in alertas_registradas:
                conteo_alertas += 1
                evt = f"[INTRUSO] IP: {ip_origen} usando MAC no autorizada: {mac_origen}"
                lista_eventos_reporte.append(f"[{timestamp}] {evt}")
                print(f" {YELLOW}[⚠️ INTRUSO]{RESET} | {timestamp} | {ip_origen:<16} | MAC Inválida: {mac_origen}")
                enviar_alerta_correo("⚠️ [IDS ALERTA] Intruso MAC", evt)
                alertas_registradas.add(llave_alerta)

    # --- MÓDULO II: REGISTRO DE TRÁFICO TOTAL ---
    if paquete.haslayer(DNS) and paquete[DNS].qr == 0:
        try:
            sitio_visitado = paquete[DNSQR].qname.decode('utf-8').strip('.')
            print(f" {GREEN}[🌐 DNS]{RESET}      | {timestamp} | {ip_origen:<16} | Consulta DNS: {sitio_visitado[:30]}")
            lista_eventos_reporte.append(f"[{timestamp}] [DNS] IP {ip_origen} consultó {sitio_visitado}")
            with open("bitacora_sitios.txt", "a") as archivo_bitacora:
                archivo_bitacora.write(f"[{datetime.datetime.now()}] IP: {ip_origen} -> DNS: {sitio_visitado}\n")
        except Exception: pass
    elif paquete.haslayer(TCP):
        puerto_destino = paquete[TCP].dport
        tipo_trafico = "HTTP" if puerto_destino == 80 or puerto_destino == 443 else "TCP"
        print(f" {GREEN}[📊 {tipo_trafico:<4}]{RESET}     | {timestamp} | {ip_origen:<16} | Destino IP: {ip_destino} Puerto: {puerto_destino}")
        lista_eventos_reporte.append(f"[{timestamp}] [{tipo_trafico}] IP {ip_origen} -> {ip_destino}:{puerto_destino}")
    elif paquete.haslayer(UDP):
        puerto_destino = paquete[UDP].dport
        print(f" {GREEN}[📊 UDP]{RESET}      | {timestamp} | {ip_origen:<16} | Destino IP: {ip_destino} Puerto: {puerto_destino}")
        lista_eventos_reporte.append(f"[{timestamp}] [UDP] IP {ip_origen} -> {ip_destino}:{puerto_destino}")

    # --- MÓDULO III: INTELIGENCIA DE AMENAZAS ---
    for ip_revisada in (ip_origen, ip_destino):
        if ip_revisada in LISTA_NEGRA_IPS:
            llave_emergencia = f"EMERGENCIA_{ip_revisada}"
            if llave_emergencia not in alertas_registradas:
                conteo_alertas += 1
                categoria_riesgo = LISTA_NEGRA_IPS[ip_revisada]
                print(f" {CYAN}[🔍 FORENSE]{RESET}   | {timestamp} | Buscando datos de abuso Whois para {ip_revisada}...")
                reporte_whois = obtener_datos_abuso_whois(ip_revisada)
                evt = (f"[CRÍTICO] IP Amenaza: {ip_revisada} Clasificación: {categoria_riesgo}\n"
                       f"--------------------------------------------------\n"
                       f"[📊 REPORTE DE ABUSO AUTOMATIZADO (WHOIS)]:\n{reporte_whois}")
                lista_eventos_reporte.append(f"[{timestamp}] {evt}")
                print(f" {RED}{BOLD}[🚨 AMENAZA]{RESET} | {timestamp} | {ip_revisada:<16} | RIESGO DETECTADO: {categoria_riesgo[:30]}")
                enviar_alerta_correo(f"🚨 [IDS EMERGENCIA] Amenaza Detectada - Forense IP {ip_revisada}", evt)
                alertas_registradas.add(llave_emergencia)

def menu_visor_reportes():
    while True:
        print(CLEAR_SCREEN, end="")
        print(f"{BG_BLUE}{WHITE}{BOLD}" + "="*50 + f"{RESET}")
        print(f"{BG_BLUE}{WHITE}{BOLD}             VISOR DE REPORTES HISTÓRICOS        {RESET}")
        print(f"{BG_BLUE}{WHITE}{BOLD}" + "="*50 + f"{RESET}")
        
        archivos_reportes = sorted([x for x in os.listdir('.') if x.startswith('REPORTE_EJECUTIVO_') and x.endswith('.txt')], reverse=True)
        
        if not archivos_reportes:
            print(f"\n{YELLOW}[!] No se encontraron reportes ejecutivos generados en este directorio.{RESET}")
            print("Pista: Inicia el monitoreo y presiona [Ctrl + Z] para forzar uno.")
            print("\n1. Volver al menú principal")
            op = input("\nSeleccione una opción: ").strip()
            break
        
        print(f"{BOLD}{CYAN}Reportes disponibles (Más recientes primero):{RESET}\n")
        for indice, archivo in enumerate(archivos_reportes, start=1):
            print(f" {indice}. {archivo}")
        print(f" {len(archivos_reportes) + 1}. Volver al menú principal")
        print(f" {CYAN}" + "─"*48 + f"{RESET}")
        
        try:
            seleccion = int(input("Seleccione el número de reporte que desea leer: ").strip())
            if seleccion == len(archivos_reportes) + 1:
                break
            elif 1 <= seleccion <= len(archivos_reportes):
                archivo_elegido = archivos_reportes[seleccion - 1]
                print(CLEAR_SCREEN, end="")
                print(f"{BOLD}{GREEN}=== LEYENDO INTERNAMENTE: {archivo_elegido} ==={RESET}\n")
                
                with open(archivo_elegido, "r", encoding="utf-8") as f:
                    print(f.read())
                    
                print(f"{BOLD}{GREEN}==================================================={RESET}")
                input("\nPresione Enter para regresar al visor de reportes...")
            else:
                print(f"{RED}Selección fuera de rango.{RESET}")
                time.sleep(1.2)
        except ValueError:
            print(f"{RED}Entrada inválida. Digite un número válido.{RESET}")
            time.sleep(1.2)

# 8 - CONSOLA DE ADMINISTRACIÓN INTERACTIVA Y GESTIÓN DE SEÑALES
def menu_configuraciones():
    print(f"\n{BOLD}{YELLOW}[🔒 CONTROL DE ACCESO AAA]{RESET}")
    password_input = getpass.getpass("Introduzca la contraseña de administrador para ingresar: ")
    
    if password_input != CONFIG_AAA["admin_password"]:
        print(f"{RED}{BOLD}[❌ ERROR] Autenticación Fallida. Acceso Denegado.{RESET}")
        input("\nPresione Enter para continuar...")
        return

    while True:
        print(CLEAR_SCREEN, end="")
        print(f"{BG_BLUE}{WHITE}{BOLD}" + "="*50 + f"{RESET}")
        print(f"{BG_BLUE}{WHITE}{BOLD}             MENÚ DE CONFIGURACIONES (AAA)       {RESET}")
        print(f"{BG_BLUE}{WHITE}{BOLD}" + "="*50 + f"{RESET}")
        print("1 Vista de listas blanca y negra")
        print("2 Edición de listas blanca y negra")
        print("3 Cambio de correo de administrador")
        print("4 Volver al Menú Principal")
        print(f" {CYAN}" + "─"*48 + f"{RESET}")
        
        opcion = input("Seleccione una opción: ").strip()
        
        if opcion == "1":
            print(f"\n{BOLD}{CYAN}=== VISTA DE LISTAS ==={RESET}")
            print(f"\n{GREEN}[+] LISTA BLANCA (IP -> MAC):{RESET}")
            for ip, mac in LISTA_BLANCA.items():
                print(f"  ├─ {ip} => {mac}")
            print(f"\n{RED}[-] LISTA NEGRA (Muestra las primeras 15 IPs por volumen):{RESET}")
            for i, (ip, desc) in enumerate(LISTA_NEGRA_IPS.items()):
                if i >= 15:
                    print(f"  └─ ... y {len(LISTA_NEGRA_IPS) - 15} IPs más en memoria.")
                    break
                print(f"  ├─ {ip} => {desc}")
            input("\nPresione Enter para continuar...")
            
        elif opcion == "2":
            print(f"\n{BOLD}{CYAN}=== EDICIÓN DE LISTAS ==={RESET}")
            print("1. Añadir a Lista Blanca")
            print("2. Añadir a Lista Negra")
            sub_op = input("Seleccione una opción: ").strip()
            
            if sub_op == "1":
                ip = input("Ingrese IP destino: ").strip()
                mac = input("Ingrese dirección MAC asociada: ").strip().lower()
                LISTA_BLANCA[ip] = mac
                print(f"{GREEN}[✓] Lista Blanca actualizada localmente.{RESET}")
            elif sub_op == "2":
                ip = input("Ingrese IP maliciosa: ").strip()
                desc = input("Ingrese motivo/riesgo de la amenaza: ").strip()
                LISTA_NEGRA_IPS[ip] = f"Manual: {desc}"
                print(f"{GREEN}[✓] Lista Negra actualizada localmente.{RESET}")
            else:
                print(f"{RED}Opción inválida.{RESET}")
            input("\nPresione Enter para continuar...")
            
        elif opcion == "3":
            print(f"\n{BOLD}{CYAN}=== MODIFICACIÓN DE PARÁMETROS DE ADMINISTRACIÓN ==={RESET}")
            print(f"[AUDIT] Correo actual de destino para alertas: {CONFIG_AAA['admin_email']}")
            nuevo_correo = input("Ingrese el nuevo correo electrónico del administrador: ").strip()
            
            if "@" in nuevo_correo and "." in nuevo_correo:
                correo_anterior = CONFIG_AAA["admin_email"]
                CONFIG_AAA["admin_email"] = nuevo_correo
                
                env_path = ".env"
                lineas_actualizadas = []
                encontrado = False
                if os.path.exists(env_path):
                    with open(env_path, "r", encoding="utf-8") as f:
                        for linea in f:
                            if linea.startswith("ADMIN_EMAIL="):
                                lineas_actualizadas.append(f"ADMIN_EMAIL={nuevo_correo}\n")
                                encontrado = True
                            else:
                                lineas_actualizadas.append(linea)
                if not encontrado:
                    lineas_actualizadas.append(f"ADMIN_EMAIL={nuevo_correo}\n")
                with open(env_path, "w", encoding="utf-8") as f:
                    f.writelines(lineas_actualizadas)
                
                timestamp_log = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                log_msg = f"[{timestamp_log}] [AUDIT LOG] Correo actualizado de '{correo_anterior}' a '{nuevo_correo}'."
                lista_eventos_reporte.append(log_msg)
                print(f"\n{GREEN}{BOLD}✨ {log_msg}{RESET}")
            else:
                print(f"{RED}[❌] Error: Formato de correo electrónico no válido.{RESET}")
            input("\nPresione Enter para continuar...")
            
        elif opcion == "4":
            break
        else:
            print(f"{RED}Opción no válida.{RESET}")
            time.sleep(1)

# --- MENÚ PRINCIPAL ---
def menu_principal():
    while True:
        print(CLEAR_SCREEN, end="")
        print(f"{BG_BLUE}{WHITE}{BOLD}" + "="*50 + f"{RESET}")
        print(f"{BG_BLUE}{WHITE}{BOLD}             SISTEMA IDS INSTITUCIONAL           {RESET}")
        print(f"{BG_BLUE}{WHITE}{BOLD}" + "="*50 + f"{RESET}")
        print(f"{BOLD}1 Iniciar Monitoreo{RESET}")
        print(f"{BOLD}2 Ver Reportes Ejecutivos{RESET}")
        print(f"{BOLD}3 Configuraciones{RESET}")
        print(f"4 Salir del programa")
        print(f" {CYAN}" + "─"*40 + f"{RESET}")
        
        opcion = input("Seleccione una opción: ").strip()
        
        if opcion == "1":
            dibujar_interfaz_base()
            try:
                # El sniffer corre aquí y se detiene limpiamente con Ctrl+C
                sniff(prn=analizar_paquete_red, store=0)
                
                # Por si acaso el sniffer termina por otra razón que no sea Ctrl+C
                mostrar_resumen_estadistico_final()
                input("Presione Enter para regresar al Menú Principal...")
                
            except KeyboardInterrupt:
                # ALERTA: Aquí es donde cae inmediatamente cuando presionas Ctrl+C
                mostrar_resumen_estadistico_final()  # <--- ¡Ahora sí se ejecuta aquí!
                input("Presione Enter para regresar al Menú Principal...")
                
        elif opcion == "2":
            menu_visor_reportes()
        elif opcion == "3":
            menu_configuraciones()
        elif opcion == "4":
            print(f"\n{GREEN}[+] Saliendo de la consola de seguridad de forma segura.{RESET}")
            sys.exit(0)
        else:
            print(f"{RED}Opción incorrecta. Intente de nuevo.{RESET}")
            time.sleep(1)

if __name__ == "__main__":
    if os.geteuid() != 0:
        print(f"{RED}{BOLD}[❌ ERROR] Este script requiere privilegios elevados (sudo / root) para capturar tráfico de red.{RESET}")
        sys.exit(1)
        
    print(CLEAR_SCREEN, end="")
    actualizar_lista_negra_feodo()
    menu_principal()
