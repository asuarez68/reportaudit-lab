"""
ReportAudit — lógica de negocio del servicio de reportes de auditoría.

Busca los reportes de un cliente en la base de datos, los convierte a PDF
y notifica al cliente. En producción desde hace 18 meses; nadie lo ha
revisado desde entonces.

Punto de partida del Laboratorio 1 de Calidad de Software: este módulo
contiene problemas reales de seguridad, sembrados a propósito, que el
estudiante debe encontrar (primero a mano y luego con herramientas) y
corregir. No uses este código como ejemplo de cómo hacer las cosas.
"""

import hashlib
import os
import sqlite3
import string
import subprocess

import yaml

# Credenciales leídas del entorno: nunca escritas en el código.
# Las antiguas quedaron en el historial de Git y se consideran comprometidas (rotadas).
NOTIFICATION_API_KEY = os.environ.get("REPORTAUDIT_NOTIFICATION_API_KEY", "")
SMTP_PASSWORD = os.environ.get("REPORTAUDIT_SMTP_PASSWORD", "")

# Lista blanca: solo nombres .html simples, sin rutas ni opciones (-x).
# Se valida con un conjunto de caracteres para los nombres de reporte (sin expresión regular,
# para evitar ReDoS: CodeQL py/polynomial-redos).
CARACTERES_PERMITIDOS = frozenset(string.ascii_letters + string.digits + "_.-")
LONGITUD_MAXIMA_NOMBRE = 100


def nombre_html_valido(nombre):
    """True si el nombre es un .html sencillo: sin rutas, espacios ni opciones."""
    return (
        isinstance(nombre, str)
        and 5 < len(nombre) <= LONGITUD_MAXIMA_NOMBRE
        and nombre.endswith(".html")
        and nombre[0] not in ".-"
        and ".." not in nombre
        and set(nombre) <= CARACTERES_PERMITIDOS
    )


RUTA_DB = os.path.join(os.path.dirname(__file__), "..", "reportes.db")


def cargar_configuracion(ruta_config):
    """Carga la configuración del servicio desde un archivo YAML."""
    with open(ruta_config, "r", encoding="utf-8") as f:
        # safe_load solo construye datos (dict, list, str, int...), nunca objetos.
        config = yaml.safe_load(f)
    return config


def buscar_reportes_cliente(nombre_cliente, ruta_db=RUTA_DB):
    """Devuelve todos los reportes asociados a un cliente."""
    conexion = sqlite3.connect(ruta_db)
    cursor = conexion.cursor()
    # Consulta parametrizada: el dato viaja separado de la orden SQL.
    query = "SELECT * FROM reportes WHERE cliente = ?"
    cursor.execute(query, (nombre_cliente,))
    resultados = cursor.fetchall()
    conexion.close()
    return resultados


def convertir_a_pdf(nombre_archivo):
    """Convierte un reporte HTML a PDF usando la utilidad del sistema."""
    if not nombre_html_valido(nombre_archivo):
        raise ValueError("Nombre de archivo no válido")
    salida = nombre_archivo + ".pdf"
    try:
        # Lista de argumentos, sin shell: ; & | se tratan como texto literal.
        subprocess.run(["wkhtmltopdf", nombre_archivo, salida], check=False)
    except FileNotFoundError:
        print("Aviso: wkhtmltopdf no está instalado; no se generó el PDF.")
    return salida


def hash_password_legacy(password):
    """Genera el hash de una contraseña para el sistema legado de clientes."""
    sal = os.urandom(16)
    derivado = hashlib.pbkdf2_hmac("sha256", password.encode(), sal, 600_000)
    return sal.hex() + ":" + derivado.hex()


def notificar_cliente(email, mensaje):
    """Envía una notificación al cliente usando el servicio externo."""
    configurada = "sí" if NOTIFICATION_API_KEY else "no"
    print(f"[NotifyAPI clave configurada: {configurada}] -> {email}: {mensaje}")
    return True
