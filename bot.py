#!/usr/bin/env python3
"""Bot de Telegram para vigilar y controlar los accesos SSH de un servidor Ubuntu.

Configuración (variables de entorno, ver telegram-bot.env.example):
    BOT_TOKEN              Token que da @BotFather.
    BOT_ADMIN_ID           ID numérico del administrador (lo da @userinfobot).
    BOT_APROBACION_HORAS   Horas que vale una aprobación (por defecto, 12).
"""

import html
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

DIRECTORIO = "/etc/security"
MODO_SEGURO_FILE = os.path.join(DIRECTORIO, "seguro.txt")
BLOQUEADOS_FILE = os.path.join(DIRECTORIO, "bloqueados.txt")
PENDIENTES_FILE = os.path.join(DIRECTORIO, "pendientes.txt")
APROBADOS_FILE = os.path.join(DIRECTORIO, "aprobados.txt")
AUTH_LOG = "/var/log/auth.log"
BOT_LOG = "/var/log/bot_acceso.log"

UID_MINIMO = 1000
UID_NOBODY = 65534
LIMITE_MENSAJE = 4000  # Telegram admite 4096 caracteres por mensaje.

# "sshd-session" es el nombre del proceso desde OpenSSH 9.8.
PATRON_ACCESO = re.compile(
    r"\bsshd(?:-session)?\[\d+\]: Accepted \S+ for (?P<usuario>\S+) from (?P<ip>\S+) port \d+"
)
PATRON_USUARIO = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")

# El hilo que lee el log y los comandos de Telegram modifican los mismos ficheros.
cerrojo = threading.RLock()


# ========== UTILIDADES ==========

def escribir_log(mensaje):
    """Añade una línea a BOT_LOG. Un fallo aquí no debe parar el bot."""
    try:
        with open(BOT_LOG, "a", encoding="utf-8") as log:
            log.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} - {mensaje}\n")
    except OSError as error:
        print(f"No se pudo escribir en {BOT_LOG}: {error}", file=sys.stderr)


def ejecutar(*orden):
    """Ejecuta una orden sin pasar por la shell y devuelve su salida."""
    try:
        resultado = subprocess.run(
            orden, capture_output=True, text=True, timeout=15, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        escribir_log(f"Error al ejecutar {orden[0]}: {error}")
        return ""
    return resultado.stdout


def leer_lineas(ruta):
    """Devuelve las líneas no vacías de un fichero, o [] si no existe."""
    try:
        with open(ruta, encoding="utf-8") as fichero:
            return [linea.strip() for linea in fichero if linea.strip()]
    except FileNotFoundError:
        return []


def guardar_lineas(ruta, lineas):
    """Reemplaza el fichero de una vez, para que PAM nunca lo lea a medias."""
    descriptor, temporal = tempfile.mkstemp(dir=os.path.dirname(ruta))
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as fichero:
            fichero.writelines(f"{linea}\n" for linea in lineas)
        os.chmod(temporal, 0o600)
        os.replace(temporal, ruta)
    except BaseException:
        os.unlink(temporal)
        raise


def usuario_de(linea):
    return linea.split(":", 1)[0]


def anyadir_entrada(ruta, usuario, valor):
    """Añade 'usuario:valor' si el usuario no estaba. Devuelve True si lo añade."""
    with cerrojo:
        lineas = leer_lineas(ruta)
        if any(usuario_de(linea) == usuario for linea in lineas):
            return False
        guardar_lineas(ruta, [*lineas, f"{usuario}:{valor}"])
        return True


def quitar_entrada(ruta, usuario):
    """Quita las entradas del usuario y devuelve el valor de la primera, o None."""
    with cerrojo:
        lineas = leer_lineas(ruta)
        suyas = [linea for linea in lineas if usuario_de(linea) == usuario]
        if not suyas:
            return None
        guardar_lineas(ruta, [linea for linea in lineas if usuario_de(linea) != usuario])
        return suyas[0].partition(":")[2]


# ========== CONTROL DE ACCESOS ==========

def modo_seguro_activo():
    """El modo seguro está activo si el fichero tiene contenido, no solo si existe."""
    try:
        return os.path.getsize(MODO_SEGURO_FILE) > 0
    except OSError:
        return False


def usuarios_conectados():
    return sorted({linea.split()[0] for linea in ejecutar("who").splitlines() if linea.split()})


def expulsar_usuario(usuario):
    """Cierra todas las sesiones y procesos del usuario. Nunca toca a root."""
    if usuario != "root":
        ejecutar("pkill", "-KILL", "-u", usuario)


def activar_modo_seguro():
    guardar_lineas(MODO_SEGURO_FILE, ["1"])
    for usuario in usuarios_conectados():
        expulsar_usuario(usuario)
    escribir_log("Modo seguro ACTIVADO.")


def desactivar_modo_seguro():
    guardar_lineas(MODO_SEGURO_FILE, [])
    escribir_log("Modo seguro DESACTIVADO.")


def bloquear_usuario(usuario, ip="-"):
    """Bloquea al usuario, anula su aprobación y cierra sus sesiones."""
    quitar_entrada(PENDIENTES_FILE, usuario)
    quitar_entrada(APROBADOS_FILE, usuario)
    nuevo = anyadir_entrada(BLOQUEADOS_FILE, usuario, ip)
    expulsar_usuario(usuario)
    escribir_log(f"Usuario {usuario} (IP {ip}) bloqueado.")
    return nuevo


def desbloquear_usuario(usuario):
    if quitar_entrada(BLOQUEADOS_FILE, usuario) is None:
        return False
    escribir_log(f"Usuario {usuario} desbloqueado.")
    return True


def aprobar_acceso(usuario, ip, horas):
    """Recuerda la aprobación para no volver a preguntar por el mismo usuario e IP."""
    caduca = int(time.time() + horas * 3600)
    with cerrojo:
        quitar_entrada(PENDIENTES_FILE, usuario)
        quitar_entrada(APROBADOS_FILE, usuario)
        anyadir_entrada(APROBADOS_FILE, usuario, f"{caduca}:{ip}")
    escribir_log(f"Conexión aprobada para {usuario}@{ip} durante {horas} h.")


def esta_aprobado(usuario, ip):
    for linea in leer_lineas(APROBADOS_FILE):
        nombre, caduca, ip_aprobada = (linea.split(":", 2) + ["", ""])[:3]
        if nombre == usuario and ip_aprobada == ip and caduca.isdigit():
            return int(caduca) > time.time()
    return False


def usuarios_del_sistema():
    return [
        cuenta.pw_name for cuenta in pwd.getpwall()
        if UID_MINIMO <= cuenta.pw_uid < UID_NOBODY
    ]


# ========== INFORMACIÓN DEL SERVIDOR ==========

def uso_cpu(intervalo=0.5):
    """Porcentaje de CPU ocupada durante el intervalo."""
    def leer():
        with open("/proc/stat", encoding="ascii") as fichero:
            tiempos = [int(valor) for valor in fichero.readline().split()[1:9]]
        return sum(tiempos), tiempos[3] + tiempos[4]  # total, idle + iowait

    total_antes, libre_antes = leer()
    time.sleep(intervalo)
    total, libre = leer()
    transcurrido = total - total_antes
    if transcurrido <= 0:
        return 0.0
    return 100 * (1 - (libre - libre_antes) / transcurrido)


def uso_ram():
    """Devuelve (GB usados, GB totales), sin contar la caché como memoria usada."""
    datos = {}
    with open("/proc/meminfo", encoding="ascii") as fichero:
        for linea in fichero:
            clave, valor = linea.split(":", 1)
            datos[clave] = int(valor.split()[0])
    total = datos["MemTotal"]
    disponible = datos.get("MemAvailable", datos["MemFree"])
    return (total - disponible) / 1024**2, total / 1024**2


def info_recursos():
    ram_usada, ram_total = uso_ram()
    disco = shutil.disk_usage("/")
    return (
        "🖥 <b>Recursos del servidor</b>\n\n"
        f"• CPU: {uso_cpu():.1f}%  (carga: {os.getloadavg()[0]:.2f})\n"
        f"• RAM: {ram_usada:.2f} / {ram_total:.2f} GB  ({100 * ram_usada / ram_total:.1f}%)\n"
        f"• Disco /: {disco.used / 1024**3:.1f} / {disco.total / 1024**3:.1f} GB"
        f"  ({100 * disco.used / disco.total:.1f}%)"
    )


def top_procesos(cantidad=10):
    # Solo el nombre del proceso: los argumentos pueden llevar contraseñas.
    salida = ejecutar("ps", "-eo", "pid,user:12,%mem,%cpu,comm", "--sort=-%mem")
    return "\n".join(salida.splitlines()[:cantidad + 1])


# ========== VIGILANCIA DE auth.log ==========

def seguir_fichero(ruta, espera=1.0, parar=None):
    """Va devolviendo las líneas nuevas de un log, aunque logrotate lo cambie."""
    fichero, primera_vez = None, True
    try:
        while parar is None or not parar.is_set():
            if fichero is None:
                try:
                    # errors="replace": un byte raro no debe parar la vigilancia.
                    fichero = open(ruta, encoding="utf-8", errors="replace")  # noqa: SIM115
                except FileNotFoundError:
                    primera_vez = False
                    time.sleep(espera)
                    continue
                if primera_vez:
                    fichero.seek(0, os.SEEK_END)
                primera_vez = False

            linea = fichero.readline()
            if linea:
                yield linea
                continue

            try:
                actual = os.stat(ruta)
                abierto = os.fstat(fichero.fileno())
                rotado = actual.st_ino != abierto.st_ino or actual.st_size < fichero.tell()
            except FileNotFoundError:
                rotado = True
            if rotado:
                fichero.close()
                fichero = None
            else:
                time.sleep(espera)
    finally:
        if fichero is not None:
            fichero.close()


def extraer_acceso(linea):
    """Devuelve (usuario, ip) si la línea es un acceso SSH aceptado, o None."""
    acceso = PATRON_ACCESO.search(linea)
    if not acceso or not PATRON_USUARIO.match(acceso["usuario"]):
        return None
    return acceso["usuario"], acceso["ip"]


class Vigilante:
    """Une el control de accesos con el chat del administrador."""

    def __init__(self, bot, admin_id, horas_aprobacion):
        self.bot = bot
        self.admin_id = admin_id
        self.horas = horas_aprobacion

    def avisar(self, texto, **opciones):
        self.bot.send_message(
            self.admin_id, texto[:LIMITE_MENSAJE], parse_mode="HTML", **opciones
        )

    def procesar_acceso(self, usuario, ip):
        if usuario == "root":
            escribir_log(f"Acceso de root desde {ip}, sin restricciones.")
            return
        if modo_seguro_activo():
            expulsar_usuario(usuario)
            escribir_log(f"Acceso expulsado por el modo seguro: {usuario}@{ip}")
            self.avisar(
                f"⛔ <code>{usuario}</code> ha entrado desde <code>{html.escape(ip)}</code> "
                "con el modo seguro activo. He cerrado su sesión: revisa la configuración de PAM."
            )
            return
        if esta_aprobado(usuario, ip):
            escribir_log(f"Acceso ya aprobado: {usuario}@{ip}")
            return
        if anyadir_entrada(PENDIENTES_FILE, usuario, ip):
            self.pedir_aprobacion(usuario, ip)

    def pedir_aprobacion(self, usuario, ip):
        from telebot.types import InlineKeyboardButton, InlineKeyboardMarkup

        botones = InlineKeyboardMarkup()
        botones.add(
            InlineKeyboardButton("✅ Aceptar", callback_data=f"aceptar|{usuario}"),
            InlineKeyboardButton("❌ Rechazar", callback_data=f"rechazar|{usuario}"),
        )
        self.avisar(
            "⚠️ <b>Nueva conexión SSH</b>\n"
            f"👤 Usuario: <code>{usuario}</code>\n"
            f"🌍 IP: <code>{html.escape(ip)}</code>\n\n"
            "La sesión ya está abierta. Si la rechazas, la cierro y bloqueo al usuario.",
            reply_markup=botones,
        )

    def resolver(self, accion, usuario):
        """Aplica la respuesta del administrador y devuelve el texto que se le muestra."""
        with cerrojo:
            ip = quitar_entrada(PENDIENTES_FILE, usuario)
            if ip is None:
                return f"La solicitud de {usuario} ya estaba resuelta."
            if accion == "aceptar":
                aprobar_acceso(usuario, ip, self.horas)
                return f"✅ {usuario} aprobado desde {ip} durante {self.horas:g} h."
            bloquear_usuario(usuario, ip)
            return f"🚨 {usuario} rechazado desde {ip}. Sesión cerrada y usuario bloqueado."

    def vigilar(self):
        if not os.path.exists(AUTH_LOG):
            self.avisar(
                f"⚠️ No existe {AUTH_LOG}, así que no puedo detectar conexiones. "
                "Instala rsyslog: <code>sudo apt install rsyslog</code>"
            )
        for linea in seguir_fichero(AUTH_LOG):
            acceso = extraer_acceso(linea)
            if not acceso:
                continue
            try:
                self.procesar_acceso(*acceso)
            except Exception as error:  # Un fallo de red no debe parar la vigilancia.
                escribir_log(f"Error al procesar el acceso de {acceso[0]}: {error}")


# ========== COMANDOS DE TELEGRAM ==========

AYUDA = (
    "🤖 <b>Comandos disponibles</b>\n"
    "/recursos - CPU, RAM y disco\n"
    "/top_procesos - Procesos que más memoria usan\n"
    "/usuarios - Usuarios conectados\n"
    "/listar_bloqueados - Usuarios bloqueados\n"
    "/listar_no_bloqueados - Usuarios con acceso\n"
    "/bloquear &lt;usuario&gt; - Bloquea y cierra sus sesiones\n"
    "/desbloquear &lt;usuario&gt; - Devuelve el acceso\n"
    "/modo_seguro - Expulsa a todos menos a root y cierra el acceso\n"
    "/desactivar_seguro - Vuelve a permitir conexiones\n"
    "/help - Esta lista"
)


def lista(titulo, elementos, vacio):
    if not elementos:
        return vacio
    return f"<b>{titulo}</b>\n" + "\n".join(
        f"• <code>{html.escape(elemento)}</code>" for elemento in elementos
    )


def registrar_manejadores(bot, vigilante):
    avisar, admin_id = vigilante.avisar, vigilante.admin_id

    def comando(*nombres):
        """Registra un comando que solo responde al administrador en su chat privado."""
        return bot.message_handler(
            commands=list(nombres),
            func=lambda mensaje: (
                mensaje.from_user is not None
                and mensaje.from_user.id == admin_id
                and mensaje.chat.id == admin_id
            ),
        )

    def usuario_indicado(mensaje):
        partes = mensaje.text.split()
        if len(partes) != 2 or not PATRON_USUARIO.match(partes[1]):
            avisar(f"Uso: {partes[0]} &lt;usuario&gt;")
            return None
        return partes[1]

    @comando("start", "help")
    def _(_mensaje):
        avisar(AYUDA)

    @comando("recursos")
    def _(_mensaje):
        avisar(info_recursos())

    @comando("top_procesos")
    def _(_mensaje):
        avisar(f"<pre>{html.escape(top_procesos())}</pre>")

    @comando("usuarios")
    def _(_mensaje):
        avisar(lista("👥 Usuarios conectados", usuarios_conectados(), "No hay nadie conectado."))

    @comando("listar_bloqueados")
    def _(_mensaje):
        avisar(lista("🚫 Usuarios bloqueados", leer_lineas(BLOQUEADOS_FILE),
                     "No hay usuarios bloqueados."))

    @comando("listar_no_bloqueados")
    def _(_mensaje):
        sin_acceso = {
            usuario_de(linea)
            for linea in leer_lineas(BLOQUEADOS_FILE) + leer_lineas(PENDIENTES_FILE)
        }
        libres = [usuario for usuario in usuarios_del_sistema() if usuario not in sin_acceso]
        avisar(lista("🟢 Usuarios con acceso", libres, "Todos están bloqueados o pendientes."))

    @comando("bloquear")
    def _(mensaje):
        usuario = usuario_indicado(mensaje)
        if usuario == "root":
            avisar("No se puede bloquear a root: te quedarías sin acceso.")
        elif usuario and usuario not in usuarios_del_sistema():
            avisar(f"No existe el usuario <code>{usuario}</code>.")
        elif usuario:
            nuevo = bloquear_usuario(usuario)
            avisar(f"🚫 {usuario} " + ("bloqueado." if nuevo else "ya estaba bloqueado."))

    @comando("desbloquear")
    def _(mensaje):
        usuario = usuario_indicado(mensaje)
        if usuario:
            quitado = desbloquear_usuario(usuario)
            avisar(f"🟢 {usuario} desbloqueado." if quitado else f"{usuario} no estaba bloqueado.")

    @comando("modo_seguro")
    def _(_mensaje):
        activar_modo_seguro()
        avisar("🚨 Modo seguro activado. He desconectado a todos menos a root.")

    @comando("desactivar_seguro")
    def _(_mensaje):
        desactivar_modo_seguro()
        avisar("🟢 Modo seguro desactivado. Ya se permiten conexiones.")

    @bot.callback_query_handler(func=lambda c: c.data.startswith(("aceptar|", "rechazar|")))
    def _(consulta):
        if consulta.from_user.id != admin_id:
            bot.answer_callback_query(consulta.id, text="No tienes permiso.")
            return
        accion, usuario = consulta.data.split("|", 1)
        texto = vigilante.resolver(accion, usuario)
        bot.answer_callback_query(consulta.id, text="Hecho")
        avisar(html.escape(texto))


# ========== ARRANQUE ==========

def leer_configuracion(entorno):
    """Valida la configuración y sale con un mensaje claro si falta algo."""
    token = entorno.get("BOT_TOKEN", "").strip()
    admin_id = entorno.get("BOT_ADMIN_ID", "").strip()
    horas = entorno.get("BOT_APROBACION_HORAS", "12").strip()
    if ":" not in token:
        raise SystemExit("Falta BOT_TOKEN o no es válido. Pídelo a @BotFather.")
    if not admin_id.isdigit():
        raise SystemExit("Falta BOT_ADMIN_ID o no es un número. Consúltalo en @userinfobot.")
    try:
        horas = float(horas)
    except ValueError:
        horas = 0
    if not 0 < horas <= 8760:
        raise SystemExit("BOT_APROBACION_HORAS debe ser un número de horas mayor que 0.")
    return token, int(admin_id), horas


def main():
    token, admin_id, horas = leer_configuracion(os.environ)
    if os.geteuid() != 0:
        raise SystemExit("El bot necesita root para leer auth.log y cerrar sesiones.")

    import telebot

    bot = telebot.TeleBot(token)
    vigilante = Vigilante(bot, admin_id, horas)
    registrar_manejadores(bot, vigilante)
    threading.Thread(target=vigilante.vigilar, daemon=True).start()
    escribir_log("Bot iniciado.")
    bot.infinity_polling()


if __name__ == "__main__":
    main()
