"""Pruebas sin red ni root: python -m unittest discover -s tests"""

import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

RAIZ = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

import bot  # noqa: E402

ADMIN = 42
FICHEROS = {
    "MODO_SEGURO_FILE": "seguro.txt",
    "BLOQUEADOS_FILE": "bloqueados.txt",
    "PENDIENTES_FILE": "pendientes.txt",
    "APROBADOS_FILE": "aprobados.txt",
    "BOT_LOG": "bot.log",
}


class BotFalso:
    """Guarda lo que el bot enviaría y los manejadores que registra."""

    def __init__(self):
        self.mensajes, self.comandos, self.consulta = [], {}, None

    def send_message(self, chat, texto, **_):
        self.mensajes.append((chat, texto))

    def answer_callback_query(self, _id, text=""):
        self.respuesta = text

    def message_handler(self, commands, func):
        def registrar(manejador):
            self.comandos.update({nombre: (func, manejador) for nombre in commands})
        return registrar

    def callback_query_handler(self, func):
        def registrar(manejador):
            self.consulta = manejador
        return registrar

    def recibir(self, texto, remitente=ADMIN):
        mensaje = SimpleNamespace(
            text=texto, from_user=SimpleNamespace(id=remitente), chat=SimpleNamespace(id=remitente)
        )
        filtro, manejador = self.comandos[texto.split()[0].lstrip("/")]
        if filtro(mensaje):
            manejador(mensaje)


class Base(unittest.TestCase):
    def setUp(self):
        carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(carpeta.cleanup)
        self.carpeta = pathlib.Path(carpeta.name)
        for nombre, fichero in FICHEROS.items():
            self.parchear(nombre, str(self.carpeta / fichero))
        self.expulsados = []
        self.parchear("expulsar_usuario", self.expulsados.append)
        self.parchear("usuarios_del_sistema", lambda: ["ana", "juan", "juan_perez"])
        self.falso = BotFalso()
        self.vigilante = bot.Vigilante(self.falso, ADMIN, 12)
        self.vigilante.pedir_aprobacion = lambda usuario, ip: self.vigilante.avisar(
            f"solicitud {usuario} {ip}"
        )
        bot.registrar_manejadores(self.falso, self.vigilante)

    def parchear(self, nombre, valor):
        parche = mock.patch.object(bot, nombre, valor)
        parche.start()
        self.addCleanup(parche.stop)

    def pulsar(self, datos, remitente=ADMIN):
        self.falso.consulta(
            SimpleNamespace(id="1", data=datos, from_user=SimpleNamespace(id=remitente))
        )


class ExtraerAcceso(unittest.TestCase):
    def comprobar(self, linea, esperado):
        self.assertEqual(bot.extraer_acceso(linea), esperado)

    def test_formatos_validos(self):
        base = "Dec 25 10:00:00 srv sshd[12]: Accepted {} for {} from {} port 51000 ssh2"
        self.comprobar(base.format("password", "ana", "10.0.0.5"), ("ana", "10.0.0.5"))
        self.comprobar(base.format("publickey", "juan-p.x", "2001:db8::1"),
                       ("juan-p.x", "2001:db8::1"))
        self.comprobar(base.format("keyboard-interactive/pam", "juan_perez", "10.0.0.5"),
                       ("juan_perez", "10.0.0.5"))

    def test_openssh_moderno(self):
        self.comprobar(
            "2026-12-25T10:00:00+01:00 srv sshd-session[9]: Accepted password for ana "
            "from 10.0.0.5 port 1 ssh2", ("ana", "10.0.0.5"))

    def test_lineas_ignoradas(self):
        self.comprobar("srv sshd[1]: Failed password for ana from 10.0.0.5 port 1 ssh2", None)
        self.comprobar("srv sshd[1]: Accepted password for <b> from 10.0.0.5 port 1 ssh2", None)


class Accesos(Base):
    def test_rechazar_usuario_con_guion_bajo(self):
        self.vigilante.procesar_acceso("juan_perez", "10.0.0.5")
        self.pulsar("rechazar|juan_perez")
        self.assertEqual(bot.leer_lineas(bot.BLOQUEADOS_FILE), ["juan_perez:10.0.0.5"])
        self.assertEqual(bot.leer_lineas(bot.PENDIENTES_FILE), [])
        self.assertEqual(self.expulsados, ["juan_perez"])

    def test_aprobar_no_vuelve_a_preguntar(self):
        self.vigilante.procesar_acceso("ana", "2001:db8::1")
        self.pulsar("aceptar|ana")
        enviados = len(self.falso.mensajes)
        self.vigilante.procesar_acceso("ana", "2001:db8::1")
        self.assertEqual(len(self.falso.mensajes), enviados)
        self.vigilante.procesar_acceso("ana", "10.9.9.9")
        self.assertIn("solicitud ana 10.9.9.9", self.falso.mensajes[-1][1])

    def test_la_aprobacion_caduca(self):
        bot.aprobar_acceso("ana", "10.0.0.5", 1)
        self.assertTrue(bot.esta_aprobado("ana", "10.0.0.5"))
        with mock.patch("bot.time.time", return_value=bot.time.time() + 3700):
            self.assertFalse(bot.esta_aprobado("ana", "10.0.0.5"))

    def test_solo_responde_al_administrador(self):
        self.vigilante.procesar_acceso("ana", "10.0.0.5")
        self.pulsar("rechazar|ana", remitente=7)
        self.falso.recibir("/modo_seguro", remitente=7)
        self.assertEqual(bot.leer_lineas(bot.BLOQUEADOS_FILE), [])
        self.assertFalse(bot.modo_seguro_activo())

    def test_solicitud_repetida(self):
        self.vigilante.procesar_acceso("ana", "10.0.0.5")
        self.pulsar("aceptar|ana")
        self.pulsar("rechazar|ana")
        self.assertIn("ya estaba resuelta", self.falso.mensajes[-1][1])
        self.assertEqual(bot.leer_lineas(bot.BLOQUEADOS_FILE), [])

    def test_modo_seguro(self):
        self.parchear("usuarios_conectados", lambda: ["ana"])
        pathlib.Path(bot.MODO_SEGURO_FILE).touch()
        self.assertFalse(bot.modo_seguro_activo())
        self.falso.recibir("/modo_seguro")
        self.assertTrue(bot.modo_seguro_activo())
        self.assertEqual(self.expulsados, ["ana"])
        self.falso.recibir("/desactivar_seguro")
        self.assertFalse(bot.modo_seguro_activo())

    def test_bloquear_y_desbloquear(self):
        self.falso.recibir("/bloquear ana")
        self.assertEqual(bot.leer_lineas(bot.BLOQUEADOS_FILE), ["ana:-"])
        self.falso.recibir("/desbloquear ana")
        self.assertEqual(bot.leer_lineas(bot.BLOQUEADOS_FILE), [])
        for orden in ("/bloquear root", "/bloquear noexiste", "/bloquear", "/bloquear a;b"):
            self.falso.recibir(orden)
        self.assertEqual(bot.leer_lineas(bot.BLOQUEADOS_FILE), [])

    def test_comandos_de_informacion(self):
        for orden in ("/recursos", "/top_procesos", "/usuarios", "/help",
                      "/listar_bloqueados", "/listar_no_bloqueados"):
            antes = len(self.falso.mensajes)
            self.falso.recibir(orden)
            self.assertEqual(len(self.falso.mensajes), antes + 1, orden)


class SeguirFichero(Base):
    def test_sobrevive_a_la_rotacion(self):
        log, parar, leidas = self.carpeta / "auth.log", threading.Event(), []
        log.write_text("antigua\n")
        hilo = threading.Thread(target=lambda: leidas.extend(
            bot.seguir_fichero(str(log), espera=0.02, parar=parar)))
        hilo.start()
        try:
            threading.Event().wait(0.15)
            with log.open("a") as fichero:
                fichero.write("uno\n")
            threading.Event().wait(0.15)
            log.rename(self.carpeta / "auth.log.1")
            threading.Event().wait(0.1)
            log.write_text("dos\n")
            threading.Event().wait(0.2)
        finally:
            parar.set()
            hilo.join()
        self.assertEqual(leidas, ["uno\n", "dos\n"])


class Configuracion(unittest.TestCase):
    def test_valida(self):
        self.assertEqual(
            bot.leer_configuracion({"BOT_TOKEN": "1:a", "BOT_ADMIN_ID": "42"}), ("1:a", 42, 12.0))

    def test_errores(self):
        for entorno in ({}, {"BOT_TOKEN": "1:a"}, {"BOT_TOKEN": "x", "BOT_ADMIN_ID": "42"},
                        {"BOT_TOKEN": "1:a", "BOT_ADMIN_ID": "42", "BOT_APROBACION_HORAS": "0"}):
            with self.assertRaises(SystemExit):
                bot.leer_configuracion(entorno)


class ScriptPam(Base):
    def setUp(self):
        super().setUp()
        original = (RAIZ / "custom_ssh_check.sh").read_text(encoding="utf-8")
        self.script = self.carpeta / "check.sh"
        self.script.write_text(
            original.replace('"/etc/security"', f'"{self.carpeta}"'), encoding="utf-8")

    def permitido(self, usuario):
        return subprocess.run(
            ["bash", str(self.script)], env={**os.environ, "PAM_USER": usuario},
            capture_output=True, check=False).returncode == 0

    def test_sin_saltos_de_linea_de_windows(self):
        self.assertNotIn(b"\r", (RAIZ / "custom_ssh_check.sh").read_bytes())

    def test_listas(self):
        self.assertTrue(self.permitido("ana"))
        bot.anyadir_entrada(bot.BLOQUEADOS_FILE, "ana", "2001:db8::1")
        bot.anyadir_entrada(bot.PENDIENTES_FILE, "juan", "10.0.0.5")
        self.assertFalse(self.permitido("ana"))
        self.assertFalse(self.permitido("juan"))
        self.assertTrue(self.permitido("an"))
        self.assertTrue(self.permitido("a.a"))

    def test_modo_seguro(self):
        pathlib.Path(bot.MODO_SEGURO_FILE).touch()
        self.assertTrue(self.permitido("ana"))
        bot.guardar_lineas(bot.MODO_SEGURO_FILE, ["1"])
        self.assertFalse(self.permitido("ana"))
        self.assertTrue(self.permitido("root"))


if __name__ == "__main__":
    unittest.main()
