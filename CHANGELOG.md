# Changelog

Todos los cambios notables de este proyecto se documentan en este archivo.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/)
y el proyecto adopta [Versionado Semántico](https://semver.org/lang/es/).

## [1.1.0] - 2026-12-25

### Corregido
- `custom_ssh_check.sh` tenía saltos de línea de Windows: no arrancaba y PAM rechazaba todas las conexiones SSH.
- Un usuario bloqueado podía entrar con clave SSH. La comprobación pasa a la fase `account` de PAM (hay que cambiar la línea, ver README).
- El modo seguro se activaba con solo crear `seguro.txt` vacío, como indica el manual.
- Con usuarios como `juan_perez`, el botón de rechazar bloqueaba a `juan`.
- No se detectaban usuarios con guiones o puntos, conexiones por IPv6 ni OpenSSH 9.8 o posterior.
- El bot dejaba de avisar cuando `logrotate` rotaba `auth.log`.
- Rechazar a un usuario no cerraba la sesión que ya tenía abierta.
- Tras aprobar una conexión, la siguiente volvía a quedar pendiente.
- `bot.py` fallaba al arrancar aunque se configurase el token.

### Añadido
- Comandos `/bloquear` y `/desbloquear`.
- Uso de CPU en `/recursos`.
- Configuración por variables de entorno, servicio de systemd y pruebas automáticas.

### Cambiado
- Los botones y todos los comandos comprueban que quien los usa es el administrador.
- `/top_procesos` ya no muestra los argumentos, que pueden contener contraseñas.

## [1.0.0] - 2025-02-07

### Añadido
- Bot de Telegram (bot.py) para monitorizar y reforzar la seguridad de un servidor Ubuntu.
- Consulta de CPU, RAM, disco, usuarios conectados y procesos que mas consumen.
- Gestion de accesos (bloqueo/desbloqueo, modo seguro) e integracion con PAM para SSH.
- Manual de instalacion y licencia MIT.

[1.1.0]: https://github.com/Mayky23/Bot-Telegram-Ubuntu-Server/releases/tag/v1.1.0
[1.0.0]: https://github.com/Mayky23/Bot-Telegram-Ubuntu-Server/releases/tag/v1.0.0
