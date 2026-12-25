# 🚀 Bot de Telegram para Monitorización y Seguridad en Ubuntu Server

![License](https://img.shields.io/badge/license-MIT-green)
![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![Telegram](https://img.shields.io/badge/Telegram-Bot-26A5E4?logo=telegram&logoColor=white)
![Version](https://img.shields.io/badge/version-1.1.0-blue)

Este proyecto implementa un bot de Telegram diseñado para monitorear, gestionar y reforzar la seguridad de un servidor Ubuntu. Proporciona herramientas avanzadas de supervisión y control en tiempo real a través de comandos de Telegram.

## 🛠 Funcionalidades principales

✅ **Monitoreo del Servidor**  
- Consulta en tiempo real del uso de **CPU, RAM y disco**.  
- Listado de **usuarios conectados** y detalles relevantes.  
- Identificación de los **procesos que más recursos consumen**.  

✅ **Gestión de Accesos**  
- **Bloquear/desbloquear usuarios** directamente desde Telegram.  
- **Modo seguro**: bloquea todas las conexiones entrantes en caso de amenaza.  

✅ **Ciberseguridad**  
- Notificaciones sobre intentos de acceso de usuarios bloqueados.  
- Control dinámico del estado del servidor (bloqueado/operativo).  
- Integración con **PAM** para gestionar accesos SSH.  

✅ **Automatización**  
- Comandos simples de Telegram para administrar el servidor desde cualquier parte del mundo.  

## 📌 Requisitos previos

- Ubuntu Server con acceso de administrador, `rsyslog` y Python 3.9 o superior.
- Un bot creado con [@BotFather](https://t.me/BotFather) (da el token) y tu ID de Telegram, que puedes consultar en [@userinfobot](https://t.me/userinfobot).

## ⚙️ Instalación

> [!WARNING]
> Mantén abierta una sesión de root mientras cambias PAM y prueba el acceso desde otra terminal. Si algo falla, podrás deshacerlo sin perder el servidor.

```bash
git clone https://github.com/Mayky23/Bot-Telegram-Ubuntu-Server.git
cd Bot-Telegram-Ubuntu-Server

# 1. Bot y dependencias
sudo apt install -y python3-venv rsyslog
sudo mkdir -p /opt/telegram-bot
sudo cp bot.py requirements.txt /opt/telegram-bot/
sudo python3 -m venv /opt/telegram-bot/venv
sudo /opt/telegram-bot/venv/bin/pip install -r /opt/telegram-bot/requirements.txt

# 2. Token e ID del administrador
sudo install -m 600 telegram-bot.env.example /etc/telegram-bot.env
sudo nano /etc/telegram-bot.env

# 3. Script que consulta PAM en cada conexión
sudo install -m 755 custom_ssh_check.sh /usr/local/bin/custom_ssh_check.sh
```

Añade esta línea en `/etc/pam.d/sshd`, justo antes de `@include common-account`:

```
account required pam_exec.so stdout quiet seteuid /usr/local/bin/custom_ssh_check.sh
```

Y arranca el servicio:

```bash
sudo install -m 644 telegram-bot.service /etc/systemd/system/telegram-bot.service
sudo systemctl daemon-reload
sudo systemctl enable --now telegram-bot
```

### Si vienes de la versión 1.0

- **Cambia la línea de PAM.** El manual en PDF la pone en la fase `auth`, que no se ejecuta cuando se entra con clave SSH: un usuario bloqueado podía entrar igualmente. Borra la línea `auth required pam_exec.so ...` y pon la de `account`.
- El token y el ID ya no se escriben en `bot.py`, sino en `/etc/telegram-bot.env`.

## 🔄 Cómo funciona

1. Un usuario entra por SSH y el bot te avisa con dos botones.
2. **Aceptar** recuerda ese usuario y esa IP durante 12 horas (`BOT_APROBACION_HORAS`).
3. **Rechazar** cierra su sesión y lo bloquea hasta que uses `/desbloquear`.

La primera sesión ya está abierta cuando llega el aviso: el bot reacciona a la conexión, no la retiene. `root` nunca se bloquea.

## 📜 Comandos disponibles

Solo responde al administrador configurado.

| Comando | Descripción |
|---|---|
| `/recursos` | Uso de CPU, RAM y disco |
| `/top_procesos` | Procesos que más memoria usan |
| `/usuarios` | Usuarios conectados |
| `/listar_bloqueados` | Usuarios bloqueados |
| `/listar_no_bloqueados` | Usuarios con acceso |
| `/bloquear <usuario>` | Bloquea a un usuario y cierra sus sesiones |
| `/desbloquear <usuario>` | Le devuelve el acceso |
| `/modo_seguro` | Expulsa a todos menos a root y cierra el acceso |
| `/desactivar_seguro` | Vuelve a permitir conexiones |
| `/help` | Lista de comandos |

## 🧪 Pruebas

No necesitan red, root ni Telegram:

```bash
python3 -m unittest discover -s tests
```

---

## Licencia

Distribuido bajo licencia [MIT](LICENSE). © 2026 Miguel Ángel Roldán de Haro ([Mayky23](https://github.com/Mayky23)).
