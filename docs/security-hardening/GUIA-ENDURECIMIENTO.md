# Guía de endurecimiento de RustDesk (Fase 1)

Esta guía resume el despliegue seguro de un servidor propio (`rustdesk-server` OSS) y la configuración endurecida de los clientes, sin cambios de código.

> **Importante:** los archivos de esta carpeta son plantillas listas para revisar y usar. No se ha desplegado ningún contenedor ni modificado ninguna configuración local automáticamente.

---

## 1. Servidor `rustdesk-server` (`hbbs` + `hbbr`)

Requisitos: un servidor **Linux** (Ubuntu o Debian) con IP pública o dominio, y acceso por SSH.

El archivo `docker-compose.yml` de esta carpeta usa la imagen oficial `rustdesk/rustdesk-server:latest` con:
- `network_mode: host`, recomendado por la documentación oficial en Linux: `hbbs` ve la IP real de cada cliente (con puertos mapeados vería la del contenedor, `172.17.0.1`) y el firewall del host se aplica a los puertos.
- `hbbs` genera el par de claves en el primer arranque y exige la clave a los clientes.
- `hbbr -k _`: el relay también valida la clave. Sin esto, cualquiera podría usar tu relay.
- Volumen persistente `./data:/root` compartido por ambos contenedores para conservar `id_ed25519` (privada) e `id_ed25519.pub` (pública).

### Instalación con el script

Copia la carpeta al servidor y ejecuta el script. El script:
1. instala Docker si no está;
2. configura el firewall: **permite SSH antes de activar UFW**, abre 21115–21117/tcp y 21116/udp, y cierra 21118–21119;
3. arranca `hbbs` y `hbbr`;
4. muestra la clave pública.

```bash
# Desde tu PC
scp docker-compose.yml instalar-servidor.sh usuario@servidor:~/rustdesk-server/
# En el servidor
cd ~/rustdesk-server && sudo bash instalar-servidor.sh
```

> Si tu SSH no usa el puerto 22, cambia `ufw allow OpenSSH` en el script por `ufw allow <puerto>/tcp` antes de ejecutarlo, o te quedarás sin acceso.

### Puertos

| Puerto | Uso | Estado |
|---|---|---|
| 21115/tcp | `hbbs`, prueba de NAT | Abierto |
| 21116/tcp y 21116/udp | `hbbs`, registro de ID, latido y hole-punching | Abierto |
| 21117/tcp | `hbbr`, relay | Abierto |
| 21118–21119/tcp | WebSocket del cliente web (solo Server Pro). Con ellos abiertos se pueden falsificar las IP de los clientes. | **Cerrado** |
| 21114/tcp | Consola web (solo Server Pro) | Cerrado |

Si el servidor está en un proveedor cloud (AWS, Azure, Oracle, etc.), abre también esos puertos en su firewall o grupo de seguridad.

---

## 2. Configuración de cada cliente (`RustDesk2.toml`)

1. Toma el bloque `[options]` de `RustDesk2.toml.example` y sustituye:
   - `<servidor>` por el dominio o IP de tu servidor `rustdesk-server`.
   - `<contenido de id_ed25519.pub>` por la cadena completa de `./data/id_ed25519.pub`.
2. Aplica esa misma clave y servidor en **todos** los clientes (tanto el equipo que controla como el equipo controlado) para que la conexión vaya autenticada y cifrada de extremo a extremo.
3. Ajusta `approve-mode`:
   - `'password'` en equipos desatendidos.
   - `'click'` en equipos donde haya una persona delante que deba aprobar la sesión.
4. Deja `access-mode = ''` (modo personalizado): si un equipo tenía `access-mode = 'full'`, RustDesk ignora `enable-terminal = 'N'` y `enable-tunnel = 'N'`.
5. Mantén `direct-server = 'N'` (o sin definir) para que el cliente no abra el puerto TCP `21118` de acceso directo por IP.

---

## 3. Contraseña permanente y 2FA

- **Contraseña permanente:** usa una contraseña aleatoria de **más de 16 caracteres** (letras, números y símbolos, generada con un gestor de contraseñas), única para cada equipo.
- **Autenticación en dos factores (2FA):** actívala en cada equipo controlado desde **Ajustes → Seguridad → Autenticación de dos factores (2FA)**.

---

## 4. Acceso por IP directa: solo por VPN

Las conexiones por IP directa no van cifradas por el protocolo de RustDesk. Mantén `direct-server = 'N'` en general y, si en algún equipo puntual necesitas acceso por IP directa:
- exponlo **únicamente** a través de una VPN cifrada (WireGuard o Tailscale);
- bloquea el puerto TCP `21118` en el firewall del equipo para cualquier interfaz que no sea la de la VPN.

---

## 5. Protección de archivos de configuración y backups

- **No copies** `RustDesk.toml` ni `RustDesk2.toml` a backups compartidos, almacenamiento en la nube sin cifrar ni repositorios: la configuración guarda el hash de la contraseña permanente, y ese hash basta para autenticarse en el protocolo actual.
- **No compartas** ni subas `./data/id_ed25519` del servidor: quien posea esa clave privada puede hacerse pasar por tu servidor de rendezvous. Si haces copia de seguridad de `./data`, guárdala cifrada y con acceso restringido.

---

## 6. Criterios de verificación (al terminar el despliegue)

Comprueba estos tres puntos tras aplicar la configuración:

1. **Sin aviso de conexión insegura:** al conectar por ID entre dos clientes con tu servidor y tu clave pública, **no** aparece el diálogo "Conexión insegura".
2. **Puerto 21118 cerrado:** desde fuera de la VPN, el puerto TCP `21118` no responde (ni en el servidor ni en los equipos cliente).
3. **Terminal y túnel bloqueados:** al intentar abrir una sesión de Terminal o un túnel TCP hacia un equipo endurecido, el equipo remoto rechaza la operación con `"No permission of terminal"` o `"No permission of IP tunneling"`.
