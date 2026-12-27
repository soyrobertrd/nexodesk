# Plan de endurecimiento de seguridad: instrucciones para el agente

Documento de traspaso. Lo escribió una sesión anterior tras auditar este repositorio (fork local de `rustdesk/rustdesk`, rama `master`, commit base `8cf22665d`). Quien lo ejecuta no tiene el contexto de esa sesión: todo lo necesario está aquí.

Escribe al usuario en **español**.

---

## 0. Antes de empezar (obligatorio)

1. **Lee `AGENTS.md` en la raíz.** Sus reglas mandan sobre este documento:
   - diff mínimo y aditivo;
   - opciones nuevas desactivadas por defecto;
   - compatibilidad con equipos de versiones antiguas;
   - 1–3 tests de regresión por cambio;
   - imports agrupados en un solo `use` por crate;
   - sin comentarios obvios;
   - no ejecutar `flutter_rust_bridge_codegen`.
2. **El usuario tiene 6 archivos modificados sin commit** que no tienen relación con este plan: `build.py`, `flutter/lib/common.dart`, `flutter/windows/runner/main.cpp`, `flutter/windows/runner/utils.cpp`, `src/lang/es.rs` y `src/platform/windows.rs`. **No los incluyas en ningún commit de este plan, no los reviertas y no los modifiques.**
3. **No hagas commit, push, PR ni despliegue sin preguntar al usuario.** Si te pide commits, crea una rama por cambio (`security/2.1-login-failures-prune`, etc.), nunca en `master`.
4. **Entorno:** Windows 11. **No hay `cargo`, `flutter` ni `vcpkg` instalados**, y el submódulo `libs/hbb_common` **no está descargado**. Para compilar o ejecutar tests:
   - `git submodule update --init --recursive`;
   - Rust 1.75 (toolchain MSVC), que es la versión del CI en `.github/workflows/flutter-build.yml`.

   Si no es viable instalarlo, dilo y propone ejecutar los tests en GitHub Actions desde un fork del usuario (ver "End-to-end tests" en `AGENTS.md`). **No marques un cambio como probado si no ejecutaste sus tests.**
5. **Los números de línea de este documento son aproximados**, del commit `8cf22665d`. Localiza el código por el nombre de la función.
6. **Este archivo** (`docs/security-hardening-plan.md`) es una nota de trabajo: no lo incluyas en commits ni PRs.

---

## 1. Hallazgos de la auditoría (resumen)

Todo se leyó en el código; nada se explotó ni se ejecutó. **No se auditaron** `libs/hbb_common` (no estaba descargado), los códecs, el portapapeles, la interfaz Flutter ni Android/iOS.

| # | Hallazgo | Severidad | Ubicación |
|---|---|---|---|
| H1 | Las conexiones por IP directa (`ip` o `dominio:puerto`) van en texto plano y **sin aviso** al usuario | Alta si se usan | `src/client.rs` `Client::_start_inner` (~l.440-466): TCP directo sin `signed_id_pk`. `secure_connection` (~l.1691-1700) continúa sin cifrar. `src/client/io_loop.rs` (~l.247-249) y `src/port_forward.rs` (~l.183, ~l.436) omiten el aviso con `is_direct_ip_access` |
| H2 | Degradación a texto plano en conexiones por rendezvous: `secure_tcp` tolera un servidor que no hace el intercambio de claves, y `secure_connection` continúa si falta la clave firmada. Solo queda el diálogo "Conexión insegura". | Media | `src/common.rs` `secure_tcp` / `key_exchange` / `secure_tcp_required` (~l.2316-2425); `src/client.rs` `secure_connection` |
| H3 | Por defecto, un login con contraseña obtiene terminal, archivos y túnel TCP a **cualquier** `host:puerto` | Media, por diseño | `src/server/connection.rs` `permission` / `is_permission_enabled_locally` (~l.2890-2936); `normalize_port_forward_target` (~l.1931-1942) |
| H4 | La contraseña permanente no tiene límite global de intentos. Solo hay límite por IP: 6 por minuto y 30 en total. La temporal sí rota tras 10 fallos. El hash guardado es un SHA-256 rápido y basta para iniciar sesión. | Baja–media | `connection.rs` `check_failure_with_scope` (~l.4748-4838), `check_update_temporary_password` (~l.2759-2813), `validate_password` (~l.2815) |
| H5 | `LOGIN_FAILURES` nunca se poda: crece con cada IP y prefijo IPv6 que falla, y el total de 30 no decae, lo que deja bloqueada una IP compartida (NAT) hasta reiniciar | Baja | `connection.rs` `LOGIN_FAILURES` (~l.196), `update_failure_with_scope` (~l.4661-4706) |

**Áreas que están bien (no tocar):** el actualizador (metadatos firmados con Ed25519 más SHA-256), la validación de rutas en la transferencia de archivos (`libs/base/src/fs.rs` `validate_file_name_no_traversal`, `join_validated_path`), los límites antes del login (`admit_unauthorized`), la autorización de IPC (`src/ipc/auth.rs`) y MCP (`src/mcp_stdio.rs`, `src/flutter_mcp.rs`).

---

## 2. Fase 1: configuración y despliegue (sin código)

**Objetivo:** generar archivos y una guía. **No despliegues nada en servidores ni en equipos del usuario sin su confirmación explícita.**

### Entregables
1. **`docker-compose.yml` para rustdesk-server** (`hbbs` + `hbbr`), con volumen persistente para la clave (`id_ed25519`, `id_ed25519.pub`).
   - Comprueba la imagen y los comandos en la documentación oficial de rustdesk-server antes de escribirlos.
   - Puertos: 21115–21117 TCP y 21116 UDP. **No publiques el 21118** (IP directa). El 21118–21119 solo hace falta para el cliente web de Server Pro.
2. **Bloque `[options]` endurecido para `RustDesk2.toml` de los clientes.** Estas claves y valores se comprobaron en el código (`libs/base/src/config/keys.rs`, `flutter/lib/models/server_model.dart`, `flutter/lib/desktop/pages/desktop_setting_page.dart`):
   ```toml
   [options]
   custom-rendezvous-server = '<servidor>'
   relay-server = '<servidor>'
   key = '<contenido de id_ed25519.pub>'
   enable-terminal = 'N'
   enable-tunnel = 'N'
   verification-method = 'use-permanent-password'
   approve-mode = 'password'   # 'click' en equipos con una persona delante
   ```
   - Comprueba en el código los nombres `custom-rendezvous-server`, `relay-server` y `key` antes de entregarlos (búscalos en `libs/base/src/config/keys.rs` o en `libs/hbb_common`).
   - `direct-server` debe quedar **sin definir o en `'N'`**.
3. **Guía corta para el usuario, en español:**
   - poner la clave en cada cliente;
   - contraseña permanente de más de 16 caracteres aleatorios;
   - activar 2FA (*Ajustes → Seguridad*);
   - IP directa solo por VPN (WireGuard o Tailscale);
   - firewall del servidor con solo los puertos de arriba;
   - no copiar los archivos de configuración a backups compartidos (contienen un hash que basta para iniciar sesión).

### Criterio de terminado
- Al conectar por ID **no** aparece "Conexión insegura".
- Desde fuera de la VPN, el puerto 21118 no responde.
- Abrir Terminal o un túnel devuelve "No permission".

---

## 3. Fase 2: cambios de código en el fork

**Un cambio por rama o PR, en este orden: 2.1, 2.5, 2.2, 2.3, 2.4.** Pregunta al usuario antes de empezar cada uno.

Para cada cambio:
- Indica la causa en una frase.
- Antes de añadir estado, lista **todas** las lecturas de los datos que tocas y comprueba que siguen siendo correctas.
- Informa de la superficie de regresión (archivos y rutas existentes cuyo comportamiento cambia).
- Para "Known limits", sigue `AGENTS.md`.

### 2.1 Podar `LOGIN_FAILURES` (H5): el más sencillo y seguro, empieza por aquí
- **Datos:** `LOGIN_FAILURES: [Mutex<HashMap<String, (i32, i32, i32)>>; 3]`. El valor es `(minuto_del_último_fallo, fallos_en_ese_minuto, total)`; el minuto es `get_time() / 60_000`. El índice 0 es contraseña, el 1 es 2FA y el 2 es la lista blanca de ID.
- **Causa:** las entradas solo se borran tras un login correcto, así que el total nunca decae.
- **Cambio:** en `update_failure_with_scope`, con el lock ya tomado y al insertar, descartar las entradas con `time - entry.0 >= 24 * 60`. Es una línea de `retain` y no añade estado.
- **Lecturas a revisar:**
  - `check_failure_with_scope`;
  - `check_failure_ipv6_prefix`;
  - `update_failure_with_scope`;
  - el uso del bucket 2 en `check_id_whitelist` (~l.1632-1643), que tiene su propio decaimiento. Comprueba que podar no lo rompe, o limita el `retain` a los buckets 0 y 1.
- **Efecto buscado:** una IP bloqueada por 30 fallos se desbloquea 24 h después de su último fallo.
- **Test:** en el `#[cfg(test)]` de `connection.rs`, una entrada con minuto antiguo desaparece tras un fallo nuevo de otra IP, y una reciente se conserva.

### 2.5 Túnel solo a localhost (H3)
- **Cambio:** una opción integrada nueva `OPTION_TUNNEL_LOCALHOST_ONLY = "tunnel-localhost-only"` en `libs/base/src/config/keys.rs`. Sigue el patrón de `OPTION_ONE_WAY_FILE_TRANSFER`, que se lee con `crate::get_builtin_option(...) == "Y"`, y añádela a las listas de opciones integradas de ese archivo, igual que esa.
- En la rama `login_request::Union::PortForward` de `on_message` (~l.3163), tras `normalize_port_forward_target`: si la opción vale `"Y"` y el host no es `localhost` (sin distinguir mayúsculas) ni una IP literal de loopback (`IpAddr::is_loopback`), enviar `send_login_error("No permission of IP tunneling")`, que es una cadena ya existente, y cerrar.
- No resolver DNS: solo se aceptan literales.
- **Revisa `src/server/port_forward_mux.rs`:** si el modo multiplexado permite abrir flujos hacia otros destinos después del login, la comprobación también debe ir ahí. Si no lo permite, indícalo con la ubicación.
- **Opción desactivada:** el comportamiento es idéntico al actual.
- **Test:** la función que decide si se permite un host (pura, extraída como función nueva, sin reescribir la existente) acepta `localhost`, `127.0.0.1` y `::1`, y rechaza `10.0.0.1` y `example.com`.

### 2.2 Límite global para la contraseña permanente (H4)
- **Causa:** solo la contraseña temporal tiene un contador global (`check_update_temporary_password`).
- **Cambio:** funciones nuevas en `src/server/login_failure_check.rs`, siguiendo el patrón de espera exponencial de `os_credential_login_backoff_seconds` / `record_os_credential_failure`:
  - un contador global de fallos de contraseña consecutivos;
  - a partir de 20, espera de 60 s × 2^n, con un máximo de 30 min;
  - se reinicia con un login correcto.
- **Enganches finos en `connection.rs`:**
  - en el `else` final de la rama `LoginRequest`, antes de `validate_password`: si hay espera activa, `send_login_error` y salir;
  - tras un fallo, registrar;
  - tras un éxito, reiniciar.
- **Riesgo:** un atacante puede bloquear a usuarios legítimos por un tiempo. Por eso hay tope y reinicio. Escríbelo en "Known limits".
- **Sin claves de idioma nuevas:** reutiliza "Please try 1 minute later" o el formato no traducido que ya usa el login del sistema operativo.
- **Test:** tras 20 fallos registrados, la decisión es "bloqueado"; tras un éxito, "permitido".

### 2.3 Opción para rechazar conexiones inseguras (H2), en el cliente
- **Cambio:** una opción nueva, desactivada por defecto (por ejemplo `reject-insecure-connection`). Cuando está activa **y** hay clave configurada:
  - en la conexión al rendezvous (`src/client.rs`, ~l.889, `secure_tcp(&mut socket, &key)`), usar `secure_tcp_required`, que ya existe;
  - en `secure_connection`, si `sign_pk` es `None`, hacer `bail!` en lugar de continuar sin cifrar.
- **Compatibilidad (obligatorio según `AGENTS.md`, "Peer compatibility"):** con la opción desactivada no cambia nada. Activada, documenta qué servidores y equipos antiguos dejan de conectar. La prueba de extremo a extremo debe conectar contra una versión oficial antigua (1.2.3) con su SHA-256 fijado, en un runner de GitHub.
- **Interfaz:** fuera de alcance salvo que el usuario la pida. La opción se activa por config.
- **Test:** `secure_connection` con `signed_id_pk` vacío y la opción activa devuelve error. Usa los stubs de test que ya hay en `src/client.rs` (~l.5960-6090).

### 2.4 Aviso para IP directa (H1), en el cliente
- **Cambio:** una opción nueva, desactivada por defecto (por ejemplo `warn-direct-ip-insecure`). Cuando está activa, no se omite `confirm_insecure_connection` para `is_direct_ip_access` en:
  - `src/client/io_loop.rs` (~l.247);
  - `src/port_forward.rs` (~l.183 y ~l.436).
- Revisa también `src/server/connection/trusted_devices.rs:12`, que usa la misma condición, y decide si debe cambiar. Justifica la decisión.
- **Límite conocido:** el cambio solo avisa; no cifra.

---

## 4. Fase 3: cambios de protocolo (NO implementar)

Solo para documentar o proponer a upstream:
- cifrado para IP directa fijando la clave del equipo remoto en la primera conexión (*trust on first use*);
- derivación de clave lenta (Argon2) para la contraseña, que rompe el login con versiones antiguas;
- separar el root `--server` de la pantalla de login de Linux (`src/platform/linux.rs` ~l.1520-1566) de la transferencia de archivos.

## 5. Fase 4: reporte responsable

- **Redacta, pero no envíes,** un correo a RustDesk (dirección en `docs/SECURITY.md`) con H2 y H5: descripción, ubicación e impacto, sin exploit.
- **No abras issues públicos.** Entrega el borrador al usuario.
- Recomienda repetir la auditoría con `libs/hbb_common` descargado.

---

## 6. Informe final al usuario

Al terminar cada cambio, informa en español:
- qué se hizo;
- archivos tocados;
- superficie de regresión;
- tests ejecutados con su resultado real (o "no ejecutados" y por qué);
- límites conocidos;
- el siguiente paso propuesto.

Marca cada afirmación como medida, leída en el código (con su ubicación) o no comprobada.
