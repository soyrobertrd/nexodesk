# Borrador de reporte responsable (NO ENVIADO)

- **Destinatario (leído en `docs/SECURITY.md`):** `info@rustdesk.com`
- **No abrir issues públicos** en GitHub con estos hallazgos.
- **Alcance incluido:** H2 (degradación a texto plano en conexiones vía rendezvous) y H5 (crecimiento sin poda y ausencia de decaimiento en `LOGIN_FAILURES`), con descripción, ubicación en el commit `8cf22665d` e impacto, sin exploit.
- **Recomendación antes/después de enviar:** repetir la auditoría de seguridad con el submódulo `libs/hbb_common` descargado (`git submodule update --init --recursive`), ya que la revisión actual no pudo inspeccionar `libs/hbb_common` (red, cifrado base, `Config` y protobuf de rendezvous).

---

## Borrador de correo (en inglés, listo para revisar y enviar)

**To:** info@rustdesk.com  
**Subject:** [Security Report] Plaintext downgrade tolerance on rendezvous/peer handshake & unbounded `LOGIN_FAILURES` growth (`8cf22665d`)

Hello RustDesk Security Team,

During a static code review of `rustdesk/rustdesk` at commit `8cf22665d`, we identified two security-relevant issues that we would like to report responsibly. No exploit code was developed or tested, and no public issues have been opened.

---

### Finding 1: Plaintext downgrade tolerance on rendezvous TCP and peer handshakes (Medium)

**Locations (`8cf22665d`):**
- `src/common.rs`: `key_exchange` (~L2338–2404), `secure_tcp` (~L2406–2408), `secure_tcp_required` (~L2415–2425)
- `src/client.rs`: `Client::_start_inner` (~L889–893), `Client::request_relay` (~L1817–1819), `Client::secure_connection` (~L1655–1701)

**Description:**
1. When a client has a configured rendezvous public key (`!key.is_empty()`) and sends a token or switch code, `Client::_start_inner` (`src/client.rs` ~L889) and `Client::request_relay` (~L1818) call `secure_tcp(&mut socket, &key)`. Unlike `secure_tcp_required`, `secure_tcp` treats `key_exchange(...) -> Ok(false)` (e.g., if the server responds with an unexpected message or skips the key exchange) as `Ok(())` and proceeds to transmit the rendezvous request (including `token` / `switch_code`) in plaintext.
2. In `Client::secure_connection` (`src/client.rs` ~L1691–1700), if `signed_id_pk` is empty or fails signature verification under the configured server key (`sign_pk` is `None`), the client does not abort the handshake. Instead, it sends an empty `Message::new()` and returns `Ok(None)`, leaving the session unencrypted (`is_secured() == false`). Protection then relies solely on the user declining the "Insecure connection" confirmation dialog.

**Impact:**
An active on-path attacker (or a misconfigured/compromised rendezvous server) can strip the rendezvous key exchange and/or omit or corrupt `signed_id_pk`, downgrading a client that has an explicit server public key configured to unencrypted transport (exposing `token`/`switch_code` on the rendezvous TCP link, and exposing the remote session if the user clicks through the insecure-connection dialog).

**Suggested mitigation:**
Provide an opt-in client configuration option (e.g., `reject-insecure-connection`, disabled by default for backward compatibility with legacy servers/peers) that uses `secure_tcp_required` when a key is configured and fails closed (`bail!`) in `secure_connection` whenever `sign_pk` is `None`.

---

### Finding 2: `LOGIN_FAILURES` map is never pruned and password/2FA failure totals never decay (Low)

**Locations (`8cf22665d`):**
- `src/server/connection.rs`: `LOGIN_FAILURES` (~L196), `update_failure_with_scope` (~L4661–4706), `check_failure_with_scope` (~L4748–4838), `check_failure_ipv6_prefix` (~L4708–4741)

**Description:**
`LOGIN_FAILURES` maintains three `HashMap<String, (i32, i32, i32)>` buckets (`[0]` password, `[1]` 2FA, `[2]` ID whitelist). While bucket `[2]` decays entries after 10 minutes in `check_id_whitelist` (`decay_id_whitelist_failures`), buckets `[0]` and `[1]` only remove entries on a successful login (`remove == true` in `update_failure_with_scope`). Furthermore, none of the buckets prune stale entries belonging to other IP addresses or IPv6 prefixes.

**Impact:**
1. **Unbounded memory growth:** Repeated failed login attempts from many distinct IP addresses or IPv6 prefixes grow `LOGIN_FAILURES` indefinitely until the host process restarts.
2. **Permanent lockout of shared NAT IPs / IPv6 prefixes:** Once an address (or IPv6 `/64`, `/56`, `/48` prefix) accumulates >30 (or >60/80/100) failed attempts across any time span, it remains permanently blocked ("Too many wrong attempts") until the service restarts, because `check_failure_with_scope` rejects the connection before a legitimate user behind the same NAT can authenticate and clear the entry.

**Suggested mitigation:**
Apply a time-based decay window (e.g., 24 hours) for buckets `[0]` and `[1]` in `check_failure_with_scope` (reusing `decay_stale_failures`), and prune expired entries (`now.saturating_sub(entry.0) >= window`) under the existing lock in `update_failure_with_scope` when inserting new failures.

---

Please let us know if you need any additional details or would like to review minimal patches for either item.

Best regards,
<Tu nombre / contacto>
