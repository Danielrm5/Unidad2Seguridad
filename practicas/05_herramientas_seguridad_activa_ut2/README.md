# Práctica 5 (T5) — Herramientas de Seguridad Activa (`UT2_apuntes.md.pdf`)

> **Módulo:** Seguridad y Alta Disponibilidad (SAD) — 2.º ASIR · **UT2 · RA2**
> **Criterios de evaluación:** **CE a** (amenazas lógicas), **CE b** (origen y autenticidad), **CE c** (anatomía de ataques), **CE d** (malware), **CE e** (detección), **CE f** (firma y certificados), **CE h** (inventario y control) y **CE i** (IDS/IPS).
> **Contenedor de ejecución:** `ut2-cliente-ap` (CT 405 · `192.168.0.205/24`, Debian 13) en Proxmox VE `192.168.0.50`.

---

## 1. Marco teórico resumido (UT2 §2–§4 · CE a, c, d)

- **Clasificación por efecto (CIDAN):** **Interrupción** (Disponibilidad: DoS, ransomware), **Interceptación** (Confidencialidad: sniffing, keylogger), **Modificación** (Integridad: MitM, SQLi) y **Fabricación** (Autenticidad: phishing, AP falso).
- **Cyber Kill Chain (7 fases):** Reconocimiento → Preparación → Entrega → Explotación → Instalación → Mando y control (C2) → Acciones sobre el objetivo. Cortar cualquier eslabón detiene el ataque.
- **Ciclo de seguridad activa:** Conocer → Prevenir → Detectar → Responder.

---

## 2. Origen y autenticidad del software (UT2 §5 · CE b)

- Verificado el formato **deb822** en `/etc/apt/sources.list.d/debian.sources` con **`Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg`** (la cadena de confianza APT valida `InRelease` → `Packages` → `.deb` sin recurrir a `[trusted=yes]` ni al obsoleto `apt-key`).
- Ejecutado **`dpkg --verify`** (solo muestra ficheros de configuración adaptados por el laboratorio como `/etc/dnsmasq.conf`; ningún binario del sistema alterado) y **`sha512sum /usr/bin/ls`**.

![APT Signed-By, dpkg --verify y SHA-512](capturas/01_integridad_software_apt_dpkg.png)

---

## 3. Firma digital RSA-3072/SHA-256 y certificados X.509 (UT2 §8.7 · CE f)

- Generado par de claves **RSA 3072 bits** (`ana.key` / `ana.pub`), firmado `acta.txt` con SHA-256:
  - Documento íntegro → **`Verified OK`**.
  - Tras alterar una sola línea → **`Verification failure`** (demuestra integridad y autenticidad).
- Generado certificado X.509 autofirmado para `CN=srv.asir.local` con SAN `DNS:srv.asir.local` e inspeccionada su huella SHA-256 para verificación por canal secundario (TOFU).

![Firma digital RSA-3072/SHA-256 y certificado X.509](capturas/02_openssl_firma_y_x509.png)

---

## 4. Detección de malware con ClamAV y prueba segura EICAR (UT2 §6.3 · CE d, e)

- Base de firmas actualizada mediante `freshclam` (**`3.628.217` firmas**: `daily.cvd`, `main.cvd` y `bytecode.cvd`).
- Creado el fichero de prueba inofensivo **`/tmp/eicar.com`** y analizado con `clamscan`: detección confirmada **`/tmp/eicar.com: Eicar-Test-Signature FOUND`** (`Infected files: 1`).

![ClamAV actualizando firmas y detectando EICAR](capturas/03_clamav_eicar.png)

---

## 5. Protección activa con `fail2ban` e integridad FIM con `AIDE` (UT2 §6.4–6.5 · CE e)

- **`fail2ban`:** configurado `/etc/fail2ban/jail.local` con `backend = systemd` (Debian 13 registra en `journald`), `bantime = 1h`, `findtime = 10m`, `maxretry = 5`, `ignoreip = 127.0.0.1/8 192.168.0.0/24` y jail `[sshd] enabled = true`. Verificado con `fail2ban-client status sshd`.
- **`AIDE` (HIDS de integridad):** creada base de datos de referencia sobre `/tmp/aide_watch/confidencial.txt`, comprobado estado limpio y posteriormente alterado el fichero; AIDE reporta la modificación en sus hashes criptográficos.

![fail2ban sshd activo y detección de cambios con AIDE](capturas/04_fail2ban_y_aide.png)

---

## 6. Detección de intrusiones en red con Suricata NIDS (UT2 §7.7 · CE i)

- **Suricata 7.0.10** actualizado con **`suricata-update`** (**`69.744` reglas cargadas, `53.759` habilitadas**).
- Configurado `HOME_NET: "[192.168.0.0/24]"` y añadida la regla propia en `local.rules`:
  ```suricata
  alert tcp any any -> $HOME_NET 22 (msg:"Intento de conexion SSH entrante"; flow:to_server; flags:S; sid:1000001; rev:1;)
  ```
- *(Nota: el dominio externo `testmynids.org` aparece actualmente aparcado en venta, por lo que la alerta se dispara contra `192.168.0.205:22` desde `ut2-bastion` para verificar la regla propia `sid:1000001` en `/var/log/suricata/fast.log`.)*

![Suricata NIDS 7.0.10 y alerta en fast.log](capturas/05_suricata_nids_alerta.png)

---

## 7. Inventario y control de servicios (UT2 §12 · CE h)

- Inventario local (`ss -tulpn`) en `ut2-cliente-ap` y escaneo de verificación de servicios (`nmap -Pn -sV -p 22,80,1194,1812,1813`) sobre los 4 contenedores accesibles en `vmbr0` (`192.168.0.201`, `.203`, `.204`, `.205`).
- `ut2-interno` (`10.20.0.20`) permanece **completamente aislado** en `vmbr1` y no es alcanzable desde la red local.
- Los puertos UDP `1194` (OpenVPN en `.203`) y `1812`/`1813` (FreeRADIUS en `.204`) se verificaron por `ss -tulpn` y pruebas de protocolo reales en T3 y T4 (en el escaneo TCP aparecen como `closed`).

![Inventario local ss -tulpn y escaneo nmap -sV](capturas/06_inventario_ss_nmap_proxmox.png)

![Estado final de los contenedores LXC en Proxmox VE](capturas/00_proxmox_infraestructura.png)
