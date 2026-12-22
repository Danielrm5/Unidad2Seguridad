# Práctica 4 (T4) — Autenticación 802.1X WPA2-Enterprise con FreeRADIUS

> **Módulo:** Seguridad y Alta Disponibilidad (SAD) — 2.º ASIR · **UT2 · RA2**
> **Criterios de evaluación:** **CE f** (túnel TLS PEAP, claves MS-MPPE, `Message-Authenticator`), **CE g** (evaluación de seguridad inalámbrica WPA2-Enterprise / 802.1X) y **CE h** (inventario y control del servicio RADIUS).
> **Entorno real en Proxmox VE:**
> - **Servidor FreeRADIUS (`ut2-radius`, CT 404):** `192.168.0.204/24` (UDP `1812` auth / `1813` acct)
> - **Access Point / Autenticador + Cliente WiFi (`ut2-cliente-ap`, CT 405):** `192.168.0.205/24` + **dos radios WiFi 802.11 simuladas (`wlan0` AP y `wlan1` STA)** creadas con el módulo de kernel **`mac80211_hwsim`** en Proxmox (`hostapd` + `dnsmasq` + `wpa_supplicant`).

---

## 1. Arquitectura y credenciales del laboratorio

```text
[Suplicante: wlan1]        [Autenticador / NAS: wlan0]          [Servidor AAA: CT 404]
wpa_supplicant             hostapd + dnsmasq (10.10.0.1/24)     FreeRADIUS 3.2.7
PEAP + MSCHAPv2 ──EAPOL──► IP origen: 192.168.0.205 ──UDP 1812/1813──► 192.168.0.204
(alumno1 / asir2024)       (SSID: ASIR-LAB-8021X)               (shared secret: radius-secret-123)
```

| Credencial | Valor | Dónde se configura | Quién la conoce | Qué protege |
| :--- | :--- | :--- | :--- | :--- |
| **Shared secret RADIUS** | `radius-secret-123` | `hostapd.conf` y `clients.conf` (`hostapd-ap`) | AP y servidor (nunca usuario) | Integridad de paquetes RADIUS (BlastRADIUS) y claves MS-MPPE |
| **Usuarios base** | `alumno1`/`asir2024`, `profesor1`/`prof2024`, `testing`/`test2024` | `/etc/freeradius/3.0/mods-config/files/authorize` | Usuario y servidor | Acceso individual |
| **Usuarios Ejercicio 1** | `alumno2`/`asir2025`, `alumno3`/`asir2026`, `admin_asir`/`admin2026` | `/etc/freeradius/3.0/mods-config/files/authorize` | Usuario y servidor | Acceso y `Reply-Message` personalizado |
| **Secret de `localhost`** | `testing123` | `clients.conf` (cliente `localhost`) | Solo `ut2-radius` | Pruebas locales con `radtest` |

---

## 2. Configuración de FreeRADIUS (`ut2-radius`, CT 404)

- **`/etc/freeradius/3.0/clients.conf`:** añadido cliente `hostapd-ap` con `ipaddr = 192.168.0.205`, `secret = radius-secret-123` y **`require_message_authenticator = yes`** (mitigación CVE-2024-3596 **BlastRADIUS**).
- **`/etc/freeradius/3.0/mods-available/eap`:** `default_eap_type = peap`.
- **`/etc/freeradius/3.0/sites-enabled/inner-tunnel`:** habilitada la copia `update { &outer.session-state: += &reply: }` (§5.6) para propagar `Reply-Message` al `Access-Accept` exterior.
- **`radtest alumno1 asir2024 localhost 0 testing123`:** devuelve **`Access-Accept`** con `Message-Authenticator` y `Reply-Message = "Bienvenido alumno1 a ASIR-LAB-8021X"`.

![FreeRADIUS 3.2.7 activo y radtest local](capturas/01_freeradius_config_radtest_local.png)

---

## 3. Configuración del Access Point (`hostapd` + `dnsmasq` sobre `mac80211_hwsim`)

- Cargado `modprobe mac80211_hwsim radios=2` en el nodo Proxmox y movidas ambas PHYs al *netns* de CT 405 (`wlan0` para el AP, `wlan1` para el suplicante).
- `/etc/hostapd/hostapd.conf`: `ssid=ASIR-LAB-8021X`, `wpa=2`, `wpa_key_mgmt=WPA-EAP`, `rsn_pairwise=CCMP`, `ieee8021x=1`, `own_ip_addr=192.168.0.205`, servidor RADIUS `192.168.0.204` (`1812`/`1813`).
- `/etc/dnsmasq.conf`: rango DHCP `10.10.0.10–100`, puerta `10.10.0.1`, DNS `8.8.8.8,8.8.4.4`, `log-dhcp`, más NAT `MASQUERADE` en `eth0`.

![hostapd, dnsmasq e interfaz WiFi wlan0 en modo AP](capturas/02_ap_hostapd_dnsmasq_iw.png)

---

## 4. Ejercicios prácticos (1–4)

### 4.1. Ejercicio 1 — Gestión de usuarios y `radtest` remoto

Creados 3 usuarios nuevos (`alumno2`, `alumno3`, `admin_asir`) y probados junto a los 3 base desde `ut2-cliente-ap` (`192.168.0.205`) usando `radius-secret-123`. Los 6 reciben **`Access-Accept`** con su `Reply-Message` personalizado; `alumno1` con contraseña errónea recibe **`Access-Reject`**.

![Ejercicio 1: Pruebas radtest remotas con usuarios base, 3 nuevos y rechazo](capturas/03_ejercicio1_usuarios_radtest_remoto.png)

### 4.2. Conexión de cliente WiFi WPA2-Enterprise (`PEAP + MSCHAPv2`) y DHCP

`wpa_supplicant` en `wlan1` se autentica con `alumno1` / `asir2024` mediante `PEAP` + `MSCHAPV2`, obtiene concesión DHCP de `dnsmasq` en `10.10.0.0/24` y dispone de conectividad hacia el AP (`10.10.0.1`) y hacia Internet (`8.8.8.8`).

![Cliente WiFi WPA2-Enterprise autenticado, DHCP y conectividad](capturas/04_cliente_wifi_wpa2_enterprise_dhcp.png)

### 4.3. Ejercicio 2 — Análisis de tráfico RADIUS con `tcpdump` y `tshark`

Captura en `eth0` (`udp port 1812 or udp port 1813` → `/tmp/radius.pcap`) inspeccionada con `tshark`. Se observan los paquetes `Access-Request`, `Access-Challenge` y `Access-Accept` con **`User-Name`**, **`NAS-IP-Address`**, **`EAP-Message`**, **`Message-Authenticator`** y claves **`MS-MPPE-Recv-Key` / `MS-MPPE-Send-Key`** (nunca la contraseña en claro, ya que viaja dentro del túnel TLS de PEAP).

![Ejercicio 2: Captura y atributos RADIUS con tshark](capturas/05_ejercicio2_captura_radius_tshark.png)

### 4.4. Ejercicio 3 — Shared secret incorrecto

Al enviar una petición con `secret-equivocado`, FreeRADIUS en modo depuración (`freeradius -X`) detecta **`invalid Message-Authenticator! (Shared secret is incorrect.)`** y **descarta el paquete sin responder**. El cliente ve un **timeout** (no un `Access-Reject`) porque el servidor no puede confiar en la autenticidad del origen ni cifrar una respuesta válida con una clave compartida distinta.

![Ejercicio 3: Shared secret incorrecto y freeradius -X](capturas/06_ejercicio3_shared_secret_incorrecto.png)

### 4.5. Ejercicio 4 — Guía rápida de troubleshooting

| Fallo simulado | Síntoma observado | Comando de diagnóstico |
| :--- | :--- | :--- |
| `dnsmasq` detenido | WiFi conecta (EAP-Success) pero no recibe IP | `systemctl status dnsmasq`, `journalctl -u dnsmasq` |
| Puerto `1812/udp` bloqueado | Timeout en autenticación | `ufw status` / `nft list ruleset`, `radtest` remoto |
| IP distinta en `clients.conf` | `Ignoring request from unknown client` | `freeradius -X` y `ip route get 192.168.0.204` |
| `ip_forward=0` | Llega a `10.10.0.1` pero no a `8.8.8.8` | `sysctl net.ipv4.ip_forward` e `iptables -t nat -L` |
| Contraseña incorrecta | `Received Access-Reject` (`MS-CHAP2-Response is incorrect`) | Revisar `/etc/freeradius/3.0/users` |
| `Reply-Message` sin sangrar | FreeRADIUS no arranca por error de sintaxis | `freeradius -XC` |

> **Nota de seguridad (CE g · UT2 §11.5):** En entornos reales es **obligatorio** instalar la CA propia en los clientes (ampliación §9.1) y activar la validación del certificado del servidor en PEAP para impedir ataques de **gemelo malvado (*evil twin*)**.

---

## 5. Ficha de inventario de FreeRADIUS (§12.6)

| Campo | Valor |
| :--- | :--- |
| **Servicio y software** | FreeRADIUS `3.2.7` (Debian 13) |
| **Equipo / IP** | `ut2-radius` (CT 404) · `192.168.0.204/24` |
| **Puertos y protocolo** | `1812/UDP` (autenticación) · `1813/UDP` (accounting) |
| **Exposición** | Exclusivamente al NAS autorizado `hostapd-ap` (`192.168.0.205`) en `clients.conf` |
| **Autenticación / Cifrado** | PEAP (TLS) + MSCHAPv2; `require_message_authenticator = yes` (BlastRADIUS) |
| **Justificación** | Servidor AAA centralizado para la red inalámbrica 802.1X `ASIR-LAB-8021X` |
| **Responsable / Revisión** | Daniel (2.º ASIR) · 22/12/2026 |
