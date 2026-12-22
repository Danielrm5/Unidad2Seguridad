# Unidad 2 — Seguridad Activa: Amenazas y Contramedidas (2.º ASIR)

Documentación técnica ordenada de **todas las prácticas y apuntes de la Unidad 2 (UT2 · RA2)** del módulo **Seguridad y Alta Disponibilidad (SAD)** de **2.º ASIR**, desplegadas y verificadas sobre un laboratorio real en **Proxmox VE 9.1.1 (`192.168.0.50`)** con contenedores **Debian 13 LXC**.

> **PDF conjunto de todas las prácticas:** [`UT2_Seguridad_Activa_Practicas_Completas.pdf`](UT2_Seguridad_Activa_Practicas_Completas.pdf)

---

## Índice Ordenado de Prácticas

| Orden | Práctica | Documento | Criterios (RA2) | Entorno de ejecución |
| :---: | :--- | :--- | :---: | :--- |
| **1** | **T1 · Túneles SSH (`-L`, `-R`, `-D`)** | [`practicas/01_tuneles_ssh/README.md`](practicas/01_tuneles_ssh/README.md) | CE c, f, h | Proxmox (`ut2-bastion` CT 401, `ut2-interno` CT 402, `ut2-cliente-ap` CT 405) + Windows PC + Chrome |
| **2** | **T2 · Cliente VPN con OpenVPN y VPNBook** | [`practicas/02_vpn_vpnbook/README.md`](practicas/02_vpn_vpnbook/README.md) | CE b, f | Integrado desde [`vpnbookRepo`](https://github.com/Danielrm5/vpnbookRepo) (`2asird@pc204`, Ubuntu 22.04 + NetworkManager) |
| **3** | **T3 · Servidor OpenVPN con PKI Easy-RSA y CRL** | [`practicas/03_servidor_openvpn_pki/README.md`](practicas/03_servidor_openvpn_pki/README.md) | CE f, h | Proxmox (`ut2-openvpn` CT 403 + cliente `ut2-cliente-ap` CT 405) |
| **4** | **T4 · Autenticación 802.1X WPA2-Enterprise (FreeRADIUS)** | [`practicas/04_8021x_freeradius/README.md`](practicas/04_8021x_freeradius/README.md) | CE f, g, h | Proxmox (`ut2-radius` CT 404 + AP/Supplicant `ut2-cliente-ap` CT 405 con `mac80211_hwsim`) |
| **5** | **T5 · Herramientas de Seguridad Activa (UT2 Apuntes)** | [`practicas/05_herramientas_seguridad_activa_ut2/README.md`](practicas/05_herramientas_seguridad_activa_ut2/README.md) | CE a–i | Proxmox (`ut2-cliente-ap` CT 405: APT/dpkg, OpenSSL, ClamAV, fail2ban, AIDE, Suricata, Nmap) |

---

## Arquitectura del Laboratorio Proxmox VE

```text
                       LAN (vmbr0: 192.168.0.0/24 · gw 192.168.0.1)
    ┌───────────────────────┬────────────────────┬────────────────────┬──────────────────────┐
    │                       │                    │                    │                      │
[Proxmox VE]        [CT 401 ut2-bastion] [CT 403 ut2-openvpn] [CT 404 ut2-radius]  [CT 405 ut2-cliente-ap]
192.168.0.50         192.168.0.201/24     192.168.0.203/24     192.168.0.204/24     192.168.0.205/24
(PC Windows .73)     T1 Bastión SSH       T3 OpenVPN + PKI     T4 FreeRADIUS        T3 Cliente VPN (tun0)
                     nginx 127.0.0.1:80   UDP 1194 + CRL       UDP 1812/1813        T4 AP hostapd + STA
                            │             UFW + NAT 10.8.0.0/24                     T5 ClamAV/fail2ban/
                 vmbr1 (10.20.0.0/24)                                               AIDE/Suricata/nmap
                            │
                     [CT 402 ut2-interno]
                      10.20.0.20/24
                      T1 Instancia B (aislada, iptables solo desde 10.20.0.10)
```

| CTID | Hostname | IP / Bridge | Rol |
| :---: | :--- | :--- | :--- |
| `401` | `ut2-bastion` | `vmbr0`: `192.168.0.201/24` · `vmbr1`: `10.20.0.10/24` | T1 Instancia A (bastión SSH + nginx loopback) |
| `402` | `ut2-interno` | `vmbr1`: `10.20.0.20/24` (gw `10.20.0.10`) | T1 Instancia B (red interna privada + nginx) |
| `403` | `ut2-openvpn` | `vmbr0`: `192.168.0.203/24` | T3 Servidor OpenVPN + Easy-RSA PKI + CRL + UFW + NAT |
| `404` | `ut2-radius` | `vmbr0`: `192.168.0.204/24` | T4 Servidor FreeRADIUS 3.2.7 |
| `405` | `ut2-cliente-ap` | `vmbr0`: `192.168.0.205/24` + `wlan0`/`wlan1` (`mac80211_hwsim`) | T3 Cliente VPN + T4 AP/Cliente 802.1X + T5 Seguridad Activa |

![Infraestructura Proxmox VE CT 401-405](practicas/05_herramientas_seguridad_activa_ut2/capturas/00_proxmox_infraestructura.png)

---

## Integración del repositorio `vpnbookRepo` (Práctica 2 · T2)

Se ha integrado íntegramente el trabajo realizado en **[`Danielrm5/vpnbookRepo`](https://github.com/Danielrm5/vpnbookRepo)** dentro de [`practicas/02_vpn_vpnbook/`](practicas/02_vpn_vpnbook/README.md) junto con sus **12 capturas de pantalla reales**:

- **Servidor y protocolo:** **France Server 2 (`fr231.vpnbook.com`, `5.196.64.231`)** sobre **TCP 80** (alternativa para atravesar cortafuegos restrictivos).
- **Credenciales rotativas:** usuario `vpnbook`, contraseña vigente en la captura `94ewr2x` (`7.png`).
- **Configuración en Ubuntu 22.04:** importación del perfil `.ovpn` en **NetworkManager**, que extrae automáticamente los bloques `<ca>`, `<cert>` y `<key>` a ficheros `.pem` en `~/.cert/nm-openvpn/` (`2.png`, `3.png`).
- **Verificación de salida y túnel:** IP pública cambiada a **`5.196.64.231` (OVHcloud)** (`1.png`), interfaz virtual **`tun3`** (`10.102.65.154 peer 10.102.65.153/32`, `8.png`) y tabla de rutas con `default via 10.102.65.153 dev tun3 metric 50` más excepción `/32` hacia el servidor VPN (`5.png`).
- **Pruebas entre clientes:** `ping 10.102.65.150` con `0%` pérdida y `ttl=63` (1 salto en `fr231`), y escaneo **`nmap -Pn 10.102.65.150`** que revela **7 puertos abiertos** (`22`, `2222`, `3000`, `8000`, `8080–8082`) y **993 filtrados**, evidenciando el riesgo de no aislar clientes en VPN gratuitas compartidas (`11.png`).
- **Reconexión y desconexión:** reasignación dinámica (`10.102.64.170/30`, incremento de índice `tun3` `15→16→17`) y eliminación limpia al desactivar (`9.png`, `9 nueva.png`, `10.png`).
- **Análisis crítico CE b (`UT2_apuntes` §9.7):** evaluación de `AES-256-CBC`, `comp-lzo` (VORACLE), ausencia de `remote-cert-tls server` y certificados/claves cliente compartidos públicamente, en contraste con la **Práctica 3 (servidor OpenVPN propio con PKI y CRL)**.

---

## Mapa de Criterios de Evaluación (RA2)

| CE | Criterio de evaluación | Dónde se demuestra |
| :---: | :--- | :--- |
| **a** | Clasificar amenazas lógicas contra un sistema informático | T5 (resumen UT2 §2) |
| **b** | Verificar origen y autenticidad del software instalado | T2 (auditoría `.ovpn` VPNBook), T5 (APT `Signed-By`, `dpkg --verify`, SHA-512) |
| **c** | Identificar anatomía de ataques y medidas preventivas | T1 (fuga DNS, `-R` como evasión perimetral), T5 (Kill Chain) |
| **d** | Analizar amenazas, ataques y software malicioso | T5 (ClamAV + EICAR) |
| **e** | Implantar aplicaciones para detección de amenazas | T5 (ClamAV, fail2ban, AIDE) |
| **f** | Utilizar cifrado, firmas y certificados digitales | T1 (SSH TOFU/túneles), T2 (TLS VPNBook), T3 (PKI Easy-RSA + CRL), T4 (PEAP), T5 (OpenSSL) |
| **g** | Evaluar seguridad de redes inalámbricas | T4 (802.1X WPA2-Enterprise, PEAP-MSCHAPv2, RADIUS) |
| **h** | Inventariar y controlar servicios de red | T1 (`sshd` endurecido, `ss` vs `nmap`, ficha SSH), T3 (UFW), T4 (ficha RADIUS), T5 (`nmap -sV`) |
| **i** | Describir sistemas de detección de intrusiones (IDS/IPS) | T5 (Suricata NIDS + `local.rules` + `fast.log`) |

---

## Estructura del Repositorio

```text
Unidad2Seguridad/
├── README.md
├── UT2_Seguridad_Activa_Practicas_Completas.pdf
└── practicas/
    ├── 01_tuneles_ssh/
    │   ├── README.md
    │   └── capturas/          (10 PNG: 4 capturas Chrome reales + 6 terminales)
    ├── 02_vpn_vpnbook/
    │   ├── README.md
    │   └── capturas/          (12 PNG integrados desde vpnbookRepo)
    ├── 03_servidor_openvpn_pki/
    │   ├── README.md
    │   └── capturas/          (6 PNG reales Proxmox)
    ├── 04_8021x_freeradius/
    │   ├── README.md
    │   └── capturas/          (6 PNG reales Proxmox)
    └── 05_herramientas_seguridad_activa_ut2/
        ├── README.md
        └── capturas/          (7 PNG reales Proxmox + infraestructura)
```
