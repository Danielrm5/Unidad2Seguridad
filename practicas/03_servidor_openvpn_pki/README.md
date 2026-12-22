# Práctica 3 (T3) — Servidor OpenVPN propio con PKI Easy-RSA, `tls-crypt` y CRL

> **Módulo:** Seguridad y Alta Disponibilidad (SAD) — 2.º ASIR · **UT2 · RA2**
> **Criterios de evaluación:** **CE f** (*Cifrado, firmas y certificados digitales — PKI mutua, `remote-cert-tls server`, CRL*) y **CE h** (*Inventariar y controlar servicios de red — UFW mínimo, NAT, `status.log`*).
> **Nota sobre `OpenvpnAWS.txt`:** El archivo `C:\Users\Daniel\Downloads\Ut2.seguridad\OpenvpnAWS.txt` se encontró vacío (**0 bytes**), por lo que se ha implementado la práctica **T3 — Servidor OpenVPN con PKI propia Easy-RSA** descrita en `UT2_apuntes.md.pdf` §9.7 íntegramente en el laboratorio Proxmox VE.

---

## 1. Topología y arquitectura

| Componente | Contenedor / IP | Función |
| :--- | :--- | :--- |
| **Servidor OpenVPN + PKI** | `ut2-openvpn` (CT 403) · `192.168.0.203/24` | CA Easy-RSA (`ASIR-UT2-CA`), servidor UDP `1194`, `tls-crypt`, CRL, NAT `10.8.0.0/24` y cortafuegos UFW |
| **Cliente VPN** | `ut2-cliente-ap` (CT 405) · `192.168.0.205/24` | Perfiles inline `cliente1.ovpn` (válido) y `cliente2.ovpn` (revocado con CRL) |

---

## 2. Creación de la PKI propia con Easy-RSA y verificación X.509

Comandos ejecutados en `ut2-openvpn` (`/root/pki-vpn`):

```bash
make-cadir /root/pki-vpn && cd /root/pki-vpn
export EASYRSA_BATCH=1
EASYRSA_REQ_CN="ASIR-UT2-CA" ./easyrsa init-pki && ./easyrsa build-ca nopass
EASYRSA_REQ_CN="servidor-vpn" ./easyrsa gen-req servidor nopass && ./easyrsa sign-req server servidor
EASYRSA_REQ_CN="cliente1" ./easyrsa gen-req cliente1 nopass && ./easyrsa sign-req client cliente1
EASYRSA_REQ_CN="cliente2" ./easyrsa gen-req cliente2 nopass && ./easyrsa sign-req client cliente2
openvpn --genkey secret /etc/openvpn/server/ta.key
./easyrsa gen-crl
```

> **Buena práctica en producción (UT2 §9.7):** En un entorno real la CA raíz reside en una máquina separada y desconectada (*offline*) con contraseña robusta, nunca en el propio servidor VPN expuesto a Internet.

- `openssl x509 -ext extendedKeyUsage` confirma **`TLS Web Server Authentication`** (`serverAuth`) en `servidor.crt`, imprescindible para que `remote-cert-tls server` bloquee la suplantación por otros clientes de la misma CA.
- `openssl verify -CAfile ca.crt cliente1.crt` devuelve **`OK`**.
- Permisos aplicados: `600` en `servidor.key` y `ta.key`; `644` en `ca.crt`, `servidor.crt` y `crl.pem` (necesario para lectura tras bajar privilegios a `user nobody`).

![PKI Easy-RSA y verificación X.509 con OpenSSL](capturas/01_pki_easyrsa_certificados.png)

---

## 3. Configuración endurecida del servidor, NAT y UFW

### `/etc/openvpn/server/server.conf`

```ini
port 1194
proto udp
dev tun
ca ca.crt
cert servidor.crt
key servidor.key
dh none
tls-crypt ta.key
crl-verify crl.pem
topology subnet
server 10.8.0.0 255.255.255.0
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
data-ciphers AES-256-GCM:CHACHA20-POLY1305
tls-version-min 1.2
keepalive 10 120
user nobody
group nogroup
persist-key
persist-tun
status /var/log/openvpn/status.log
verb 3
```

| Directiva de seguridad | Propósito |
| :--- | :--- |
| `data-ciphers AES-256-GCM:CHACHA20-POLY1305` | Cifrado AEAD moderno (sustituye al obsoleto `AES-256-CBC` de VPNBook). |
| `dh none` | Intercambio ECDHE moderno sin parámetros DH estáticos. |
| `tls-crypt ta.key` | Firma y cifra el canal de control: oculta el servidor ante escaneos y frena DoS. |
| `crl-verify crl.pem` | Comprueba cada certificado de cliente frente a la lista de revocación. |
| `tls-version-min 1.2` | Impide degradaciones a TLS 1.0/1.1. |
| `user nobody` / `group nogroup` | Principio de mínimo privilegio tras inicializar `tun0`. |

- **NAT:** `net.ipv4.ip_forward=1` y regla `iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE`.
- **UFW:** política por defecto `deny incoming`, abiertos únicamente **`22/tcp`** (administración) y **`1194/udp`** (OpenVPN), con `DEFAULT_FORWARD_POLICY="ACCEPT"`.

![Servidor OpenVPN, NAT y cortafuegos UFW](capturas/02_server_conf_ufw_nat.png)

---

## 4. Conexión de `cliente1.ovpn`, rutas `def1` y estado del servidor

El perfil `cliente1.ovpn` incluye `remote-cert-tls server`, `data-ciphers AES-256-GCM:CHACHA20-POLY1305`, `tls-version-min 1.2`, `auth-nocache` y los bloques inline `<ca>`, `<cert>`, `<key>` y `<tls-crypt>`.

- **Negociación:** `TLSv1.3` en el canal de control, `AES-256-GCM` en el canal de datos y **`Initialization Sequence Completed`**.
- **Interfaz y rutas `def1`:** se crea `tun0` (`10.8.0.2/24`) y se inyectan **`0.0.0.0/1`** y **`128.0.0.0/1`** vía `10.8.0.1` (manteniendo intacta la ruta `default` física) más la ruta `/32` hacia `192.168.0.203` para evitar bucles.
- **Conectividad:** `ping -c 3 10.8.0.1` con `0%` pérdida y salida a Internet enrutada a través del túnel.

![Conexión cliente1.ovpn TLSv1.3 y AES-256-GCM](capturas/03_cliente1_conexion_tun0.png)

![Interfaz tun0, rutas def1 y conectividad](capturas/04_rutas_def1_y_conectividad.png)

![Registro de estado /var/log/openvpn/status.log en servidor](capturas/05_server_status_log.png)

---

## 5. Prueba de revocación mediante CRL (`cliente2`)

Para expulsar a un usuario comprometido sin regenerar la CA ni los certificados del resto de clientes:

```bash
cd /root/pki-vpn
EASYRSA_BATCH=1 ./easyrsa revoke cliente2
EASYRSA_BATCH=1 ./easyrsa gen-crl
cp pki/crl.pem /etc/openvpn/server/crl.pem && chmod 644 /etc/openvpn/server/crl.pem
```

Al intentar conectar `cliente2.ovpn` desde `ut2-cliente-ap`, el servidor `ut2-openvpn` rechaza la sesión inmediatamente con **`CRL CHECK FAILED: ... cliente2 is REVOKED`**.

![Revocación de cliente2 mediante CRL y rechazo en servidor](capturas/06_revocacion_crl_cliente2.png)

---

## 6. Comparativa frente a VPNBook (T2) y Ficha de inventario

| Aspecto | T2 · VPNBook (gratuito) | T3 · OpenVPN propio en Proxmox |
| :--- | :--- | :--- |
| **Certificado de cliente** | Compartido por todo Internet | Único por usuario (`cliente1`, `cliente2`) |
| **Cifrado de datos** | `AES-256-CBC` (heredado) | `AES-256-GCM` / `CHACHA20-POLY1305` (AEAD) |
| **Compresión** | `comp-lzo` (riesgo VORACLE) | Sin compresión |
| **Verificación servidor** | Sin `remote-cert-tls server` | `remote-cert-tls server` + `tls-crypt` |
| **Revocación** | Imposible individualmente | CRL operativa (`crl-verify crl.pem`) |

| Campo de inventario (§12.6) | Valor |
| :--- | :--- |
| **Servicio y software** | OpenVPN Server (Debian 13) + Easy-RSA PKI |
| **Equipo / IP** | `ut2-openvpn` (CT 403) · `192.168.0.203` (red VPN `10.8.0.0/24`) |
| **Puerto y protocolo** | `1194/UDP` (y `22/TCP` gestión) |
| **Exposición / Firewall** | UFW activo: `deny incoming`, permitidos `22/tcp` y `1194/udp` |
| **Autenticación / Cifrado** | Certificados mutuos X.509 + `tls-crypt` + `AES-256-GCM` + CRL |
| **Responsable / Revisión** | Daniel (2.º ASIR) · 22/12/2026 |
