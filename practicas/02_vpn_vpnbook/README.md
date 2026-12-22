# Práctica 2 (T2) — Cliente VPN con OpenVPN y VPNBook en Ubuntu 22.04

> **Módulo:** Seguridad y Alta Disponibilidad (SAD) — 2.º ASIR · **UT2 · RA2**
> **Criterios de evaluación:** **CE b** (*Verificar el origen y la autenticidad de las aplicaciones instaladas*, `UT2_apuntes` §5 y §9.6) y **CE f** (*Cifrado, firmas y certificados digitales*, §9.5–9.7).
> **Origen integrado:** Repositorio [`vpnbookRepo`](https://github.com/Danielrm5/vpnbookRepo) (integrado y ampliado con el análisis crítico de seguridad de `UT2_apuntes.md.pdf` §9.7).

---

## Índice

1. [Recursos del repositorio](#1-recursos-del-repositorio)
2. [Fundamentos teóricos: VPN y OpenVPN](#2-fundamentos-teóricos-vpn-y-openvpn)
3. [Anatomía de los archivos `.ovpn` del paquete `vpnbook-openvpn-ca149.zip`](#3-anatomía-de-los-archivos-ovpn-del-paquete-vpnbook-openvpn-ca149zip)
4. [Desarrollo de la práctica: Capturas comentadas paso a paso](#4-desarrollo-de-la-práctica-capturas-comentadas-paso-a-paso)
   - [4.1. Selección de servidor y protocolo en VPNBook (`6.png`)](#41-selección-de-servidor-y-protocolo-en-vpnbook-6png)
   - [4.2. Obtención de credenciales de acceso (`7.png`)](#42-obtención-de-credenciales-de-acceso-7png)
   - [4.3. Importación y activación en Ubuntu mediante NetworkManager (`2.png`)](#43-importación-y-activación-en-ubuntu-mediante-networkmanager-2png)
   - [4.4. Inspección de identidad, pasarela y certificados TLS (`3.png`)](#44-inspección-de-identidad-pasarela-y-certificados-tls-3png)
   - [4.5. Verificación de la IP pública y de la interfaz virtual `tun3` (`1.png` y `8.png`)](#45-verificación-de-la-ip-pública-y-de-la-interfaz-virtual-tun3-1png-y-8png)
   - [4.6. Análisis de la tabla de enrutamiento (`5.png`)](#46-comparativa-y-análisis-de-la-tabla-de-enrutamiento-5png)
   - [4.7. Prueba de conectividad entre compañeros dentro del túnel (`ping con VPN a compañero.png`)](#47-prueba-de-conectividad-entre-compañeros-dentro-del-túnel-ping-con-vpn-a-compañeropng)
   - [4.8. Escaneo de puertos al compañero a través del túnel VPN (`11.png`)](#48-escaneo-de-puertos-al-compañero-a-través-del-túnel-vpn-11png)
   - [4.9. Reconexión, asignación dinámica de IP y desconexión (`9.png`, `9 nueva.png` y `10.png`)](#49-reconexión-asignación-dinámica-de-ip-y-desconexión-9png-9-nuevapng-y-10png)
5. [Conexión alternativa por terminal (CLI) según el laboratorio](#5-conexión-alternativa-por-terminal-cli-según-el-laboratorio)
6. [Análisis crítico de seguridad y confianza en el `.ovpn` (UT2 §9.7 · CE b)](#6-análisis-crítico-de-seguridad-y-confianza-en-el-ovpn-ut2-97--ce-b)
7. [Resolución de problemas comunes y comandos de referencia](#7-resolución-de-problemas-comunes-y-comandos-de-referencia)

---

## 1. Recursos del repositorio

| Recurso | Descripción |
| :--- | :--- |
| `Laboratorio_OpenVPN_Ubuntu_22.04.pdf` (en `vpnbookRepo`) | Documento teórico-práctico del laboratorio: arquitectura OpenVPN, directivas `.ovpn`, enrutamiento `def1`, análisis de logs y resolución de problemas. |
| `vpnbook-openvpn-ca149.zip` (en `vpnbookRepo`) | Paquete oficial de configuración para el servidor **Canada Server 1 (`ca149`)** con 4 variantes (TCP 443, TCP 80, UDP 25000, UDP 53). |
| [`capturas/`](capturas/) | Carpeta con las **12 capturas de pantalla reales** de la ejecución de la práctica en el equipo `2asird@pc204`. |
| [VPNBook OpenVPN](https://www.vpnbook.com/es/freevpn/openvpn) | Portal oficial de VPNBook desde donde se descargan los perfiles `.ovpn` y se consultan las credenciales vigentes. |

---

## 2. Fundamentos teóricos: VPN y OpenVPN

### ¿Qué es una VPN?
Una **Red Privada Virtual (VPN)** crea un túnel cifrado punto a punto entre un dispositivo cliente y un servidor remoto a través de una red pública no confiable (Internet). Sus objetivos principales son:
- **Confidencialidad:** cifrar todo el tráfico para evitar escuchas en redes locales o públicas.
- **Acceso remoto seguro:** permitir la conexión a redes corporativas o privadas como si el equipo estuviera físicamente en ellas.
- **Ocultación de IP y geolocalización:** sustituir la dirección IP pública del ISP por la del servidor VPN de salida.
- **Evasión de bloqueos y restricciones:** sortear cortafuegos restrictivos encapsulando el tráfico en puertos estándar (como TCP 80 o TCP 443).

### ¿Qué es OpenVPN?
**OpenVPN** es una solución VPN de código abierto que implementa túneles de **capa 2 (TAP)** o **capa 3 (TUN)** apoyándose en **OpenSSL** (TLS/SSL):
- Soporta tanto **UDP** (menor sobrecarga y mayor velocidad) como **TCP** (mayor fiabilidad y facilidad para atravesar firewalls que bloquean UDP).
- Permite autenticación mediante certificados X.509, usuario/contraseña o ambos métodos combinados (como hace VPNBook).
- Funciona en Linux, Windows, macOS, Android e iOS, tanto por línea de comandos (`openvpn`) como integrado en gestores gráficos como **NetworkManager**.

---

## 3. Anatomía de los archivos `.ovpn` del paquete `vpnbook-openvpn-ca149.zip`

El paquete contiene cuatro archivos de configuración para el servidor canadiense `144.217.253.149` (`ca149.vpnbook.com`). Cada archivo cambia el **protocolo**, el **puerto remoto** y el **nombre de interfaz virtual `tun`** asignado:

| Archivo dentro del `.zip` | `dev` | `proto` | `remote` (IP y Puerto) | Uso recomendado |
| :--- | :--- | :--- | :--- | :--- |
| `vpnbook-ca149-udp53.ovpn` | `tun0` | `udp` | `144.217.253.149 53` | Redes restringidas que permiten DNS (UDP 53). |
| `vpnbook-ca149-tcp443.ovpn` | `tun1` | `tcp` | `144.217.253.149 443` | Ideal para evadir cortafuegos (simula tráfico HTTPS). |
| `vpnbook-ca149-udp25000.ovpn` | `tun2` | `udp` | `144.217.253.149 25000` | Puerto alto UDP; mejor rendimiento en redes abiertas. |
| `vpnbook-ca149-tcp80.ovpn` | `tun3` | `tcp` | `144.217.253.149 80` | Alternativa TCP sobre puerto HTTP si el 443 está bloqueado. |

> **Observación clave:** En los archivos de VPNBook, la directiva `dev` viene numerada explícitamente (`tun0`, `tun1`, `tun2`, `tun3`). Por eso, al utilizar el perfil **`tcp80`**, el sistema crea la interfaz **`tun3`**, exactamente como se observa en las capturas de la práctica.

### Directivas principales de `vpnbook-ca149-tcp80.ovpn`

```ini
client
dev tun3
proto tcp
remote 144.217.253.149 80
resolv-retry infinite
nobind
persist-key
persist-tun
auth-user-pass
comp-lzo
verb 3
cipher AES-256-CBC
fast-io
pull
route-delay 2
redirect-gateway
```

| Directiva | Función técnica |
| :--- | :--- |
| `client` | Indica a OpenVPN que opera en modo cliente (no servidor). |
| `dev tun3` | Crea una interfaz virtual **TUN** (capa 3, enrutamiento IP). |
| `proto tcp` / `udp` | Protocolo de transporte del túnel. TCP garantiza entrega ordenada (útil tras firewalls); UDP evita *TCP-over-TCP*. |
| `remote <IP> <puerto>` | Dirección IP o dominio del servidor VPN y puerto destino. |
| `resolv-retry infinite` | Reintenta indefinidamente la resolución DNS del servidor si falla temporalmente. |
| `nobind` | No fija un puerto local concreto; el SO asigna uno efímero. |
| `persist-key` / `persist-tun` | Evitan recargar claves privadas o recrear `tun` ante reinicios de sesión. |
| `auth-user-pass` | Solicita usuario y contraseña de forma interactiva. |
| `comp-lzo` | Habilita compresión LZO *(desaconsejada por VORACLE; ver sección 6)*. |
| `cipher AES-256-CBC` | Cifrado simétrico heredado *(en OpenVPN 2.6+ se prefiere `AES-256-GCM`)*. |
| `pull` | Acepta directivas *push* enviadas por el servidor (IP, DNS, rutas). |
| `redirect-gateway` | Redirige todo el tráfico saliente a través del túnel VPN. |

Al final del archivo `.ovpn` se incrustan los tres bloques TLS: `<ca>` (`CN=vpnbook.com`), `<cert>` (`CN=client.vpnbook.com`) y `<key>` (clave privada RSA del cliente).

---

## 4. Desarrollo de la práctica: Capturas comentadas paso a paso

En la ejecución práctica se utilizó el servidor europeo **France Server 2 (`fr231.vpnbook.com`)** con **TCP 80**, importando el `.ovpn` en **NetworkManager** en el equipo `2asird@pc204`.

### 4.1. Selección de servidor y protocolo en VPNBook (`6.png`)

![Descarga de configuración en VPNBook](capturas/6.png)

Se selecciona **France Server 2 (`fr231.vpnbook.com`)** con protocolo **TCP 80** (*"Puerto HTTP: alternativa si el 443 está bloqueado"*). Elegir un servidor europeo reduce notablemente la latencia (*RTT*) frente a `ca149`, y usar TCP 80 permite atravesar cortafuegos restrictivos.

### 4.2. Obtención de credenciales de acceso (`7.png`)

![Credenciales VPN en VPNBook](capturas/7.png)

Credenciales universales vigentes en la realización: usuario **`vpnbook`** y contraseña **`94ewr2x`** (*Última actualización: Dec 8, 2026*). VPNBook rota periódicamente la contraseña cada 1–2 semanas; si aparece `AUTH_FAILED`, lo primero es comprobar la clave actual.

### 4.3. Importación y activación en Ubuntu mediante NetworkManager (`2.png`)

![Configuración de Red en Ubuntu con VPN activa](capturas/2.png)

Perfil **`vpnbook-fr231-tcp80`** importado vía **Configuración > Red > VPN (`+`) > Importar desde archivo...** y activado mediante `NetworkManager-openvpn`.

### 4.4. Inspección de identidad, pasarela y certificados TLS (`3.png`)

![Detalles de identidad de la conexión VPN en NetworkManager](capturas/3.png)

NetworkManager extrae automáticamente los bloques embebidos `<ca>`, `<cert>` y `<key>` en tres ficheros independientes dentro de `~/.cert/nm-openvpn/` (`vpnbook-fr231-tcp80-ca.pem`, `-cert.pem`, `-key.pem`) y apunta a la pasarela **`5.196.64.231:80`** con autenticación *Contraseña con certificados (TLS)*.

### 4.5. Verificación de la IP pública y de la interfaz virtual `tun3` (`1.png` y `8.png`)

![Verificación de IP pública y salida de ip a](capturas/1.png)

![Detalle ampliado de la interfaz tun3](capturas/8.png)

- `www.cual-es-mi-ip.net` confirma salida con la IP **`5.196.64.231`** (proveedor **OVHcloud**, Francia), idéntica a la pasarela de `3.png`.
- `ip a` muestra la interfaz virtual **`15: tun3`** (`POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP`, `mtu 1500`) con IP de cliente **`10.102.65.154`** y extremo remoto (*peer*) **`10.102.65.153/32`**.

### 4.6. Comparativa y análisis de la tabla de enrutamiento (`5.png`)

![Tabla de rutas con ip r](capturas/5.png)

```text
default via 10.102.65.153 dev tun3 proto static metric 50
default via 172.26.0.1 dev eno1 proto dhcp src 172.26.12.104 metric 100
default via 172.26.0.1 dev wlp2s0 proto dhcp src 172.26.10.104 metric 600
5.196.64.231 via 172.26.0.1 dev eno1 proto static metric 50
```

- NetworkManager añade una ruta `default` por `tun3` con **`metric 50`**, prioritaria frente a `eno1` (`metric 100`) y `wlp2s0` (`metric 600`).
- La ruta específica `/32` hacia **`5.196.64.231`** por `172.26.0.1 dev eno1` evita el bucle infinito de encapsulamiento.
- En modo CLI (`redirect-gateway def1`), OpenVPN mantiene la ruta `default` intacta y añade `0.0.0.0/1` y `128.0.0.0/1` por `tun`.

### 4.7. Prueba de conectividad entre compañeros dentro del túnel (`ping con VPN a compañero.png`)

![Ping a compañero conectado a la misma VPN](capturas/ping%20con%20VPN%20a%20compa%C3%B1ero.png)

- `ping 10.102.65.150`: **9/9 paquetes recibidos (`0% packet loss`)**, `ttl=63` (1 salto de enrutamiento: el servidor `fr231`), `rtt min/avg/max/mdev = 61.680/517.492/2002.581/661.180 ms`.
- Confirma comunicación cliente-a-cliente dentro de la subred del servidor y refleja la congestión/latencia puntual de TCP sobre un servidor gratuito compartido.

### 4.8. Escaneo de puertos al compañero a través del túnel VPN (`11.png`)

![Escaneo Nmap a través de la VPN hacia 10.102.65.150](capturas/11.png)

- `nmap -Pn 10.102.65.150` (Nmap 7.98) completado en `72.68 s`: **993 puertos filtrados** y **7 abiertos** (`22/tcp ssh`, `2222/tcp`, `3000/tcp`, `8000/tcp`, `8080/tcp`, `8081/tcp`, `8082/tcp`).
- **Implicación crítica de seguridad:** al permitir VPNBook el tráfico entre clientes de la misma subred virtual (`10.102.x.x`), cualquier usuario desconocido conectado al mismo servidor puede escanear tus puertos abiertos. Resulta imprescindible filtrar entradas por `tun3` con un cortafuegos local (`ufw`/`nftables`).

### 4.9. Reconexión, asignación dinámica de IP y desconexión (`9.png`, `9 nueva.png` y `10.png`)

![Estado de interfaces tras reconectar la VPN (16: tun3)](capturas/9.png)

![Menú rápido de Ubuntu con VPN activa (17: tun3)](capturas/9%20nueva.png)

![Desactivación de la VPN y desaparición de tun3](capturas/10.png)

- Al reconectar, el kernel incrementa el índice de interfaz (`15` → `16` → `17`) y el servidor asigna una nueva IP del pool (`10.102.64.170 peer 10.102.64.169/32`).
- Al desactivar el conmutador VPN en Ubuntu (`10.png`), `tun3` desaparece del kernel y el tráfico vuelve a salir por `eno1` (`metric 100`).

---

## 5. Conexión alternativa por terminal (CLI) según el laboratorio

```bash
sudo apt update && sudo apt install openvpn -y
unzip vpnbook-openvpn-ca149.zip && cd vpnbook-openvpn-ca149
sudo openvpn --config vpnbook-ca149-tcp80.ovpn
```

| Aspecto | CLI (`sudo openvpn --config ...`) | GUI (`NetworkManager`) |
| :--- | :--- | :--- |
| **Certificados** | Lee `<ca>`, `<cert>` y `<key>` del `.ovpn`. | Extrae a `.pem` en `~/.cert/nm-openvpn/` (`3.png`). |
| **Enrutamiento** | Añade `0.0.0.0/1` y `128.0.0.0/1`. | Añade `default` en `tun3` con `metric 50` (`5.png`). |
| **Logs** | En pantalla en tiempo real (`Initialization Sequence Completed`). | Vía `journalctl -u NetworkManager`. |

---

## 6. Análisis crítico de seguridad y confianza en el `.ovpn` (UT2 §9.7 · CE b)

Desde la perspectiva del **CE b** (*verificar origen y autenticidad del software*), un archivo `.ovpn` es un componente de confianza porque decide a qué servidor nos conectamos y qué certificados aceptamos. El análisis del perfil de VPNBook revela las siguientes debilidades respecto a un servidor propio con PKI (Práctica 3):

| Directiva / Característica | Estado en VPNBook | Riesgo / Impacto | Solución en producción (ver T3) |
| :--- | :--- | :--- | :--- |
| `cipher AES-256-CBC` | Presente (heredado) | Obsoleto; CBC requiere HMAC separado y es menos seguro/eficiente que AEAD. | `data-ciphers AES-256-GCM:CHACHA20-POLY1305`. |
| `comp-lzo` | Activada | Expone a ataques de canal lateral (**VORACLE**). | Eliminar compresión (`allow-compression no`). |
| `remote-cert-tls server` | **Ausente** | Sin exigir EKU `serverAuth`, cualquier cliente con certificado firmado por la misma CA podría suplantar al servidor (MitM). | Añadir `remote-cert-tls server`. |
| `<cert>` y `<key>` embebidos | **Compartidos públicamente** | Todo Internet tiene la misma clave privada de cliente: **no autentica a ningún usuario concreto**. | PKI propia con certificado único por cliente y CRL. |
| Credenciales web rotativas | Públicas | La contraseña `94ewr2x` es pública en la web; solo cifra el tramo hasta el servidor. | Certificados mutuos o 2FA + `auth-nocache`. |
| Aislamiento entre clientes | Deshabilitado | En `11.png` pudimos escanear al compañero `10.102.65.150` dentro del túnel. | Firewall local en `tun` y sin `client-to-client` si no procede. |

> **Conclusión CE b:** Una VPN gratuita traslada la confianza desde la red local al proveedor (VPNBook ve todo lo que salga en claro tras su servidor, como HTTP o DNS si no va cifrado). Es excelente para comprender el protocolo, pero en entornos profesionales debe desplegarse un **servidor OpenVPN propio con PKI y CRL** (documentado en la [Práctica 3](../03_servidor_openvpn_pki/README.md)).

---

## 7. Resolución de problemas comunes y comandos de referencia

- **Atascado en `UDPv4 link remote`:** puerto UDP bloqueado → usar `tcp80` o `tcp443`.
- **No aparece `tun3`:** sesión interrumpida o proceso colgado → `sudo killall openvpn`.
- **`ping 8.8.8.8` funciona pero no hay DNS:** revisar `resolvectl status` y probar `dig @8.8.8.8 google.com`.

```bash
ip a                              # Comprobar interfaz tun3
ip route                          # Revisar tabla de rutas y métricas
curl ifconfig.me                  # Confirmar IP pública de salida
sudo tcpdump -i tun3 -n           # Capturar tráfico dentro del túnel
```
