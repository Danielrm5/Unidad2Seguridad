# Práctica 1 (T1) — Túneles SSH (`-L`, `-R` y `-D`)

> **Módulo:** Seguridad y Alta Disponibilidad (SAD) — 2.º ASIR · **UT2 · RA2**
> **Criterios de evaluación:** **CE c** (fuga DNS, evasión con `-R`), **CE f** (verificación TOFU, túneles cifrados `-L`/`-R`/`-D`) y **CE h** (bind mínimo, `sshd` endurecido, inventario `ss` vs `nmap`).
> **Adaptación al laboratorio Proxmox VE:**
> - **Instancia A (bastión SSH):** `ut2-bastion` (CT 401) — `vmbr0`: `192.168.0.201/24`, `vmbr1`: `10.20.0.10/24`
> - **Instancia B (interna privada):** `ut2-interno` (CT 402) — `vmbr1`: `10.20.0.20/24` (sin acceso desde la LAN; `iptables` solo admite TCP 80 desde `10.20.0.10`)
> - **Cliente / Auditor:** PC Windows (`192.168.0.73`) + `ut2-cliente-ap` (CT 405, `192.168.0.205`)

---

## 1. Preparación del entorno y verificación TOFU (Parte 0 · CE f, h)

### Configuración `~/.ssh/config`

```sshconfig
Host ut2-bastion
    HostName 192.168.0.201
    User asir
    IdentityFile ~/.ssh/id_ed25519
    StrictHostKeyChecking accept-new
    ServerAliveInterval 30
```

- **Huella ED25519 en `ut2-bastion` (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`):**
  `256 SHA256:L4MSkB9sf0igd2vRHllQ7BXcKteeepJwwlpS3iqyG1k root@ut2-bastion (ED25519)`
- **Huella guardada en cliente (`ssh-keygen -lF 192.168.0.201`):**
  `192.168.0.201 ED25519 SHA256:L4MSkB9sf0igd2vRHllQ7BXcKteeepJwwlpS3iqyG1k` → **Coincidencia exacta (TOFU verificado)**.
- **`nginx` restringido a loopback:** `/etc/nginx/sites-available/default` configurado con `listen 127.0.0.1:80 default_server;` (IPv6 comentado).
- **Comprobación 0:** `curl.exe -m 3 http://192.168.0.201` devuelve `curl: (7) Failed to connect to 192.168.0.201:80`, demostrando la doble barrera.

![Parte 0: Verificación TOFU, nginx en loopback y Comprobación 0](capturas/01_tofu_y_nginx_loopback.png)

---

## 2. Parte 1 — Reenvío local (`-L`) · CE f

### Diagrama del túnel 1.1 (`-L 8080:localhost:80`)
```text
[PC Windows]                               [ut2-bastion (CT 401)]
127.0.0.1:8080 ═══ Túnel SSH (TCP :22) ═══► sshd ───► 127.0.0.1:80 (nginx)
 (escucha cliente)        (cifrado)                  (resuelve en servidor)
```

- **Ejercicio 1.1:** `ssh -N -L 8080:localhost:80 ut2-bastion`. `netstat` confirma escucha en `127.0.0.1:8080` y `[::1]:8080`. Chrome y `curl` muestran **`Servicio interno de ut2-bastion`**.

![Ejercicio 1.1: Reenvío local por CLI y netstat](capturas/02_tunel_L_cli.png)

![Ejercicio 1.1: Acceso desde navegador a http://localhost:8080](capturas/03_tunel_L_navegador_8080.png)

### Diagrama del túnel 1.3 (`-L 8081:10.20.0.20:80`)
```text
[PC Windows]                               [ut2-bastion]              [ut2-interno]
127.0.0.1:8081 ═══ SSH :22 (cifrado) ═══► 10.20.0.10 ── TCP :80 ──► 10.20.0.20 (nginx)
                                                      (en claro)
```

- **Ejercicio 1.2 (`-L 0.0.0.0:8080:localhost:80`):** en `ut2-cliente-ap`, `ss -tlnp | grep 8080` confirma `0.0.0.0:8080`, exponiendo el túnel a toda la LAN.
- **Ejercicio 1.3 (Instancia B privada):** el acceso vía `http://localhost:8081` muestra **`Instancia B: ut2-interno`**. La comprobación vía `ssh -J ut2-bastion asir@10.20.0.20` en `/var/log/nginx/access.log` muestra la IP de origen **`10.20.0.10`** (`ut2-bastion`).

![Ejercicio 1.3: Acceso desde navegador a Instancia B (http://localhost:8081)](capturas/04_tunel_L_instanciaB_8081.png)

![Ejercicios 1.2 y 1.3: Bind 0.0.0.0:8080 y log de acceso en Instancia B](capturas/05_tunel_L_bind_y_proxyjump.png)

---

## 3. Parte 2 — Reenvío remoto (`-R`) y `GatewayPorts` · CE f, h

### Diagrama del túnel 2.2 (`-R 0.0.0.0:9000:127.0.0.1:8000`)
```text
[Cliente externo]       [ut2-bastion (CT 401)]                 [PC Windows]
192.168.0.201:9000 ───► 0.0.0.0:9000 (sshd) ═══ SSH :22 ═══► 127.0.0.1:8000 (HTTP Python)
                        (GatewayPorts clientspecified)         (resuelve en cliente)
```

- **Ejercicio 2.1:** sin `GatewayPorts`, `sshd` liga el puerto en **`127.0.0.1:9000`** y `[::1]:9000`.
- **Ejercicio 2.2:** drop-in `/etc/ssh/sshd_config.d/60-gatewayports.conf` con `GatewayPorts clientspecified`. Al relanzar con `-R 0.0.0.0:9000:127.0.0.1:8000`, `ss -tlnp` muestra **`0.0.0.0:9000`** y Chrome/curl desde la LAN cargan **`Servidor en el PC de Daniel`**.

![Ejercicio 2.2: Servidor local del PC publicado en http://192.168.0.201:9000](capturas/06_tunel_R_gatewayports_9000.png)

![Parte 2: Comparativa de bind 127.0.0.1:9000 vs 0.0.0.0:9000](capturas/06b_tunel_R_cli_gatewayports.png)

---

## 4. Parte 3 — Reenvío dinámico (`-D`): proxy SOCKS5 y fuga DNS · CE c, f

### Diagrama del túnel 3.1 (`-D 9999`)
```text
[Navegador / curl]              [PC Windows]                [ut2-bastion]
SOCKS5 (+DNS remoto) ───────► 127.0.0.1:9999 ══ SSH :22 ══► sshd ───► 10.20.0.20 / Internet
```

- **Ejercicios 3.1–3.3:** con `ssh -N -D 9999 ut2-bastion`, Chrome (`--proxy-server="socks5://127.0.0.1:9999"`) y `curl --socks5-hostname` acceden a **`http://10.20.0.20`** y al nombre DNS interno **`http://ip-10-20-0-20.internal`** sin crear ningún `-L`. Con `--socks5` (DNS local), el nombre interno falla.
- **Ejercicio 3.4 (Fuga DNS):** `tcpdump -ni eth0 port 53` en CT 405 captura consultas en claro **`A? example.com.`** y **`AAAA? example.com.`** al usar `--socks5`. Con **`--socks5-hostname`** no se emite **ninguna** consulta DNS por `eth0` (la resolución se delega al servidor SSH).

![Ejercicio 3.3: Acceso a Instancia B privada mediante proxy SOCKS5](capturas/07_tunel_D_socks5_privada.png)

![Parte 3: Pruebas SOCKS5 y captura de fuga DNS con tcpdump](capturas/08_tunel_D_fuga_dns_tcpdump.png)

---

## 5. Parte 4 — Endurecimiento `sshd` e inventario · CE h

### Drop-in `/etc/ssh/sshd_config.d/70-tuneles.conf`

```sshconfig
AllowTcpForwarding remote
PermitListen 9000 0.0.0.0:9000
GatewayPorts clientspecified
```

- `sshd -T` confirma los valores efectivos: `gatewayports clientspecified`, `allowtcpforwarding remote`, `permitlisten *:9000 0.0.0.0:9000`.
- Los túneles `-L` y `-D` son **rechazados** por el servidor; `-R 0.0.0.0:9000` permanece **permitido**.
- Contraste `ss -tulpn` vs `nmap -Pn -p 22,80,9000 192.168.0.201`: `nginx` escucha en `127.0.0.1:80` (aparece en `ss`, pero `closed`/`filtered` en `nmap` externo).

![Parte 4: Endurecimiento sshd e inventario local vs nmap](capturas/09_endurecimiento_sshd_e_inventario.png)

### Ficha de inventario SSH (`ut2-bastion`, §12.6)

| Campo | Valor |
| :--- | :--- |
| **Servicio y software** | SSH (`OpenSSH_10.0p2 Debian-7+deb13u4`, `OpenSSL 3.5.1`) |
| **Equipo / IP** | `ut2-bastion` (CT 401) · `192.168.0.201` (LAN) / `10.20.0.10` (`vmbr1`) |
| **Puerto y protocolo** | `22/TCP` |
| **Exposición** | Red local de laboratorio `192.168.0.0/24` (en AWS: solo *My IP*) |
| **Justificación** | Bastión de administración y laboratorio de túneles SSH |
| **Autenticación / Cifrado** | Clave pública `ed25519` (túnel SSH cifrado) |
| **Medidas adicionales** | Drop-in `70-tuneles.conf` (`AllowTcpForwarding remote`, `PermitListen 9000`), `nginx` en loopback |
| **Responsable / Revisión** | Daniel (2.º ASIR) · 22/12/2026 |

---

## 6. Respuestas razonadas a las 16 preguntas

1. **¿Dónde escucha el 8080 y quién abre la conexión al 80?** El socket `8080` escucha en el **PC cliente** (`127.0.0.1:8080`); la conexión TCP hacia `localhost:80` la abre **`sshd` en el servidor bastión**.
2. **¿Por qué funciona si el cortafuegos bloquea el 80?** Porque desde fuera solo existe tráfico cifrado hacia el **puerto 22**; el salto al 80 es interno en el bastión.
3. **¿A quién se refiere `localhost` en `-L 8080:localhost:80`?** A la **propia instancia remota (`ut2-bastion`)**, porque el destino se resuelve en el servidor SSH.
4. **Diferencia al usar `0.0.0.0:8080`:** En `ss -tlnp` pasa de `127.0.0.1:8080` a **`0.0.0.0:8080`**, permitiendo conexiones desde cualquier equipo de la red local.
5. **Riesgo en red no confiable:** Cualquier tercero en la misma WiFi/LAN podría acceder al servicio interno usando tu sesión autenticada sin credenciales adicionales.
6. **¿Qué IP ve la Instancia B en su `access.log`?** La IP privada del bastión (**`10.20.0.10`**), comprobado en `/var/log/nginx/access.log`.
7. **¿Viaja cifrado el tramo A → B?** **No**: el cifrado SSH termina en A (`ut2-bastion`); el tramo `A → B` es HTTP en claro dentro de la red privada `vmbr1`.
8. **¿Dónde escucha el 9000 y quién es `localhost` en `-R 9000:localhost:8000`?** El `9000` escucha en el **servidor (`ut2-bastion`)**; `localhost` es el **PC del alumno** (resuelto en el cliente).
9. **¿Por qué el servidor "llega" al PC tras NAT?** Porque la sesión TCP la **inicia el PC hacia fuera** (puerto 22), permitida por el NAT; las peticiones del `-R` regresan por esa misma conexión establecida.
10. **`GatewayPorts no` / `yes` / `clientspecified`:** `no` fuerza loopback (`127.0.0.1`); `yes` expone siempre en todas las interfaces (`0.0.0.0`); `clientspecified` permite al cliente elegir la IP de *bind*.
11. **¿Por qué no funciona `-R 80:localhost:8000` sin root?** Los puertos **< 1024** son privilegiados en Linux y `sshd` impide vincularlos a usuarios no root.
12. **`-R` como evasión de cortafuegos y mitigación:** Permite abrir un punto de entrada saltándose el firewall perimetral saliendo por el puerto 22. Mitigación: `AllowTcpForwarding no`/`local`, `PermitListen none`, restricciones en `authorized_keys` (`restrict`, `permitlisten=`), filtrado de salida y monitorización de sesiones SSH persistentes.
13. **Diferencia práctica entre `-L 8081:B:80` y `-D 9999`:** `-L` reenvía a un único destino fijo; `-D` actúa como proxy SOCKS5 genérico para cualquier IP/dominio, exigiendo que la aplicación soporte SOCKS.
14. **¿Qué hace "Proxy DNS cuando se usa SOCKS v5"?** Delega la resolución DNS al servidor SSH. Desmarcada produce **fuga DNS** (el ISP/LAN ve los dominios visitados) y no resuelve nombres internos (`*.internal`).
15. **¿Qué tramos van cifrados con `-D` y riesgo de `-D 0.0.0.0:9999`?** Solo va cifrado por SSH el tramo **PC → bastión** (de bastión a destino depende de si es HTTPS). Exponer `-D 0.0.0.0:9999` convierte el PC en un proxy abierto para toda la LAN con acceso a la red privada.
16. **Configuración de endurecimiento `sshd`:**
    ```sshconfig
    AllowTcpForwarding remote
    PermitListen 9000 0.0.0.0:9000
    GatewayPorts clientspecified
    ```

> **Limpieza realizada:** Se eliminaron `/etc/ssh/sshd_config.d/60-gatewayports.conf`, `/etc/ssh/sshd_config.d/70-tuneles.conf`, la regla temporal SSH en CT 402 y todos los procesos de túnel temporales.
