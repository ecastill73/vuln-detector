# Vulnerability Detector PoC v1.0 — Manual de Usuario

## Tabla de Contenidos

1. [Descripcion General](#1-descripcion-general)
2. [Requisitos del Sistema](#2-requisitos-del-sistema)
3. [Instalacion](#3-instalacion)
4. [Uso Basico](#4-uso-basico)
5. [Opciones de Linea de Comandos](#5-opciones-de-linea-de-comandos)
6. [Modulos de Escaneo](#6-modulos-de-escaneo)
   - 6.1 [CVE Scanner](#61-cve-scanner)
   - 6.2 [Configuration Scanner](#62-configuration-scanner)
   - 6.3 [Network Scanner](#63-network-scanner)
   - 6.4 [Permissions Scanner](#64-permissions-scanner)
7. [Reportes](#7-reportes)
   - 7.1 [Reporte en Consola](#71-reporte-en-consola)
   - 7.2 [Reporte JSON](#72-reporte-json)
8. [Niveles de Severidad](#8-niveles-de-severidad)
9. [Sistemas Operativos Soportados](#9-sistemas-operativos-soportados)
10. [Ejemplos de Uso](#10-ejemplos-de-uso)
11. [Arquitectura del Proyecto](#11-arquitectura-del-proyecto)
12. [Solucion de Problemas](#12-solucion-de-problemas)
13. [Limitaciones](#13-limitaciones)

---

## 1. Descripcion General

Vulnerability Detector es una herramienta de auditoria de seguridad defensiva que analiza
sistemas Linux y Windows en busca de:

- **Vulnerabilidades conocidas (CVEs)** en paquetes instalados
- **Configuraciones inseguras** del sistema operativo y servicios
- **Puertos abiertos** con servicios potencialmente peligrosos
- **Permisos debiles** en archivos y directorios criticos

La herramienta genera reportes con colores en la terminal y opcionalmente exporta
los resultados a un archivo JSON estructurado.

> **Nota:** Esta herramienta esta disenada exclusivamente para uso defensivo. Debe
> ejecutarse unicamente en sistemas sobre los cuales se tiene autorizacion para auditar.

---

## 2. Requisitos del Sistema

| Componente     | Requisito                          |
|----------------|------------------------------------|
| Python         | 3.10 o superior                    |
| OS             | Linux (Debian/Ubuntu, RHEL/Fedora, Arch) o Windows 10/11/Server |
| Dependencias   | `requests` (para consultas a la API de NVD) |
| Permisos       | Se recomienda ejecutar como root/administrador para resultados completos |

---

## 3. Instalacion

```bash
# Clonar o copiar el proyecto
cd /ruta/al/proyecto/vuln-detector

# Instalar dependencias
pip install -r requirements.txt
```

El archivo `requirements.txt` contiene unicamente la dependencia `requests`.
Todos los demas modulos utilizados pertenecen a la biblioteca estandar de Python.

---

## 4. Uso Basico

```bash
# Escaneo completo del sistema (todos los modulos)
python3 main.py

# Escaneo completo sin consultas a la API de NVD
python3 main.py --no-api

# Escaneo de un modulo especifico
python3 main.py --scan-type config

# Escaneo completo con exportacion a JSON
python3 main.py --output reporte.json
```

---

## 5. Opciones de Linea de Comandos

| Opcion          | Valores                                      | Default | Descripcion                                    |
|-----------------|----------------------------------------------|---------|------------------------------------------------|
| `--scan-type`   | `all`, `cve`, `config`, `network`, `permissions` | `all`   | Tipo de escaneo a ejecutar                     |
| `--output FILE` | Ruta a un archivo                            | —       | Exportar resultados a archivo JSON             |
| `--top-ports N` | Entero positivo                              | `100`   | Cantidad de puertos comunes a escanear         |
| `--no-api`      | —                                            | `False` | Omitir consultas a la API de NVD (solo base local) |
| `-h`, `--help`  | —                                            | —       | Mostrar ayuda y salir                          |

---

## 6. Modulos de Escaneo

### 6.1 CVE Scanner

**Comando:** `python3 main.py --scan-type cve`

Detecta vulnerabilidades conocidas (CVEs) en los paquetes instalados del sistema.

#### Funcionamiento

1. **Recoleccion de paquetes:** Obtiene la lista de software instalado con nombre y
   version, segun el gestor de paquetes del sistema.
2. **Verificacion local:** Compara cada paquete contra una base de datos interna de
   CVEs criticas conocidas.
3. **Consulta a la API de NVD** (opcional): Para un subconjunto de paquetes criticos,
   consulta la API publica del NIST National Vulnerability Database.

#### Base de Datos Local de CVEs

La base interna incluye vulnerabilidades de alto impacto para los siguientes paquetes:

| Paquete         | CVE              | Severidad | Descripcion                                                |
|-----------------|------------------|-----------|------------------------------------------------------------|
| OpenSSL         | CVE-2022-3602    | HIGH      | Buffer overflow en X.509 (versiones < 3.0.7)               |
| OpenSSL         | CVE-2023-0286    | HIGH      | Type confusion en X.509 GeneralName (versiones < 1.1.1t)   |
| curl            | CVE-2023-38545   | CRITICAL  | Heap buffer overflow en SOCKS5 (versiones < 8.4.0)         |
| sudo            | CVE-2021-3156    | CRITICAL  | Buffer overflow "Baron Samedit" (versiones < 1.9.5p2)      |
| Log4j           | CVE-2021-44228   | CRITICAL  | RCE via JNDI — Log4Shell (versiones < 2.17.1)              |
| polkit          | CVE-2021-4034    | CRITICAL  | Escalacion de privilegios "PwnKit" (versiones < 0.120)     |
| openssh-server  | CVE-2023-38408   | HIGH      | RCE via PKCS#11 en ssh-agent (versiones < 9.3p2)           |
| apache2         | CVE-2021-44790   | CRITICAL  | Buffer overflow en mod_lua (versiones < 2.4.52)            |

#### API de NVD

- **Endpoint:** `https://services.nvd.nist.gov/rest/json/cves/2.0`
- **Rate limiting:** Maximo ~5 solicitudes cada 30 segundos (intervalo de 6 segundos entre solicitudes)
- **Paquetes consultados:** Solo los que coincidan con palabras clave criticas:
  `openssl`, `openssh`, `curl`, `sudo`, `apache2`, `nginx`, `kernel` (maximo 5 consultas)
- **Desactivacion:** Usar `--no-api` para omitir consultas a la API y usar solo la base local

---

### 6.2 Configuration Scanner

**Comando:** `python3 main.py --scan-type config`

Audita configuraciones del sistema operativo y servicios en busca de parametros inseguros.

#### Verificaciones en Linux

| Verificacion                  | Severidad | Condicion                                          |
|-------------------------------|-----------|-----------------------------------------------------|
| Permisos de `/etc/shadow`     | CRITICAL  | Archivo legible por cualquier usuario (world-readable) |
| Permisos de `/etc/shadow`     | HIGH      | Grupo tiene permisos de escritura                   |
| Permisos de `/etc/passwd`     | CRITICAL  | Archivo modificable por cualquier usuario (world-writable) |
| SSH: PermitRootLogin          | CRITICAL  | Valor configurado como `yes`                        |
| SSH: PermitRootLogin          | MEDIUM    | Valor configurado como `without-password` o `prohibit-password` |
| SSH: PasswordAuthentication   | MEDIUM    | Autenticacion por contrasena habilitada             |
| SSH: Protocol                 | CRITICAL  | Protocolo SSH version 1 habilitado                  |
| SSH: PermitEmptyPasswords     | CRITICAL  | Contrasenas vacias permitidas                       |
| Firewall UFW                  | HIGH      | UFW instalado pero inactivo                         |
| Firewall iptables             | MEDIUM    | Sin reglas de filtrado configuradas                 |

**Archivo analizado para SSH:** `/etc/ssh/sshd_config`

#### Verificaciones en Windows

| Verificacion                  | Severidad | Condicion                                          |
|-------------------------------|-----------|-----------------------------------------------------|
| Windows Firewall              | HIGH      | Uno o mas perfiles del firewall deshabilitados      |
| Cuenta Guest                  | MEDIUM    | Cuenta de invitado activa                           |
| Politica de contrasenas       | MEDIUM    | Longitud minima de contrasena menor a 8 caracteres  |

---

### 6.3 Network Scanner

**Comando:** `python3 main.py --scan-type network`

Escanea puertos abiertos en localhost e identifica servicios potencialmente peligrosos.

#### Funcionamiento

- Escanea los puertos TCP mas comunes en `127.0.0.1` usando conexiones de socket
- Timeout de **0.5 segundos** por puerto
- Cantidad configurable con `--top-ports N` (default: 100)
- Identifica el servicio asociado a cada puerto abierto
- Genera una alerta especifica si el puerto pertenece a la lista de servicios riesgosos

#### Servicios Riesgosos Detectados

| Puerto | Servicio       | Severidad | Razon                                              |
|--------|----------------|-----------|-----------------------------------------------------|
| 21     | FTP            | HIGH      | Transmite credenciales en texto plano               |
| 23     | Telnet         | CRITICAL  | Transmite todos los datos sin cifrar                |
| 25     | SMTP           | MEDIUM    | Puede permitir relay abierto si esta mal configurado |
| 69     | TFTP           | HIGH      | No tiene mecanismo de autenticacion                 |
| 111    | RPCBind        | MEDIUM    | Puede filtrar informacion de servicios              |
| 135    | MS-RPC         | MEDIUM    | Puede ser explotado para ataques remotos            |
| 139    | NetBIOS/SMB    | HIGH      | Puede exponer archivos compartidos e info del sistema |
| 161    | SNMP           | HIGH      | SNMPv1/v2 usan community strings en texto plano    |
| 445    | SMB            | HIGH      | Objetivo de exploits como EternalBlue               |
| 514    | Syslog         | MEDIUM    | Puede filtrar datos sensibles de logs               |
| 1080   | SOCKS Proxy    | MEDIUM    | Puede permitir acceso no autorizado a la red        |
| 2375   | Docker API     | CRITICAL  | Sin TLS permite escape de contenedor y control total |
| 3389   | RDP            | MEDIUM    | Objetivo frecuente de ataques de fuerza bruta       |
| 4444   | Metasploit     | CRITICAL  | Puerto comun de reverse shell / handler             |
| 5900   | VNC            | HIGH      | Frecuentemente tiene autenticacion debil            |
| 6379   | Redis          | CRITICAL  | Sin autenticacion permite robo de datos y RCE       |
| 6667   | IRC            | MEDIUM    | Puede indicar sistema comprometido (C2 de botnet)   |
| 9200   | Elasticsearch  | HIGH      | Sin autenticacion expone todos los datos indexados   |
| 11211  | Memcached      | HIGH      | Sin autenticacion puede usarse para ataques de amplificacion |
| 27017  | MongoDB        | HIGH      | Sin autenticacion permite acceso total a la base de datos |

---

### 6.4 Permissions Scanner

**Comando:** `python3 main.py --scan-type permissions`

Verifica permisos debiles en archivos y directorios criticos del sistema.

#### Verificaciones en Linux

| Verificacion                    | Severidad | Que detecta                                           |
|---------------------------------|-----------|-------------------------------------------------------|
| Binarios SUID/SGID sospechosos | HIGH      | Programas con bit SUID/SGID que pueden usarse para escalacion de privilegios |
| Directorios world-writable      | MEDIUM    | Directorios donde cualquier usuario puede escribir (fuera de /tmp) |
| Permisos de directorios home    | MEDIUM    | Directorios en /home accesibles por otros usuarios    |
| Permisos de crontab             | HIGH      | Archivos de cron modificables por cualquier usuario   |

**Binarios SUID/SGID considerados sospechosos:**

```
nmap, vim, vi, nano, less, more, man, ftp, socat, nc, netcat, wget, curl,
python, python3, perl, ruby, lua, php, node, gcc, gdb, strace, ltrace,
docker, find, bash, sh, dash, zsh, env, awk, ed, tee
```

**Binarios SUID/SGID considerados normales** (no se reportan):

```
su, sudo, passwd, mount, umount, ping, chsh, chfn, newgrp, gpasswd,
pkexec, crontab, ssh-agent, fusermount, fusermount3
```

**Directorios analizados para world-writable:** `/etc`, `/var`, `/opt`, `/usr/local`
(profundidad maxima: 3 niveles, excluyendo `/tmp` y `/cache`)

**Rutas de cron verificadas:** `/etc/crontab`, `/etc/cron.d`, `/var/spool/cron`,
`/var/spool/cron/crontabs`

#### Verificaciones en Windows

| Verificacion                         | Severidad | Que detecta                                      |
|--------------------------------------|-----------|--------------------------------------------------|
| Permisos excesivos en directorios    | HIGH      | "Everyone" con Full Control en directorios del sistema |
| Servicios como LocalSystem           | LOW       | Mas de 20 servicios ejecutandose con privilegios maximos |

**Directorios verificados en Windows:** `C:\Program Files`, `C:\Program Files (x86)`,
`C:\Windows\Temp`

---

## 7. Reportes

### 7.1 Reporte en Consola

El reporte en terminal incluye:

1. **Banner** con el nombre de la herramienta
2. **Informacion del sistema** (OS, distribucion, hostname, arquitectura)
3. **Resultados por escaner** con hallazgos detallados incluyendo:
   - Etiqueta de severidad con color
   - Titulo del hallazgo
   - Descripcion del problema
   - Remediacion sugerida
   - Referencias (URLs a bases de datos de CVEs cuando aplica)
4. **Resumen ejecutivo** con:
   - Total de hallazgos
   - Grafico de barras por severidad
   - Mensaje de alerta segun la severidad maxima encontrada

**Colores por severidad:**

| Severidad  | Color                  |
|------------|------------------------|
| CRITICAL   | Rojo brillante (bold)  |
| HIGH       | Amarillo (bold)        |
| MEDIUM     | Amarillo               |
| LOW        | Verde                  |
| INFO       | Cyan                   |

> Los colores se desactivan automaticamente cuando la salida no es una terminal
> (por ejemplo, al redirigir a un archivo con `>`).

### 7.2 Reporte JSON

**Comando:** `python3 main.py --output reporte.json`

Genera un archivo JSON con la siguiente estructura:

```json
{
  "metadata": {
    "tool": "Vulnerability Detector PoC v1.0",
    "timestamp": "2026-02-13T21:30:07.288585+00:00",
    "system": {
      "system": "Linux",
      "release": "6.12.63+deb13-amd64",
      "version": "#1 SMP PREEMPT_DYNAMIC ...",
      "machine": "x86_64",
      "hostname": "servidor-01",
      "distribution": "Debian GNU/Linux 13 (trixie)"
    }
  },
  "summary": {
    "total": 5,
    "by_severity": {
      "CRITICAL": 2,
      "HIGH": 1,
      "MEDIUM": 1,
      "LOW": 0,
      "INFO": 1
    }
  },
  "findings": {
    "cve": [
      {
        "severity": "HIGH",
        "title": "CVE-2023-38408 in openssh-server 1:10.0p1-7",
        "description": "Remote code execution via PKCS#11...",
        "remediation": "Upgrade OpenSSH to 9.3p2 or later.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-38408"]
      }
    ],
    "config": [ ... ],
    "network": [ ... ],
    "permissions": [ ... ]
  }
}
```

**Campos del JSON:**

| Campo                  | Descripcion                                          |
|------------------------|------------------------------------------------------|
| `metadata.tool`        | Nombre y version de la herramienta                   |
| `metadata.timestamp`   | Fecha y hora del escaneo en formato ISO 8601 (UTC)   |
| `metadata.system`      | Informacion del sistema operativo escaneado          |
| `summary.total`        | Numero total de hallazgos                            |
| `summary.by_severity`  | Conteo de hallazgos por nivel de severidad           |
| `findings`             | Hallazgos agrupados por categoria (`cve`, `config`, `network`, `permissions`) |

---

## 8. Niveles de Severidad

La herramienta clasifica los hallazgos en cinco niveles de severidad basados en el
impacto potencial:

| Nivel      | Significado                                                          | Accion Recomendada              |
|------------|----------------------------------------------------------------------|---------------------------------|
| CRITICAL   | Vulnerabilidad explotable que permite compromiso total del sistema   | Corregir inmediatamente         |
| HIGH       | Vulnerabilidad seria que puede llevar a acceso no autorizado         | Corregir lo antes posible       |
| MEDIUM     | Debilidad que podria ser explotada bajo ciertas condiciones          | Planificar correccion           |
| LOW        | Problema menor con impacto limitado                                  | Evaluar y corregir si es viable |
| INFO       | Informacion relevante sin impacto directo de seguridad               | Revisar como referencia         |

Para CVEs consultados via la API de NVD, la severidad se deriva del puntaje CVSS:

| Puntaje CVSS | Severidad Asignada |
|---------------|--------------------|
| 9.0 - 10.0   | CRITICAL           |
| 7.0 - 8.9    | HIGH               |
| 4.0 - 6.9    | MEDIUM             |
| 0.0 - 3.9    | LOW                |

---

## 9. Sistemas Operativos Soportados

### Linux

La herramienta detecta automaticamente el gestor de paquetes disponible:

| Distribucion             | Gestor de Paquetes | Comando de Recoleccion                              |
|--------------------------|--------------------|------------------------------------------------------|
| Debian, Ubuntu, Mint     | dpkg               | `dpkg-query -W -f='${Package}\t${Version}\t${Status}\n'` |
| RHEL, Fedora, CentOS     | rpm                | `rpm -qa --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}\n'` |
| Arch Linux, Manjaro      | pacman             | `pacman -Q`                                          |

El orden de deteccion es: dpkg > rpm > pacman. Se utiliza el primero que este disponible.

### Windows

| Metodo de Recoleccion    | Fuente                                               |
|--------------------------|------------------------------------------------------|
| Registro de Windows      | `HKLM\SOFTWARE\...\Uninstall` (64-bit y 32-bit) y `HKCU\...\Uninstall` |
| Actualizaciones (WMIC)   | `wmic qfe list brief /format:csv`                    |

---

## 10. Ejemplos de Uso

### Escaneo completo rapido (sin API)

```bash
python3 main.py --no-api
```

El modo mas rapido. Usa solo la base de datos local de CVEs y ejecuta todos
los modulos de escaneo. Ideal para auditorias rapidas sin depender de conexion a internet.

### Solo verificar configuraciones

```bash
python3 main.py --scan-type config
```

Util para verificar rapidamente la configuracion de SSH, firewall y permisos de
archivos criticos despues de realizar cambios.

### Escaneo de red con puertos limitados

```bash
python3 main.py --scan-type network --top-ports 20
```

Escanea solo los 20 puertos mas comunes. Util para una verificacion rapida.

### Auditoria completa con reporte exportable

```bash
python3 main.py --output auditoria_$(date +%Y%m%d).json
```

Ejecuta todos los escaneos (incluyendo API de NVD) y genera un archivo JSON con
nombre que incluye la fecha, por ejemplo: `auditoria_20260213.json`.

### Verificar solo permisos del sistema

```bash
python3 main.py --scan-type permissions
```

Se recomienda ejecutar como root para obtener resultados completos de
binarios SUID/SGID y directorios del sistema.

### Combinar varias opciones

```bash
python3 main.py --no-api --top-ports 50 --output reporte.json
```

Escaneo completo sin API, limitando el escaneo de red a 50 puertos, con
exportacion a JSON.

---

## 11. Arquitectura del Proyecto

```
vuln-detector/
├── main.py                    # Punto de entrada y orquestador
├── requirements.txt           # Dependencia: requests
├── scanners/
│   ├── __init__.py
│   ├── base.py                # Clase abstracta Scanner (interfaz comun)
│   ├── cve_scanner.py         # Deteccion de CVEs en paquetes instalados
│   ├── config_scanner.py      # Auditoria de configuraciones inseguras
│   ├── network_scanner.py     # Escaneo de puertos abiertos en localhost
│   └── permissions_scanner.py # Verificacion de permisos debiles
├── collectors/
│   ├── __init__.py
│   ├── linux_collector.py     # Recoleccion de paquetes en Linux
│   └── windows_collector.py   # Recoleccion de software en Windows
├── reporting/
│   ├── __init__.py
│   ├── console_reporter.py    # Salida formateada con colores en terminal
│   └── json_reporter.py       # Exportacion a archivo JSON
└── utils/
    ├── __init__.py
    └── platform_utils.py      # Deteccion de OS, ejecucion segura de comandos,
                               # modelos de datos (Package, Vulnerability)
```

### Flujo de Ejecucion

```
main.py
  │
  ├─ Detecta el sistema operativo (platform_utils)
  ├─ Muestra banner e info del sistema (console_reporter)
  │
  ├─ Para cada modulo seleccionado:
  │   ├─ [CVE] Collector → CVEScanner → vulnerabilidades
  │   ├─ [Config] ConfigScanner → vulnerabilidades
  │   ├─ [Network] NetworkScanner → vulnerabilidades
  │   └─ [Permissions] PermissionsScanner → vulnerabilidades
  │
  ├─ Muestra resumen ejecutivo (console_reporter)
  └─ Exporta JSON si se indico --output (json_reporter)
```

---

## 12. Solucion de Problemas

### "command not found: python3"

Asegurese de tener Python 3.10+ instalado:
```bash
# Debian/Ubuntu
sudo apt install python3

# RHEL/Fedora
sudo dnf install python3
```

### "ModuleNotFoundError: No module named 'requests'"

Instale la dependencia:
```bash
pip install requests
# o si pip requiere flag especial:
pip install --user requests
```

### Resultados incompletos

Algunos escaneos requieren permisos elevados para acceder a archivos del sistema:
```bash
sudo python3 main.py --no-api
```

Sin permisos de root, los siguientes modulos pueden tener resultados limitados:
- **Config Scanner:** No podra leer `/etc/shadow` ni `/etc/ssh/sshd_config`
- **Permissions Scanner:** No podra escanear todos los directorios del sistema
- **Network Scanner:** Funciona sin restricciones como usuario normal

### El escaneo de CVEs es lento

La API publica de NVD tiene un rate limit estricto (~5 solicitudes cada 30 segundos).
Para evitar la espera:
```bash
python3 main.py --no-api
```

### No se muestran colores en la terminal

Los colores ANSI se desactivan automaticamente si la salida estandar no es una
terminal interactiva (TTY). Esto ocurre al redirigir la salida:
```bash
# Sin colores (redirigido a archivo)
python3 main.py > salida.txt

# Con colores (terminal directa)
python3 main.py
```

---

## 13. Limitaciones

- **Base de CVEs local limitada:** La base interna cubre solo un subconjunto de CVEs
  criticas de alto perfil. Para cobertura mas amplia, utilice el escaneo con la API de NVD
  o complemente con herramientas especializadas como `trivy` o `grype`.

- **Comparacion de versiones simplificada:** El comparador de versiones extrae y compara
  componentes numericos de izquierda a derecha. Esquemas de versionado no convencionales
  (como epochs de Debian: `1:10.0p1-7`) pueden generar falsos positivos o negativos.

- **Escaneo de red solo en localhost:** El escaner de puertos verifica unicamente
  `127.0.0.1`. No realiza escaneos de red remotos ni descubrimiento de hosts.

- **Sin persistencia de estado:** Cada ejecucion es independiente. No se mantiene
  historial de escaneos anteriores para comparar cambios en el tiempo.

- **Windows:** Las verificaciones de Windows dependen de herramientas del sistema
  (`netsh`, `wmic`, `net`, `icacls`) que pueden no estar disponibles en todas las
  ediciones o pueden requerir privilegios de administrador.

- **Sin actualizacion automatica de CVEs:** La base de datos local es estatica.
  Debe actualizarse manualmente en el codigo fuente para incluir nuevas vulnerabilidades.
