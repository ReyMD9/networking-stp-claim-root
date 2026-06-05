# Informe Técnico — STP Root Claim Attack
**Nombre:** Reymond Marte  
**Matrícula:** 2025-0684  
**Asignatura:** Seguridad en Redes  
**Práctica:** P6 — STP Root Claim Attack  

---
Link de demostracion: https://youtu.be/mHt_3wBWACg?si=Fkmy4IUo-9qp7gDq
## 1. Objetivo del Laboratorio

Demostrar cómo un atacante conectado a la red puede reclamar el rol de Root Bridge en la topología Spanning Tree Protocol (STP) enviando BPDUs maliciosos con prioridad mínima, causando reconvergencia de la red, redirección del tráfico y potencial inestabilidad. Se demuestra también la contramedida mediante BPDU Guard y PortFast.

---

## 2. Objetivo del Script

El script `stp_root.py` genera y envía BPDUs de configuración STP de forma continua con la MAC del atacante como Root Bridge y una prioridad de 0 (la más baja posible). Al recibir estos BPDUs, los switches recalculan la topología STP y eligen al atacante como nuevo Root Bridge, redirigiendo el tráfico de la red a través de su puerto.

**Flujo del ataque:**
1. El script obtiene la MAC de la interfaz del atacante
2. Construye BPDUs con `rootmac` y `bridgemac` igual a la MAC del atacante y prioridad 0
3. Envía los BPDUs al multicast STP `01:80:c2:00:00:00` continuamente
4. Los switches reciben los BPDUs y comparan la prioridad con el Root Bridge actual
5. Al tener prioridad 0 (menor que cualquier switch), el atacante gana la elección
6. La topología STP reconverge con el atacante como Root Bridge

### 2.1 Parámetros del Script

| Flag | Descripción | Default |
|------|-------------|---------|
| `-i` / `--iface` | Interfaz de red a usar | Requerido |
| `-p` / `--priority` | Prioridad del Bridge en los BPDUs | `0` |
| `-d` / `--delay` | Segundos entre BPDUs | `2` |
| `-v` / `--verbose` | Mostrar detalle de cada BPDU enviado | `False` |

### 2.2 Requisitos

| Requisito    | Detalle                                                           |
| ------------ | ----------------------------------------------------------------- |
| Python       | 3.x                                                               |
| Scapy        | `pip install scapy`                                               |
| Permisos     | Root (`sudo`)                                                     |
| Topología    | Mínimo 2 switches con STP activo                                  |
| Conectividad | El atacante debe estar conectado a un puerto de acceso del switch |

---

## 3. Funcionamiento del Script

### 3.1 Descripción por Función

| Función | Descripción |
|---------|-------------|
| `build_bpdu(attacker_mac, priority)` | Construye un BPDU de configuración STP con el atacante como Root Bridge. Establece `rootid=priority`, `rootmac=attacker_mac`, `pathcost=0` y `bridgemac=attacker_mac` |
| `signal_handler(sig, frame)` | Captura Ctrl+C, muestra estadísticas y advierte que la red puede tardar en reconverger |
| `stp_root_attack(iface, priority, delay, verbose)` | Función principal: valida la interfaz, construye el BPDU una sola vez y lo envía en loop continuo con el delay configurado |
| `main()` | Parsea argumentos, verifica privilegios root e inicia el ataque |

### 3.2 Ciclo del Ataque

El BPDU se construye **una sola vez** antes del loop para optimizar el rendimiento. En cada iteración:

1. Se envía el BPDU al multicast `01:80:c2:00:00:00` (dirección STP estándar)
2. Se incrementa el contador de BPDUs enviados
3. Se muestra el progreso (cada 5 BPDUs en modo normal, cada uno en verbose)
4. Se espera el delay configurado antes de la siguiente iteración

**Estructura del BPDU malicioso:**

| Campo | Valor | Significado |
|-------|-------|-------------|
| `dst` | `01:80:c2:00:00:00` | Multicast STP estándar |
| `bpdutype` | `0x00` | Configuration BPDU |
| `bpduflags` | `0x01` | Topology Change activado |
| `rootid` | `0` | Prioridad mínima — gana cualquier elección |
| `rootmac` | MAC atacante | El atacante se declara Root Bridge |
| `pathcost` | `0` | Costo directo al root |
| `bridgeid` | `0` | Prioridad del emisor |
| `bridgemac` | MAC atacante | Identidad del emisor |

---

## 4. Documentación de la Red

### 4.1 Topología

*(Ver captura de pantalla de la topología en PNetLab)*
![[Pasted image 20260604220826.png]]
### 4.2 Direccionamiento IP

| Dispositivo | Interfaz | IP | Rol |
|-------------|----------|----|-----|
| Router | e0/0 | 192.6.84.1 | Gateway / DHCP Server |
| SW1 | VLAN 1 | — | Switch Central L2 / Root Bridge original |
| SW2 | VLAN 1 | — | Switch L2 |
| SW3 | VLAN 1 | — | Switch L2 |
| Atacante | ens3 | 192.6.84.10 | Máquina atacante (Ubuntu) |
| Víctima | eth0 | 192.6.84.15 | Host objetivo |
| VPCs | eth0 | DHCP | Hosts adicionales |

### 4.3 Detalles de Red

| Parámetro | Valor |
|-----------|-------|
| Red | 192.6.84.0/24 |
| Máscara | 255.255.255.0 |
| Gateway | 192.6.84.1 |
| VLAN | VLAN 1 (default) |
| Protocolo STP | IEEE 802.1D |
| Root Bridge original | SW1 |
| Prioridad Root Bridge original | 32769 |
| Plataforma | PNetLab |
| Sistema atacante | Ubuntu 20.04 |
| Herramienta | Scapy 2.7.0 |

---

## 5. Demostración del Ataque

### 5.1 Paso a Paso

**Paso 1 — Verificar el Root Bridge actual antes del ataque:**
```cisco
SW1# show spanning-tree vlan 1
! El Root Bridge debe ser SW1 con prioridad 32769
```

**Paso 2 — Ejecutar el ataque desde el atacante:**
```bash
sudo python3 stp_root.py -i ens3 -p 0 -d 2 -v
```

**Paso 3 — Verificar el cambio de Root Bridge durante el ataque:**
```cisco
SW1# show spanning-tree vlan 1
! El Root Bridge ahora debe ser el atacante (MAC de ens3, prioridad 0)

SW2# show spanning-tree vlan 1
SW3# show spanning-tree vlan 1
! Todos los switches deben mostrar al atacante como Root Bridge
```

**Paso 4 — Observar la reconvergencia:**
```cisco
SW1# show spanning-tree vlan 1 detail
! Se verá el flag Topology Change activo
! Los puertos pueden pasar por estados Listening → Learning → Forwarding
```

**Paso 5 — Detener el ataque (Ctrl+C) y verificar reconvergencia:**
```cisco
SW1# show spanning-tree vlan 1
! SW1 debe recuperar el rol de Root Bridge después de que expiren los BPDUs
```


---

## 6. Contramedida

### 6.1 Descripción

**BPDU Guard** es una función de seguridad que deshabilita automáticamente un puerto cuando recibe un BPDU en él. Se utiliza junto con **PortFast**, que marca los puertos de acceso (conectados a hosts, no a switches) como puertos que no deberían recibir BPDUs nunca. Si un puerto PortFast recibe un BPDU, BPDU Guard lo pone inmediatamente en estado `err-disabled`, bloqueando el ataque.

**Root Guard** es una contramedida complementaria que impide que un puerto se convierta en Root Port, protegiendo la posición del Root Bridge legítimo.

### 6.2 Configuración

```cisco
! Activar BPDU Guard globalmente en todos los puertos PortFast
SW1(config)# spanning-tree portfast edge bpduguard default

! Configurar el puerto del atacante con PortFast y BPDU Guard explícito
SW1(config)# interface e0/3
SW1(config-if)# spanning-tree portfast edge
SW1(config-if)# spanning-tree bpduguard enable
SW1(config-if)# exit

! (Opcional) Root Guard en puertos hacia otros switches
SW1(config)# interface e1/0
SW1(config-if)# spanning-tree guard root
SW1(config-if)# exit
```

### 6.3 Verificación

```cisco
! Ver estado de BPDU Guard
SW1# show spanning-tree summary

! Ver si algún puerto fue deshabilitado por BPDU Guard
SW1# show spanning-tree inconsistentports

! Ver el estado err-disabled del puerto del atacante
SW1# show interfaces e0/3 status

! Ver el log del switch
SW1# show log | include BPDU
```

### 6.4 Resultado

Con BPDU Guard activo, en el momento en que el atacante envía el primer BPDU malicioso por el puerto `e0/3`, el switch detecta que un puerto PortFast recibió un BPDU y lo pone inmediatamente en estado `err-disabled`. El ataque queda bloqueado desde el primer paquete y el Root Bridge legítimo (SW1) mantiene su rol sin interrupciones.

Para reactivar el puerto después de la demostración:
```cisco
SW1(config)# interface e0/3
SW1(config-if)# shutdown
SW1(config-if)# no shutdown
```

---

## 7. Conclusión

El ataque STP Root Claim es especialmente disruptivo porque afecta la topología de toda la red L2, no solo a un host específico. Al reclamar el rol de Root Bridge, el atacante puede redireccionar tráfico, generar loops temporales durante la reconvergencia y causar interrupciones de servicio.

La contramedida BPDU Guard es la defensa más efectiva porque actúa de forma inmediata y automática — el primer BPDU malicioso es suficiente para desactivar el puerto del atacante. Combinado con PortFast en todos los puertos de acceso y Root Guard en los puertos de uplink, se crea una defensa completa que protege la integridad de la topología STP en entornos de producción.

---

