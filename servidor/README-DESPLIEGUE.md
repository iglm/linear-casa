# Linear de la casa en servidor propio — despliegue y persistencia durable

Autor: Lucas Mateo Tabares Franco. Fecha: 2027-01-01. Licencia MIT.
Orden de Lucas (audio 2027-01-01 15:59 Bogotá): «para que sea una página con un servidor, ¿por qué no utilizamos el servidor mío?»

## Freno exacto al 2027-01-01 16:02 Bogotá
El túnel SSH a `srv1825270` (Tailscale 100.115.218.51, ruta de TOOLS.md con
`~/workspace/scripts/http-connect-proxy.py`) falló en 2 intentos: el proxy cerró
durante CONNECT y venció el banner SSH (exit 255). Por eso el servicio **no quedó
desplegado en el servidor todavía**; quedó construido, probado en local y listo
para desplegar con un comando en cuanto el túnel responda. No se afirma health
en servidor ni persistencia en servidor hasta verificarlo allí.

## Qué es
Servicio Go de un solo binario, solo biblioteca estándar, sin dependencias:
- Tableros `federacion` (Río Pijao–Morro Azul, ampliable a seccional) y `muses`.
- Persistencia durable: JSON atómico (tmp+rename, 0600) en `./data/linear.json`,
  respaldo rotado diario (14 días) en la misma carpeta. Recargar/reiniciar no pierde datos.
- Autenticación por token Bearer; en disco solo `sha256(token)`, nunca el token.
  Roles: `dueno`, `extensionista`, `productor`, `verificador`, `lector` (lector no escribe,
  no ve auditoría; exportar solo dueño).
- Puerta de cierre en servidor: terminada exige evidencia, verificador distinto del
  productor y ningún bloqueo B-* abierto; rechazo con error exacto.
- Escaneo: secretos rechazados; en Federación, números tipo documento (8-10 dígitos)
  rechazados en título/territorio: solo códigos y agregados, sin datos personales.
- Auditoría append-only con huella SHA-256 encadenada, verificable en `/api/audit/verify`.
- Límites: 120 peticiones/min/IP, cuerpo máx. 1 MiB, contenedor 256 MB / 0,5 CPU / 128 PIDs,
  puerto solo en 127.0.0.1 (publicar tras Traefik/Caddy con HTTPS).
- Portable: el servidor Hostinger se pierde en junio 2027; todo el estado es `./data/`,
  se copia a Contabo/Hetzner/mini-PC y se levanta igual en minutos.

## Prueba local verificada 2027-01-01
`go vet` limpio; health 200; sin autenticación 401; crear tarea Federación 200;
cierre sin evidencia 400; lector escribiendo 403; auditoría `{"entries":1,"ok":true}`;
tras matar y relanzar el proceso, la tarea seguía allí (persistencia tras reinicio);
archivos 0600 con respaldo diario creado.

## Despliegue en el servidor (cuando el túnel responda)
```bash
# En el servidor, como root:
mkdir -p /srv/linear-casa/data && cd /srv/linear-casa
# Copiar main.go, Dockerfile, docker-compose.yml desde este repo (servidor/)
TOKEN=$(openssl rand -hex 24); echo "Guarda este token solo en tu bóveda: $TOKEN"
printf 'LINEAR_USERS=lucas:dueno:%s\n' "$(printf %s "$TOKEN" | sha256sum | cut -d' ' -f1)" > .env
chmod 600 .env
docker compose up -d --build
curl -s http://127.0.0.1:8765/health
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:8765/api/tasks?board=federacion'
```
Publicación externa: subdominio propio (p. ej. `linear.lucasmateo.cloud`) tras el
Traefik/Caddy existente con Let's Encrypt, apuntando a 127.0.0.1:8765; nunca exponer
el puerto directo. Añadir usuarios en `.env` separados por `;` con su rol y huella.
Respaldo fuera del servidor: copiar `./data/` cifrado a la casa (HP/mini-PC) a diario;
restaurar = copiar `linear.json` y `docker compose up -d`.

## Migración de datos actuales
Exportar JSON desde ambos espacios Muse y cargarlo tarea por tarea vía
`POST /api/tasks` con token de dueño, verificando conteos X/Y antes/después.
El espacio Federación estático queda como vista; la fuente durable pasa a ser este servicio.
