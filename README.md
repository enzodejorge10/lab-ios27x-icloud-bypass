# captive-portal-lab

Laboratorio **local y controlado** para observar la detección de conectividad de un iPhone/iPad y mostrar un portal desde un PC. Responde consultas DNS A con la IP del PC, deja AAAA sin respuestas, atiende las rutas de prueba de conectividad y registra las solicitudes. No cambia la configuración de red del PC, no instala servicios y no necesita cuentas, Internet para funcionar localmente, Docker ni frameworks web.

Usa el laboratorio únicamente en una WiFi propia o autorizada y con dispositivos de prueba. `/inject` realiza un POST a la URL introducida en el portal; el cuerpo XML se envía al destino indicado y la respuesta vuelve al panel y queda registrada.

## Requisitos

- Python 3.11 o posterior.
- Para HTTPS, `openssl` disponible en PATH para crear el certificado autofirmado la primera vez. En Windows se puede usar el ejecutable de OpenSSL incluido en una instalación local y añadirlo al PATH. No hay dependencias Python obligatorias; `requirements.txt` documenta esa condición.
- Para escuchar en los puertos estándar 53, 80 y 443 puede ser necesario ejecutar la terminal con permisos elevados. Se puede usar puertos altos para las pruebas, pero algunos clientes de portal cautivo solo prueban sus rutas en los puertos estándar.

## Inicio rápido

Desde el directorio del repositorio:

```powershell
py -3 portal.py --ip 192.168.1.25
```

La dirección de ejemplo debe cambiarse por la IP LAN real del PC. Se inicia DNS UDP/53 y HTTP TCP/80. Luego conecta el iPhone a la misma WiFi y apunta su DNS a esa dirección (consulta abajo). El panel manual está en `http://192.168.1.25/portal`.

Para validar sin abrir sockets:

```powershell
py -3 portal.py --ip 192.168.1.25 --dry-run
```

Opciones principales:

```text
--ip IP                 IP LAN del PC (obligatoria; IPv4)
--dns-port PORT         Puerto DNS UDP (53)
--http-port PORT        Puerto HTTP TCP (80)
--https-port PORT       Puerto HTTPS TCP (443)
--https                 Activa HTTPS con certificado autofirmado
--no-dns                No inicia el servidor DNS
--no-http               No inicia HTTP (no afecta a HTTPS si está activado)
--strict-tls            Registra los fallos de handshake TLS
--dry-run               Valida parámetros y termina sin abrir puertos
```

Ejemplo con puertos altos (útil para probar sin privilegios):

```powershell
py -3 portal.py --ip 192.168.1.25 --dns-port 5353 --http-port 8080 --no-dns
```

`--dry-run` valida argumentos, incluida la IP y los puertos, pero no verifica disponibilidad real de puertos ni genera certificados. El servidor escucha en `0.0.0.0`; la IP indicada se usa para responder DNS y para el nombre del certificado TLS. Al parar con Ctrl+C, se cierran los sockets.

## Encontrar la IP LAN

### Windows 10/11

1. Abre PowerShell o Símbolo del sistema.
2. Ejecuta `ipconfig`.
3. En el adaptador conectado a la WiFi, apunta **Dirección IPv4** (normalmente `192.168.x.x` o `10.x.x.x`). No uses la puerta de enlace ni `127.0.0.1`.
4. Comprueba que el teléfono y el PC estén en la misma red WiFi y que la red no tenga aislamiento entre clientes.

### Linux / macOS

- Linux: `ip -4 addr` o `hostname -I`.
- macOS: `ipconfig getifaddr en0` para WiFi (el nombre puede variar).

El parámetro `--ip` debe ser IPv4 porque el laboratorio contesta registros DNS A; las consultas AAAA reciben NOERROR sin registros.

## Firewall de Windows (perfil Privado)

Al ejecutar el programa, Windows puede mostrar el diálogo del Firewall de Microsoft Defender. Permite Python solo en **redes privadas**. Si no aparece, crea reglas de entrada para Python o para los puertos UDP 53 y TCP 80 (y TCP 443 si activaste TLS) limitadas al perfil **Privado**. Una regla puede crearse desde “Firewall de Windows Defender con seguridad avanzada” → “Reglas de entrada” → “Nueva regla”. No habilites estas reglas en redes públicas. Al terminar el laboratorio, desactiva o elimina las reglas añadidas.

Si el puerto 53/80/443 está ocupado o no hay permisos, el programa informa del error. Cierra el servicio que ocupa ese puerto, usa un puerto alternativo o abre la terminal con permisos adecuados. En Windows, DNS Client u otro servidor web puede ocupar un puerto.

## Configurar y revertir el DNS del iPhone/iPad

1. Abre **Ajustes → Wi‑Fi**, toca el botón de información (ⓘ) de la red de laboratorio.
2. En **Configurar DNS**, elige **Manual**. Añade la IP LAN del PC como único servidor DNS y elimina temporalmente los demás servidores de esa lista.
3. Vuelve a conectarte a la red si hace falta. Abre Safari o toca el aviso de inicio de sesión para ver el portal cautivo. También puedes abrir `http://IP_DEL_PC/portal` manualmente.
4. Al terminar, vuelve a **Configurar DNS → Automático** (o restaura los servidores DNS que anotaste antes). Desconecta la WiFi de laboratorio si ya no la necesitas.

La aplicación solo sirve las peticiones que llegan a sus sockets: no activa DHCP, no configura el router y no cambia automáticamente el DNS del móvil. La WiFi debe permitir que los clientes se comuniquen con el PC. No apuntes el DNS de una red de terceros al laboratorio.

## Panel, rutas y registros

- `/hotspot-detect.html` y `/library/test/success.html`: respuesta 200 con contenido distinto de `Success` y cabecera `Location: /portal` (más `Refresh` para facilitar la apertura del portal en navegadores que no siguen `Location` en un 200).
- `/portal`: interfaz estática, sin JavaScript externo ni CDN.
- `/log`: JSON de los últimos 500 eventos de la sesión.
- `POST /beacon`: registra el agente y los datos del navegador enviados por el panel.
- `POST /inject`: recibe `url`, `body` y `content_type`; realiza POST con timeout de 15 segundos y responde con estado, cabeceras y cuerpo limitado a 4000 caracteres.
- Cualquier otra ruta HTTP responde 302 a `/portal`.

Cada evento se imprime como una línea JSON con timestamp ISO en consola y en `logs/sesion_AAAAMMDD_HHMMSS.log`. La carpeta `logs/` y los certificados se ignoran en Git. Los cuerpos completos de solicitudes se conservan en el log; trata esos ficheros como datos sensibles y bórralos al terminar.

Con `--https`, el servidor crea `certs/portal.crt` y `certs/portal.key` si faltan. La clave privada es local y no se debe compartir. El certificado es autofirmado, por lo que iOS no lo considera confiable de forma predeterminada. Se usa `CERT_NONE` para no pedir certificados de cliente. `--strict-tls` registra un fallo de handshake y permite que el servidor siga aceptando conexiones.

## Pruebas

```powershell
py -3 -m unittest discover -s tests -v
py -3 -m py_compile portal.py tests/test_smoke.py
```

Las pruebas usan sockets loopback con puerto efímero; no hacen falta privilegios ni cambian la red.

## Problemas conocidos

- iOS puede cambiar de comportamiento entre versiones, redes y políticas del operador; algunas sondas pueden usar HTTPS, direcciones codificadas o validaciones distintas. El laboratorio no descifra TLS ni instala una autoridad de certificación.
- DNS comodín solo funciona si el móvil realmente consulta este servidor. DNS cifrado, caché, IPv6 o DNS privado pueden evitar la sonda. Se responde AAAA sin registros, pero la red puede seguir prefiriendo IPv6 por otras vías.
- Un DNS A enviado a una IP diferente del PC no puede representarse como A; por eso `--ip` exige IPv4.
- Los puertos privilegiados o ya ocupados pueden impedir el arranque. Los puertos altos sirven para pruebas manuales, aunque no interceptan las sondas estándar del sistema.
- El firewall, aislamiento de clientes WiFi o redes de invitados pueden impedir el acceso al PC.
- Las cabeceras `Location` en una respuesta 200 no son una redirección HTTP estándar; se incluye `Refresh` y se sirve el contenido de sonda no exitoso para inducir el portal cautivo. El comportamiento depende del cliente.
- El destino de `/inject` debe ser accesible desde el PC y aceptar el POST. El navegador no se conecta directamente al destino; el POST sale desde el servidor Python.
- TLS usa un certificado autofirmado y no es una simulación de una cadena confiable pública.
