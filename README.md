# WatchHunter

MVP local de la suite Hunter para vigilar menciones en fuentes públicas, revisarlas y exportarlas a CaseHunter. APTHunter sirve como catálogo ATT&CK e InfoHunter como consulta OSINT puntual; WatchHunter conserva el seguimiento y las fechas de observación.

## Puesta en marcha

Requiere Python 3.11 o posterior. Desde esta carpeta, `run.ps1` prepara o utiliza el entorno virtual y abre Streamlit. También puedes preparar el entorno manualmente:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address localhost --server.port 8510
```

Selecciona Español o English en la barra lateral. La aplicación no hace consultas de red al arrancar: utiliza **Consultar ahora** o inicia explícitamente **Vigilancia en segundo plano**. Los datos se guardan en `data/watchhunter.db`, relativa a esta instalación. Puedes cambiar la carpeta mediante `WATCHHUNTER_DATA_DIR`; la CLI manual también admite `--db C:\ruta\watchhunter.db`. Ninguna fuente básica necesita una clave API.

## Flujo de uso

1. En **Objetivos**, crea un nombre y añade sus términos o alias, uno por línea. Se admiten 1–30 alias de 2–160 caracteres. Son texto literal, sin expresiones regulares y sin distinguir mayúsculas. Se respetan límites de palabra; un dominio como `example.com` coincide también con `gateway.example.com`, pero no con `example.com.evil`.
2. En **Resumen**, selecciona las fuentes y pulsa **Consultar ahora**. Cada fuente tiene su propio resultado; una fuente inaccesible produce un error visible y no impide conservar las demás.
3. En **Novedades**, filtra por fuente, objetivo, estado y datos reales/demo. Abre el detalle para ver el alias, el campo y el fragmento que provocaron la coincidencia. Marca la alerta como pendiente, revisada o descartada. Las consultas repetidas conservan esa decisión.
4. Exporta las coincidencias filtradas mediante **Exportar coincidencias a CaseHunter (JSON)** o utiliza **Añadir al expediente** para seleccionar un expediente abierto y enviar el mismo conjunto. El envío se conserva localmente hasta que CaseHunter lo incorpore. El archivo usa `hunter.bundle/v1`, incluye identificadores estables, entidades, evidencia, fechas, estado y la marca de demo. Máximo 2000 coincidencias visibles/exportables por consulta de UI; estrecha los filtros para conjuntos mayores o para respetar el límite de 10 MiB del contrato.
5. En **Ejecuciones**, revisa las fechas y los errores por fuente. En **Fuentes y alcance**, consulta los endpoints y las limitaciones.

Desactivar un objetivo conserva sus alertas y detiene nuevas coincidencias. Borrarlo exige la casilla de confirmación y elimina sus alertas; los eventos permanecen en la base local. **Reevaluar eventos ya guardados** aplica objetivos activos al material local sin hacer red y sin alterar la fecha de observación de la fuente.

## Demo y pruebas sin conexión

**Cargar demo sin red** añade el objetivo `DEMO · Acme` y tres avisos explícitamente ficticios de `examples/demo-feed.xml`. Dos coinciden; repetir la carga no duplica eventos ni alertas. La demo aparece separada por su fuente, tipo y marca de evidencia. En Novedades, elige **Solo demo ficticia** o **Incluir demo** para verla. No representa incidentes ni vulnerabilidades reales.

```powershell
.\.venv\Scripts\python.exe collector.py --once --demo --db .\data\offline-demo.db
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Las pruebas usan bases temporales y fixtures locales. Cubren límites de coincidencia, dominios y alias, deduplicación, fechas, estados persistidos, transacciones, errores XML/JSON, límite de respuesta, TLS, aislamiento de fallos, exportación y arranque/navegación Streamlit sin red.

## Recolector manual y programado

En **Resumen → Vigilancia en segundo plano**, selecciona las fuentes de arriba, fija un intervalo de 60 a 604800 segundos y pulsa **Iniciar vigilancia**. El proceso real tiene PID propio y continúa si cierras la pestaña o Streamlit. Se muestran estado, intentos de ese proceso, último intento, última consulta finalizada, próxima ejecución UTC y resultado por fuente. **Actualizar estado** vuelve a leer el estado local sin consultar fuentes. Para cambiar el intervalo o las fuentes, detén e inicia el proceso. La casilla de demo programa únicamente datos ficticios offline.

**Detener vigilancia** solicita una parada cooperativa: deja terminar la fuente en curso y omite las restantes. La UI espera como máximo seis segundos; puede mostrar `stopping` hasta que esa fuente termine o agote su timeout. No mata procesos por PID. Apagar o reiniciar el equipo detiene el proceso; vuelve a iniciarlo explícitamente. No instala un servicio ni una tarea del sistema.

El mismo controlador está disponible para el Hub y por CLI, siempre con JSON en stdout:

```powershell
.\.venv\Scripts\python.exe -m watchhunter.scheduler status
.\.venv\Scripts\python.exe -m watchhunter.scheduler start --interval 1800 --sources cert_eu cisa_advisories incibe
.\.venv\Scripts\python.exe -m watchhunter.scheduler stop

# Prueba programada offline; detenerla con el mismo comando stop.
.\.venv\Scripts\python.exe -m watchhunter.scheduler start --interval 60 --demo
```

API local: `watchhunter.scheduler.status()`, `start(interval: int, sources: list[str], demo=False)` y `stop()` devuelven un diccionario. Los estados son `stopped`, `starting`, `running`, `stopping`, `stale`, `failed` o `error`; `active` indica una concesión vigente. `pid` es informativo, `heartbeat` y `next_run` son Unix UTC; las fechas de intento/finalización son ISO UTC. `last_result` conserva el resultado normalizado del recolector. Los errores de configuración de la CLI devuelven código 1 y JSON. Un segundo `start` devuelve la instancia activa sin crear otra ni cambiar su configuración.

El estado y la exclusión mutua usan `data/scheduler.sqlite3`: concesión SQLite con token aleatorio, heartbeat cada 0,5 s y caducidad de 30 s. Un estado caducado nunca se interpreta como PID autorizado para terminar otro proceso. Los errores de estado se muestran y no se ejecutan como comandos. La salida del trabajador se conserva en `data/scheduler.log` (rotación al iniciar por encima de 5 MiB). `WATCHHUNTER_DATA_DIR` cambia conjuntamente la base y el estado. `status` no crea la base ni inicia procesos; la UI tampoco reanuda automáticamente un trabajador detenido.

El recolector manual sigue disponible:

```powershell
# Una instantánea; devuelve código 1 si alguna fuente falla.
.\.venv\Scripts\python.exe collector.py --once

# Sondeo cada 30 minutos después de finalizar la consulta anterior.
.\.venv\Scripts\python.exe collector.py --loop --interval 1800

# Subconjunto y base explícita.
.\.venv\Scripts\python.exe collector.py --once --sources cert_eu cisa_kev --db .\data\watchhunter.db
```

El intervalo mínimo es 60 segundos. `collector.py --loop` es un bucle en primer plano independiente del controlador: cerrar su consola lo detiene; `Ctrl+C` también. Para programarlo con el Programador de tareas de Windows, utiliza como programa la ruta absoluta de `.venv\Scripts\python.exe`, como argumentos la ruta absoluta de `collector.py` y `--once`, y como directorio inicial esta carpeta. Programa una repetición y evita instancias solapadas. No combines varios mecanismos para las mismas fuentes. La consola imprime un resumen JSON por ejecución.

SQLite usa WAL, claves externas, transacciones por lote de fuente y espera por bloqueos; la UI y el recolector pueden compartir una base. Guarda los archivos de datos con acceso restringido al usuario. Para copiar una base de forma consistente, detén los procesos o utiliza el mecanismo de copia de SQLite; con WAL activo no basta copiar únicamente el archivo `.db` abierto.

## Fuentes y límites de cobertura

| Fuente | Endpoint fijo | Alcance |
|---|---|---|
| CERT-EU | [security-advisories-rss](https://cert.europa.eu/publications/security-advisories-rss) | Ventana RSS de avisos; hasta 1000 entradas devueltas |
| CERT-FR | [alerte/feed](https://www.cert.ssi.gouv.fr/alerte/feed/) | Ventana RSS de alertas; hasta 1000 entradas devueltas |
| CISA KEV | [known_exploited_vulnerabilities.json](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | Instantánea del catálogo, hasta 10000 registros |
| Ransomwhere | [api/victims](https://ransomwhere.org/api/victims) | Primeros 100 registros devueltos; afirmaciones de terceros sin verificar |
| CISA Advisories | [all.xml](https://www.cisa.gov/cybersecurity-advisories/all.xml) | RSS oficial de avisos de ciberseguridad e ICS; hasta 1000 entradas |
| CERT Polska | [en/atom.xml](https://cert.pl/en/atom.xml) | Investigaciones y avisos públicos en inglés; hasta 1000 entradas Atom |
| NCSC UK Reports | [report-rss-feed.xml](https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml) | Informes públicos oficiales; hasta 1000 entradas |
| INCIBE-CERT | [avisos/feed](https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed) | Avisos técnicos oficiales en español; hasta 1000 entradas |
| JPCERT/CC | [jpcert-en.rdf](https://www.jpcert.or.jp/english/rss/jpcert-en.rdf) | Avisos y publicaciones oficiales en inglés, RSS RDF; hasta 1000 entradas |

Los cinco nuevos endpoints se verificaron con TLS y el parser real el 2 de diciembre de 2026: devolvieron 30, 100, 20, 10 y 6 entradas, respectivamente. Son ventanas variables, no compromisos de cantidad ni disponibilidad. **Fuentes y alcance** muestra la salud y el último intento guardado de cada adaptador sin hacer una prueba de red al abrir la página.

Las fuentes pueden quedar inaccesibles, redirigir, cambiar su estructura o bloquear consultas. Se muestran y registran esos fallos; no se sustituyen por datos de demo. Una respuesta válida vacía se indica como cero registros y no acredita ausencia de amenazas. La primera consulta puede traer entradas antiguas: **nuevo** significa nuevo en esta base local. Las siguientes consultas retienen primera y última observación; no recuperan entradas que ya hayan desaparecido del feed. No hay un histórico completo, detección de activos locales ni garantía de cobertura de todos los incidentes.

El endpoint original de CERT-FR redirige actualmente a [cert.cyber.gouv.fr](https://cert.cyber.gouv.fr/), su dominio oficial. Este dominio está permitido explícitamente para ese adaptador y se conserva la URL efectiva en `evidence.retrieved_from`; no se siguen destinos arbitrarios.

Los enlaces de Ransomwhere se conservan cuando existe una referencia HTTP(S) de registro; en su ausencia se muestra la portada de la fuente, indicada como referencia general en la evidencia. No se fabrican páginas de víctimas. País, sector, actividad y fechas originales se conservan cuando la fuente los proporciona. No se consultan páginas privadas, credenciales ni contenido `.onion`. Una mención de víctima requiere corroboración y no confirma un compromiso. KEV señala explotación conocida; no demuestra que tus sistemas tengan el producto o sean vulnerables. Las severidades son categorías del adaptador, no una evaluación de impacto local.

Los adaptadores usan endpoints HTTPS fijos, TLS verificado y el almacén de certificados del sistema cuando `truststore` está disponible. Conexión limitada a 5 s y cada lectura a 25 s; máximo 8 MiB descomprimidos por respuesta. Siguen como máximo dos redirecciones HTTPS al mismo origen o al dominio oficial de migración de CERT-FR y no consultan enlaces encontrados dentro del contenido. RSS/Atom rechaza DTD y declaraciones de entidades, incluido UTF-16. Se convierte el HTML de resúmenes a texto. El matching es local y no envía tus objetivos a las fuentes.

Las alertas guardadas se publican en el índice local de la suite al consultar, reevaluar y guardar revisiones, incluso si el Hub está cerrado. La indexación recorre lotes pequeños y conserva las fechas y decisiones; un fallo del índice se muestra como advertencia y no revierte la recogida correcta. Los filtros de Novedades definen exactamente el conjunto enviado al expediente. `HUNTER_SUITE_DIR` permite cambiar el directorio compartido (`HunterSuite/data` junto a las instalaciones por defecto). La demo mantiene su marca ficticia también en el índice y el expediente.

## Estructura

- `app.py`: interfaz Streamlit ES/EN.
- `collector.py`: entrada CLI.
- `watchhunter/core.py`: reglas, matching, SQLite y exportación.
- `watchhunter/sources.py`: adaptadores públicos y parsers acotados.
- `watchhunter/collector.py`: consulta explícita, aislamiento de errores y demo.
- `watchhunter/scheduler.py`: proceso independiente, concesión SQLite y control API/CLI.
- `watchhunter/integration.py`: publicación paginada de alertas en el índice compartido.
- `examples/demo-feed.xml`: fixture ficticia offline.
- `tests/`: pruebas unittest y Streamlit AppTest.

`hunter_common.py`, los requisitos y el arranque forman parte del contrato compartido de la suite y viajan con esta instalación. Esta aplicación funciona por sí sola; los enlaces de la barra lateral abren las demás aplicaciones si ya están iniciadas.
