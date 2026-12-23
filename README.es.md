# Checkout Skimmer Scan, una creación original de OVIA

## OVIA Inc Studio Lab

OVIA es un estudio y un laboratorio que diseña, construye y opera tecnología para cualquiera, en cualquier dominio: sistemas que responden, aprenden, crean, sumergen, aseguran y perduran, todo ello gestionado de principio a fin.

Este repositorio contiene el checkout skimmer scan, construido por OVIA: un verificador de detección defensivo, local y sin conexión, para el skimmer de pago publicado por InfoHawk el 27 de noviembre de 2026. El operador de la tienda lo ejecuta sobre el HTML guardado de páginas de pago y archivos de script locales, y el verificador informa de las cadenas indicadoras y las formas de código del caso publicado. Solo el lado de la detección, sobre los archivos propios del operador.

Este verificador es la puerta de entrada gratuita. La cobertura con licencia de todo un patrimonio, con versiones actualizadas y triaje en todo un patrimonio, es la capa de pago que hay detrás de él.

## Historia

El skimmer del Black Friday 2026 se ocultó en la única página que una tienda menos puede permitirse perder, exfiltrando por WebRTC donde quienes vigilan las páginas rara vez miran. Los hechos del caso se verificaron por completo frente al informe de InfoHawk antes de codificar un solo patrón, y el verificador se construyó para el lado del mostrador del operador: archivos locales, análisis estático, sin obtención de páginas en vivo.

# Checkout Skimmer Scan: el caso del skimmer WebRTC del Black Friday 2026

Un verificador de detección defensivo, local y sin conexión, para el skimmer
de pago publicado por InfoHawk el 27 de noviembre de 2026. El verificador
ejecuta un análisis estático de patrones sobre los archivos que suministra
el operador de la tienda: HTML guardado de páginas de pago y archivos de script locales, o un
directorio de ellos, e informa de las cadenas indicadoras y las formas de
código del caso publicado. Python 3, solo biblioteca estándar.

**Local por diseño.** Las herramientas de ciberseguridad se ejecutan en el propio
patrimonio del operador, y el verificador no hace llamadas de red de ningún tipo: no
obtiene páginas en vivo, no hace sondeos, no usa procesos externos.
Solo el lado de la detección, ejecutado por el operador de la tienda sobre los archivos propios
del operador. Nada de lo suministrado al verificador sale de la máquina.

## El caso

Fuente: informe de InfoHawk, 27 de noviembre de 2026: la única fuente
primaria de los hechos del caso codificados en el verificador, verificados por
completo antes de la codificación:
https://www.infohawk.com/news/2026-11-27-black-friday-webrtc-skimmer

- Se plantó un skimmer de tarjetas la semana anterior al Black Friday 2026
  en las páginas de pago de **Lascana, Samsonite, American Tourister,
  Revolve y FWRD**, y se retiró el 24–25 de noviembre de 2026 tras
  la notificación.
- El skimmer recogía el número de tarjeta, la fecha de caducidad y el CVV, además del nombre,
  la dirección, el teléfono y el correo electrónico, **tal como se escribían, antes de la
  validación del pago**.
- De siete pasos reconstruidos, solo uno era una solicitud web
  ordinaria: una llamada de configuración de relé a un host de northbridgeads. El
  código del skimmer llegaba en **fragmentos verificados con SHA-256 y ensamblados
  con eval**, y los datos de la tarjeta salían por un **canal de datos WebRTC
  retransmitido a través de Cloudflare TURN**, lo que situaba la exfiltración
  fuera de CSP `connect-src` y de la mayor parte de la supervisión.
- La segmentación cubría **solo páginas de pago móviles y con pantalla táctil**,
  así que los análisis desde escritorio no detectaron el skimmer.
- Tres rutas de entrega: un píxel de marketing de terceros
  alterado; una configuración de banner de consentimiento de cookies que llevaba una
  imagen oculta cuyo controlador `onerror` cargaba el script; y un
  archivo manipulado en la CDN propia del minorista.
- Indicadores publicados: un patrón de bucket de S3 que servía archivos
  llamados **Insds.js** y **gtage.js**; hosts de northbridgeads con
  rutas `/_cf/ice` y `/_cf/rel`; las cadenas **KghRtc**,
  **rtc-signal-v1** y **quickfetch**.
- Control preventivo citado por la fuente: un **CSP estricto con
  connect-src en las páginas de pago** bloquea las dos solicitudes de configuración
  de la cadena.

**Límites de la fuente, recogidos por completo:** la exfiltración en vivo se
capturó en **solo uno de los cinco sitios**, y si se tomaron datos reales
de compradores es **desconocido**. Ninguna salida del
verificador afirma lo contrario, y ninguna salida eleva los hechos del caso
más allá de la fuente.

## Comprobaciones

Cada hallazgo lleva una clase de patrón, una gravedad y un
fragmento de evidencia (número de línea más la línea de origen, recortada).

1. **Indicadores conocidos (crítico).** Las cadenas, los hosts, las rutas y los nombres de archivo
   publicados: `KghRtc`, `rtc-signal-v1`,
   `quickfetch`, `northbridgeads`, `/_cf/ice`, `/_cf/rel`,
   `Insds.js`, `gtage.js`, buscados sin distinción de mayúsculas y minúsculas en cualquier parte
   de un archivo suministrado. Una URL de script o de recurso en un patrón de bucket de S3
   sin un nombre de archivo de skimmer se califica como **alta**: el
   caso servía archivos de skimmer desde un patrón así, y un
   script alojado en S3 en una página de pago necesita un propietario identificado.
2. **Forma de exfiltración por WebRTC (crítica / alta).**
   `RTCPeerConnection` más `createDataChannel` en un script
   de pago se califica como **crítico**; una conexión entre pares por sí sola se califica como
   **alta**. Un relé TURN configurado en `iceServers` se califica como
   **alto**. Un `send` de canal de datos combinado con referencias a campos de pago
   en el mismo script se califica como **crítico**: la
   forma completa de exfiltración del caso.
3. **Forma de recogida de campos de tarjeta (alta).** Referencias a campos de
   pago (al menos dos de número de tarjeta / fecha de caducidad / CVV) o
   captura de entradas en todo el formulario, combinadas con cualquier canal de salida
   en el mismo script (fetch, XMLHttpRequest, sendBeacon, baliza de imagen,
   WebSocket, canal de datos WebRTC), se califican como **altas**.
   Las referencias a campos más la captura en todo el formulario sin canal
   de salida en los archivos suministrados se califican como **medias**: la mitad de captura
   de la forma, con la mitad de salida posiblemente en un archivo
   no suministrado.
4. **Forma de entrega de código (alta).** `eval` o el constructor `Function`
   sobre código guardado en cadenas; un resumen SHA-256
   (`subtle.digest`) en un script que también ensambla código:
   ensamblaje de fragmentos verificado por integridad, la forma de entrega del
   caso; y elementos de script creados e insertados desde código,
   que cargan lo que el extremo remoto sirva en tiempo de ejecución.
5. **Forma de ruta de entrega (media / alta).** Una etiqueta de imagen con
   un controlador `onerror` se califica como **alta**, oculta o visible: la
   ruta del banner de consentimiento del caso. Cada src de script externo
   en una página suministrada se inventaría en el informe; cada src
   remoto (de terceros) también se califica como **medio**, porque el caso
   se apoyó en terceros legítimos y cada script remoto en una
   página de pago se ejecuta con acceso completo al formulario. La tercera
   ruta, un archivo manipulado en la CDN propia de la tienda, se cubre
   suministrando el propio archivo de la CDN como entrada: las comprobaciones de forma
   juzgan el contenido de archivos propios sin pase limpio para una
   ruta propia, y el informe imprime la nota de la ruta en
   cada ejecución.
6. **Postura de CSP (media).** El verificador analiza un CSP desde una
   etiqueta meta en una página suministrada, o desde una cadena `--csp` para
   páginas cuya política llega como cabecera HTTP. La ausencia total de CSP
   en una página de pago se califica como **media**; un CSP sin
   `connect-src` se califica como **medio**; un `connect-src` con comodín
   se califica como **medio**. Un `connect-src` presente y exacto no genera
   hallazgo: la postura que la fuente cita como control
   preventivo.

## Uso

```bash
python3 skimmer_scan.py checkout.html
python3 skimmer_scan.py checkout.html checkout.js vendor.js
python3 skimmer_scan.py ./saved-checkout-files/
python3 skimmer_scan.py checkout.html --csp "default-src 'self'; connect-src 'self'"
python3 skimmer_scan.py ./saved-checkout-files/ --json
```

Argumentos: uno o más archivos o directorios (los directorios se
recorren en busca de archivos `.html`, `.htm`, `.js`, `.mjs` y `.txt`),
`--csp` (una cabecera CSP o un valor meta que juzgar), `--json`
(salida legible por máquina).

Ejemplo de ejecución frente a las muestras envenenadas:

```bash
python3 skimmer_scan.py samples/poisoned-checkout.html samples/poisoned-skimmer.js
# VERDICT: INDICATORS FOUND, exit code 1
python3 skimmer_scan.py samples/clean-checkout.html
# VERDICT: NO PATTERNS FOUND ON SUPPLIED FILES, exit code 0
```

Códigos de salida: `1` en INDICATORS FOUND, `0` en los demás casos (incluido
SUSPICIOUS PATTERNS), `2` en un error de uso o de entrada.

## Veredictos

- **INDICATORS FOUND**: al menos un hallazgo crítico: una
  cadena indicadora publicada, o la forma completa de exfiltración
  por WebRTC. Trate la página como comprometida hasta que el
  código coincidente quede explicado: retire la página y cada
  script del inventario del flujo de pago, conserve los
  archivos suministrados y los originales del lado del servidor para la investigación,
  y rote todo lo que la página haya podido tocar.
- **SUSPICIOUS PATTERNS**: solo hallazgos altos o medios:
  formas que coinciden con el comportamiento de un skimmer sin un indicador
  publicado. Cada hallazgo cita la forma y la evidencia;
  cada script señalado necesita un propietario identificado y una razón comercial
  escrita, o su retirada de la página de pago.
- **NO PATTERNS FOUND ON SUPPLIED FILES**: ningún patrón codificado
  coincidió, con la advertencia permanente impresa en cada informe:
  un análisis estático solo de los archivos suministrados. Un archivo de CDN manipulado, un
  cambio en el gestor de etiquetas tras la captura, o código entregado solo a
  sesiones móviles y táctiles pueden no aparecer en los archivos
  suministrados. Un veredicto limpio nunca es una promesa de que una página de pago esté
  libre de skimmers.

## Límites

- **Solo archivos suministrados.** El verificador nunca obtiene una página
  en vivo. Un veredicto cubre exactamente los archivos suministrados, en el
  estado capturado. Guarde las páginas de pago y los scripts desde la
  representación móvil y táctil además de la de escritorio: el caso
  se dirigía solo a móvil y táctil, y una captura de escritorio habría
  pasado por alto por completo el código del skimmer.
- **Patrones estáticos, no comportamiento.** El verificador lee la forma
  del código, no el comportamiento en tiempo de ejecución. La ofuscación más allá de las formas
  codificadas, el skimming del lado del servidor y el compromiso del
  procesador de pagos quedan fuera del alcance de las comprobaciones.
- **Los indicadores están ligados al caso.** Las cadenas críticas proceden de
  un caso publicado. Una familia de skimmer distinta con cadenas
  distintas obtiene hallazgos solo a través de las formas genéricas
  (comprobaciones 2 a 5), con gravedad alta o media.
- **El patrón de S3 es un aviso, no un veredicto.** Las tiendas
  legítimas alojan activos en S3. El hallazgo alto pide un
  propietario identificado y una razón comercial; los hallazgos críticos empiezan en
  los nombres de archivo y las cadenas publicados.
- **CSP juzgado tal como se suministra.** Una política entregada como cabecera
  HTTP nunca aparece en los archivos de página guardados; suministre el valor de la cabecera
  con `--csp`. Un `connect-src` estricto bloquea las solicitudes de configuración
  de la cadena publicada según la fuente: el canal de datos
  en sí viaja por WebRTC, así que CSP es una capa, no
  toda la defensa.
- **Los límites de la fuente se mantienen.** La exfiltración en vivo se capturó en
  solo uno de los cinco sitios del caso, y si se tomaron datos reales de compradores
  es desconocido. Los hallazgos describen código encontrado en
  archivos suministrados, nunca daños a compradores.

## Pruebas

Las pruebas unitarias sin conexión cubren cada clase de comprobación (indicadores,
incluidas cada cadena publicada y el patrón de S3, formas
WebRTC, combinaciones de recogida, formas de entrega de código,
rutas de entrega, análisis y postura de CSP), el inventario de scripts externos,
los archivos de muestra de principio a fin, los veredictos y los códigos de salida de la CLI,
la capacidad de análisis de la salida JSON, y una prueba de guarda que confirma
que ningún módulo de red o de creación de procesos aparece en el código fuente
del verificador:

```bash
python3 -m unittest test_skimmer_scan -v
```

53 pruebas, todas superadas en la entrega.

## Fuentes

- InfoHawk: informe sobre el skimmer WebRTC del Black Friday, 27 de nov. de 2026: https://www.infohawk.com/news/2026-11-27-black-friday-webrtc-skimmer

¿Tiene preguntas?

Licencia: gratuito para ejecutar y leer. Cualquiera puede descargar, ejecutar y leer esta herramienta, incluso dentro de una empresa, sin coste alguno. La redistribución, la reventa, el alojamiento como servicio y la integración en un producto de pago requieren una licencia escrita de OVIA. La cobertura de parque bajo licencia, las versiones actualizadas y la clasificación en todo un parque son de pago. Copyright OVIA. Todos los demás derechos reservados.
