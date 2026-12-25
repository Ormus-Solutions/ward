# Ormus Ward · Guía de inicio

Ward agrupa avisos de seguridad en casos. Permite ver quién se hizo cargo, qué evidencia revisó
y si hubo que avisarle a una segunda persona. Horus puede analizar los datos del caso de forma local.

## Probar el flujo

Desde la carpeta del proyecto, con [uv](https://docs.astral.sh/uv/) instalado, ejecutá
`uv run ward.py` y abrí [Ward](http://127.0.0.1:18768/).

1. Elegí **Run alert drill**. Tres avisos sobre la disponibilidad de un servicio aparecen en un solo caso.
2. Mirá **Timeline** y **Evidence**. Confirmá que alguien se hace cargo con **Acknowledge**.
3. Elegí **Record resolution**, usá la referencia de prueba `test-01` y buscá el caso en **Handled**.

La prueba utiliza datos ficticios. No envía mensajes ni se conecta a equipos reales.
Cerrá la sesión para descartar los cambios. Ctrl+C detiene el servidor.

![Tres avisos agrupados en un solo caso](alert-drill.png)

## Preparar una guardia

Si a las tres de la mañana llega una alerta crítica, ¿quién la recibe? ¿Cuánto tiempo hay
para responder? ¿Quién investiga si la primera persona no contesta? ¿Qué pasa si el monitor deja de enviar datos?

La [instalación completa](../README.md#run-the-full-application) guarda los casos en una base local.
Permite [conectar Wazuh](wazuh.md), [probar una interrupción](operations.md) y
[configurar integraciones](connections.md). Antes de ofrecer cobertura continua, probá la entrega al
responsable y a su reemplazo. Medí por separado la llegada del aviso y la respuesta humana.
