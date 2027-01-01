<div align="center">
  <img src="docs/images/banner.jpg" alt="APK Lab: inspecciona apps de Android desde tu computadora" width="100%" />

  <h1>APK Lab</h1>
  <p><strong>Revisa qué hace una app de Android antes de instalarla en tu teléfono.</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Windows-Escritorio-0b0f17?style=flat-square&logo=windows" alt="Windows" />
    <img src="https://img.shields.io/badge/100%25_Local-Sin_subir_archivos-22c55e?style=flat-square" alt="100% Local" />
    <img src="https://img.shields.io/badge/Gratis-Sin_cuenta-38bdf8?style=flat-square" alt="Gratis y sin cuenta" />
    <img src="https://img.shields.io/badge/Idioma-Espa%C3%B1ol-6366f1?style=flat-square" alt="Español" />
  </p>

  <p>
    <a href="#para-qué-sirve">Para qué sirve</a> ·
    <a href="#cómo-se-ve">Cómo se ve</a> ·
    <a href="#cómo-funciona">Cómo funciona</a> ·
    <a href="#qué-puedes-hacer">Qué puedes hacer</a> ·
    <a href="#cómo-empezar">Cómo empezar</a> ·
    <a href="#preguntas-frecuentes">Preguntas frecuentes</a>
  </p>
</div>

---

## Para qué sirve

Cuando descargas un instalador de Android (un archivo `.apk`) desde fuera de la tienda oficial, es normal preguntarse si es seguro, qué permisos te va a pedir o cuánto espacio ocupa.

**APK Lab** abre ese archivo directamente en tu computadora Windows y te lo muestra en español claro. Así puedes revisar la app con tranquilidad **sin necesidad de pasarla primero a tu teléfono**.

---

## Cómo se ve

<div align="center">
  <img src="docs/images/preview.jpg" alt="Vista de referencia de APK Lab con vista previa de teléfono, semáforo de permisos y resumen de la aplicación" width="92%" />
  <p><em>Vista de referencia: a la izquierda aparece cómo se verá la app en un teléfono; a la derecha, su estado general, permisos por nivel de riesgo y controles.</em></p>
</div>

---

## Cómo funciona

```mermaid
flowchart LR
    A["1. Elige tu archivo APK"] --> B["2. Revisa en español"]
    B --> C["3. Pruébala o guarda tu informe"]
```

1. **Arrastra** cualquier archivo `.apk` dentro de la ventana (o elige uno de los que ya encuentra automáticamente en tu carpeta de proyectos).
2. **Consulta** de un vistazo su ícono, versión, revisión rápida de seguridad y todos los permisos explicados con palabras sencillas.
3. **Decide** con confianza si la instalas, pruébala en el teléfono virtual opcional o descarga un resumen listo para compartir.

---

## Qué puedes hacer

| Sección | Qué te muestra |
| :--- | :--- |
| **Resumen visual** | Vista previa tipo teléfono con el ícono real de la app, su versión, compatibilidad con Android y una revisión rápida de seguridad y calidad. |
| **Permisos en español** | Todos los accesos que pide la app (cámara, ubicación, micrófono, contactos, etc.) ordenados por nivel de cuidado: **Especial**, **Sensible**, **Personalizado** y **Normal**. |
| **Verificación de firma** | Te ayuda a saber si el archivo está firmado correctamente, quién lo firmó y hasta cuándo es válida su firma. |
| **Pantallas y funciones** | Lista clara de las pantallas y tareas que la app puede abrir o realizar dentro de tu teléfono. |
| **Contenido interno** | Explora las imágenes, textos, idiomas y archivos que vienen guardados dentro de la app, con opción de guardar cualquiera por separado. |
| **Tamaño y rendimiento** | Muestra qué parte de la app ocupa más espacio y si está bien preparada para teléfonos modernos. |
| **Teléfono virtual (opcional)** | Abre un Android de prueba en tu computadora para instalar la app con un clic, verla en vivo y usar botones de **Atrás**, **Inicio** y **Recientes**. |
| **Guardar informe** | Descarga un resumen completo para revisarlo después o enviárselo a alguien más. |

---

## Cómo empezar

1. Abre la carpeta de **APK Lab** en tu computadora.
2. Haz **doble clic en `Iniciar-APK-Lab.bat`**.
3. Tu navegador se abrirá automáticamente con la herramienta lista para usar.
4. Arrastra cualquier archivo `.apk` a la pantalla, selecciona uno desde tu disco o haz clic en alguno de los que aparezcan detectados.

> [!TIP]
> **¿Quieres probar apps en el teléfono virtual?**
> Puedes prepararlo una sola vez desde la guía opcional `setup-emulator.ps1` y después encenderlo y apagarlo desde la pestaña **Emulador / ADB**.
> Si tu computadora tiene **8 GB de memoria RAM**, elige el perfil de teléfono pequeño (`small_phone`) y ciérralo con **Detener** cuando termines.

---

## Tu privacidad primero

> [!NOTE]
> **Nada sale de tu computadora.**
> APK Lab analiza los archivos directamente en tu equipo. No sube tus apps a internet, no pide registro y no incluye anuncios.

---

## Preguntas frecuentes

**¿Necesito conectar mi teléfono por cable?**
No. Todo ocurre en tu computadora Windows sin necesidad de usar tu celular.

**¿Tengo que pagar o crear una cuenta?**
No. Es completamente gratuito y funciona sin iniciar sesión.

**¿Sirve para saber si una app es peligrosa?**
Te ofrece señales muy útiles (permisos sensibles, revisión rápida de seguridad, estado de la firma y si está preparada para uso normal o solo para pruebas) para que tomes una mejor decisión antes de instalarla.

**¿Se instala algo en mi navegador o en la nube?**
No. La ventana se abre en tu navegador solo para mostrarte una interfaz cómoda, pero todo ocurre dentro de tu propia computadora.
