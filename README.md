# APK Lab — Visor e Inspector Local de APK

Entorno local ligero para inspeccionar archivos `.apk` en Windows **sin necesidad de copiarlos a un teléfono Android**.

Usa únicamente la biblioteca estándar de Python + tus herramientas ya instaladas de Android SDK (`aapt2`, `apksigner`, `adb`, `android`).

## Cómo iniciarlo

1. Haz doble clic en `Iniciar-APK-Lab.bat` (o ejecuta `python server.py` dentro de esta carpeta).
2. Se abrirá automáticamente `http://127.0.0.1:8787` en tu navegador.
3. Puedes:
   - Arrastrar cualquier `.apk` a la ventana.
   - Seleccionar un archivo desde el disco o pegar su ruta completa.
   - Hacer clic en cualquiera de los APKs detectados automáticamente en `C:\Users\Drhapso\Documents\PROYECTOS IA INDEPENDIENTES`.

## Qué puedes inspeccionar

- **Resumen:** vista previa estilo teléfono, ícono real (PNG/WebP o Adaptive Icon XML renderizado a SVG), badges de compilación (`DEBUGGABLE`/`RELEASE`, firma, llave debug), auditoría rápida de seguridad y calidad, distribución del tamaño del APK y hashes (MD5, SHA-1, SHA-256).
- **Manifiesto:** `AndroidManifest.xml` reconstruido en XML legible o `xmltree` crudo, con buscador y copia rápida.
- **Permisos:** clasificados por riesgo (`Especial`, `Sensible / Runtime`, `Personalizado`, `Normal`) con descripción en español, `uses-feature`, `queries` y librerías.
- **Componentes:** `Activities`, `Services`, `Receivers` y `Providers` con estado `exported`, permisos requeridos e `intent-filters`.
- **Firma:** verificación real con `apksigner`, esquemas activos (`v1`, `v2`, `v3`, `v3.1`, `v4`, `SourceStamp`), firmantes, huellas digitales y fechas de validez (v1).
- **DEX y Nativo:** métricas de cada `classes*.dex` (incluyendo porcentaje del límite de 65,536 métodos), librerías `.so` por ABI, verificación de alineación de página de 16 KB (Android 15+), paquetes principales y explorador de clases.
- **Contenido:** explorador interno del ZIP con vista previa de imágenes, XML binarios decodificados con `aapt2`, texto/JSON y volcado hexadecimal para binarios, más descarga individual.
- **Recursos:** idiomas, densidades, etiquetas localizadas y muestra del pool de cadenas de `resources.arsc`.
- **Emulador / ADB:** control integrado del emulador local desde la interfaz web (crear AVD eligiendo perfil, iniciar con opción `--cold`/`--headless`, detener, eliminar, ver consola de logs en vivo, instalar y abrir el APK con un clic, y capturar pantalla en vivo con botones `Atrás`, `Inicio` y `Recientes`).
- **Exportación:** descarga el informe completo en Markdown (`.md`) o datos estructurados en JSON.

## Emulador Android local (opcional)

Para preparar el SDK del emulador (descarga ~1.5–2.5 GB) y crear un AVD desde terminal:

```powershell
.\setup-emulator.ps1
```

Una vez instalado `emulator` y una imagen de sistema, puedes crear, iniciar, detener y probar el APK directamente desde la pestaña **Emulador / ADB** de APK Lab (o con el botón **Emulador** en la barra superior).

> Ten en cuenta que en un equipo con 8 GB de RAM el emulador consume bastante memoria mientras está encendido; usa el perfil `small_phone` y ciérralo con **Detener** al terminar tus pruebas.
