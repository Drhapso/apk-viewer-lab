"""Catálogo de permisos Android (en español), niveles de riesgo y versiones de API."""

from __future__ import annotations

SDK_VERSIONS: dict[int, str] = {
    19: "Android 4.4 (KitKat)",
    20: "Android 4.4W",
    21: "Android 5.0 (Lollipop)",
    22: "Android 5.1 (Lollipop)",
    23: "Android 6.0 (Marshmallow)",
    24: "Android 7.0 (Nougat)",
    25: "Android 7.1 (Nougat)",
    26: "Android 8.0 (Oreo)",
    27: "Android 8.1 (Oreo)",
    28: "Android 9 (Pie)",
    29: "Android 10",
    30: "Android 11",
    31: "Android 12",
    32: "Android 12L",
    33: "Android 13 (Tiramisu)",
    34: "Android 14 (Upside Down Cake)",
    35: "Android 15 (Vanilla Ice Cream)",
    36: "Android 16 (Baklava)",
    37: "Android 17",
}

# (risk, category, description_es)
# risk: "high" (peligroso/runtime o muy sensible), "special" (especial/firma/sistema), "normal", "custom"
PERMISSION_CATALOG: dict[str, tuple[str, str, str]] = {
    "android.permission.INTERNET": (
        "normal", "Red", "Abrir sockets de red y acceder a Internet."
    ),
    "android.permission.ACCESS_NETWORK_STATE": (
        "normal", "Red", "Consultar si hay conexión a Internet y su tipo."
    ),
    "android.permission.ACCESS_WIFI_STATE": (
        "normal", "Red", "Leer información de la conexión Wi-Fi actual."
    ),
    "android.permission.CHANGE_WIFI_STATE": (
        "normal", "Red", "Activar/desactivar Wi-Fi o cambiar su estado."
    ),
    "android.permission.CHANGE_NETWORK_STATE": (
        "normal", "Red", "Cambiar el estado de conectividad de la red."
    ),
    "android.permission.CHANGE_WIFI_MULTICAST_STATE": (
        "normal", "Red", "Recibir paquetes multicast Wi-Fi (mDNS/descubrimiento LAN)."
    ),
    "android.permission.NEARBY_WIFI_DEVICES": (
        "high", "Ubicación y Red", "Descubrir y conectarse a dispositivos Wi-Fi cercanos (Android 13+)."
    ),
    "android.permission.ACCESS_COARSE_LOCATION": (
        "high", "Ubicación", "Acceder a la ubicación aproximada (red móvil / Wi-Fi)."
    ),
    "android.permission.ACCESS_FINE_LOCATION": (
        "high", "Ubicación", "Acceder a la ubicación precisa (GPS, Wi-Fi y sensores)."
    ),
    "android.permission.ACCESS_BACKGROUND_LOCATION": (
        "high", "Ubicación", "Acceder a la ubicación incluso en segundo plano."
    ),
    "android.permission.CAMERA": (
        "high", "Cámara y Audio", "Tomar fotografías y grabar vídeo con la cámara."
    ),
    "android.permission.RECORD_AUDIO": (
        "high", "Cámara y Audio", "Grabar audio con el micrófono."
    ),
    "android.permission.READ_CONTACTS": (
        "high", "Contactos", "Leer los contactos del usuario."
    ),
    "android.permission.WRITE_CONTACTS": (
        "high", "Contactos", "Modificar o agregar contactos del usuario."
    ),
    "android.permission.GET_ACCOUNTS": (
        "high", "Cuentas", "Acceder a la lista de cuentas en el dispositivo."
    ),
    "android.permission.READ_CALENDAR": (
        "high", "Calendario", "Leer eventos del calendario."
    ),
    "android.permission.WRITE_CALENDAR": (
        "high", "Calendario", "Crear o modificar eventos del calendario."
    ),
    "android.permission.READ_CALL_LOG": (
        "high", "Teléfono y SMS", "Leer el historial de llamadas."
    ),
    "android.permission.WRITE_CALL_LOG": (
        "high", "Teléfono y SMS", "Modificar el historial de llamadas."
    ),
    "android.permission.CALL_PHONE": (
        "high", "Teléfono y SMS", "Realizar llamadas telefónicas directamente."
    ),
    "android.permission.READ_PHONE_STATE": (
        "high", "Teléfono y SMS", "Leer estado del teléfono, operadora e identificadores."
    ),
    "android.permission.READ_PHONE_NUMBERS": (
        "high", "Teléfono y SMS", "Leer el número telefónico del dispositivo."
    ),
    "android.permission.SEND_SMS": (
        "high", "Teléfono y SMS", "Enviar mensajes SMS (puede generar cargos)."
    ),
    "android.permission.RECEIVE_SMS": (
        "high", "Teléfono y SMS", "Recibir e interceptar mensajes SMS entrantes."
    ),
    "android.permission.READ_SMS": (
        "high", "Teléfono y SMS", "Leer mensajes SMS almacenados."
    ),
    "android.permission.READ_EXTERNAL_STORAGE": (
        "high", "Almacenamiento", "Leer archivos del almacenamiento externo (legacy)."
    ),
    "android.permission.WRITE_EXTERNAL_STORAGE": (
        "high", "Almacenamiento", "Escribir archivos en almacenamiento externo (legacy)."
    ),
    "android.permission.MANAGE_EXTERNAL_STORAGE": (
        "special", "Almacenamiento", "Acceso total a todos los archivos del dispositivo."
    ),
    "android.permission.READ_MEDIA_IMAGES": (
        "high", "Multimedia", "Leer imágenes del almacenamiento compartido (Android 13+)."
    ),
    "android.permission.READ_MEDIA_VIDEO": (
        "high", "Multimedia", "Leer vídeos del almacenamiento compartido (Android 13+)."
    ),
    "android.permission.READ_MEDIA_AUDIO": (
        "high", "Multimedia", "Leer archivos de audio del almacenamiento (Android 13+)."
    ),
    "android.permission.POST_NOTIFICATIONS": (
        "high", "Notificaciones", "Mostrar notificaciones al usuario (runtime en Android 13+)."
    ),
    "android.permission.BLUETOOTH": (
        "normal", "Bluetooth", "Conectarse a dispositivos Bluetooth emparejados (legacy)."
    ),
    "android.permission.BLUETOOTH_ADMIN": (
        "normal", "Bluetooth", "Descubrir y configurar dispositivos Bluetooth (legacy)."
    ),
    "android.permission.BLUETOOTH_SCAN": (
        "high", "Bluetooth", "Buscar dispositivos Bluetooth cercanos (Android 12+)."
    ),
    "android.permission.BLUETOOTH_CONNECT": (
        "high", "Bluetooth", "Conectarse a dispositivos Bluetooth emparejados (Android 12+)."
    ),
    "android.permission.BLUETOOTH_ADVERTISE": (
        "high", "Bluetooth", "Hacer el dispositivo visible vía Bluetooth (Android 12+)."
    ),
    "android.permission.BODY_SENSORS": (
        "high", "Sensores", "Acceder a sensores corporales (p. ej. ritmo cardíaco)."
    ),
    "android.permission.ACTIVITY_RECOGNITION": (
        "high", "Sensores", "Detectar actividad física del usuario."
    ),
    "android.permission.USE_BIOMETRIC": (
        "normal", "Seguridad", "Usar autenticación biométrica (huella, rostro)."
    ),
    "android.permission.USE_FINGERPRINT": (
        "normal", "Seguridad", "Usar el sensor de huella (obsoleto, usar USE_BIOMETRIC)."
    ),
    "android.permission.FOREGROUND_SERVICE": (
        "normal", "Ejecución", "Ejecutar servicios en primer plano con notificación visible."
    ),
    "android.permission.FOREGROUND_SERVICE_SPECIAL_USE": (
        "special", "Ejecución", "Servicio en primer plano de uso especial (requiere justificación en Play)."
    ),
    "android.permission.FOREGROUND_SERVICE_DATA_SYNC": (
        "normal", "Ejecución", "Servicio en primer plano para sincronización de datos."
    ),
    "android.permission.FOREGROUND_SERVICE_LOCATION": (
        "normal", "Ejecución", "Servicio en primer plano que accede a la ubicación."
    ),
    "android.permission.FOREGROUND_SERVICE_MEDIA_PLAYBACK": (
        "normal", "Ejecución", "Servicio en primer plano para reproducción multimedia."
    ),
    "android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE": (
        "normal", "Ejecución", "Servicio en primer plano para dispositivos conectados."
    ),
    "android.permission.WAKE_LOCK": (
        "normal", "Ejecución", "Evitar que el procesador o pantalla entren en suspensión."
    ),
    "android.permission.RECEIVE_BOOT_COMPLETED": (
        "normal", "Ejecución", "Ejecutarse automáticamente al iniciar el dispositivo."
    ),
    "android.permission.VIBRATE": (
        "normal", "Hardware", "Controlar la vibración del dispositivo."
    ),
    "android.permission.NFC": (
        "normal", "Hardware", "Comunicarse mediante NFC."
    ),
    "android.permission.SCHEDULE_EXACT_ALARM": (
        "special", "Alarmas", "Programar alarmas exactas (permiso especial en Android 12+)."
    ),
    "android.permission.USE_EXACT_ALARM": (
        "special", "Alarmas", "Usar alarmas exactas (restringido a apps de reloj/calendario)."
    ),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "special", "Sistema", "Mostrar ventanas superpuestas sobre otras aplicaciones."
    ),
    "android.permission.WRITE_SETTINGS": (
        "special", "Sistema", "Modificar ajustes globales del sistema."
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "special", "Sistema", "Solicitar la instalación de otros paquetes APK."
    ),
    "android.permission.REQUEST_DELETE_PACKAGES": (
        "normal", "Sistema", "Solicitar la desinstalación de paquetes."
    ),
    "android.permission.QUERY_ALL_PACKAGES": (
        "special", "Privacidad", "Ver todas las aplicaciones instaladas (restringido en Play)."
    ),
    "android.permission.PACKAGE_USAGE_STATS": (
        "special", "Privacidad", "Consultar estadísticas de uso de otras aplicaciones."
    ),
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": (
        "special", "Batería", "Pedir exención de las optimizaciones de batería."
    ),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (
        "special", "Sistema", "Vincular un servicio de accesibilidad (muy sensible)."
    ),
    "android.permission.BIND_DEVICE_ADMIN": (
        "special", "Sistema", "Actuar como administrador del dispositivo."
    ),
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": (
        "special", "Privacidad", "Leer y gestionar notificaciones de otras apps."
    ),
    "android.permission.BIND_VPN_SERVICE": (
        "special", "Red", "Crear un túnel VPN del sistema."
    ),
    "android.permission.MODIFY_AUDIO_SETTINGS": (
        "normal", "Cámara y Audio", "Modificar ajustes globales de audio."
    ),
    "android.permission.FLASHLIGHT": (
        "normal", "Hardware", "Controlar la linterna."
    ),
    "android.permission.READ_SYNC_SETTINGS": (
        "normal", "Sincronización", "Leer los ajustes de sincronización."
    ),
    "android.permission.WRITE_SYNC_SETTINGS": (
        "normal", "Sincronización", "Modificar los ajustes de sincronización."
    ),
    "android.permission.AD_ID": (
        "normal", "Publicidad", "Acceder al ID de publicidad de Google Play."
    ),
    "com.google.android.gms.permission.AD_ID": (
        "normal", "Publicidad", "Acceder al ID de publicidad de Google Play Services."
    ),
    "com.android.vending.BILLING": (
        "normal", "Pagos", "Usar facturación integrada de Google Play."
    ),
    "com.android.vending.CHECK_LICENSE": (
        "normal", "Licencia", "Verificar licencia de la aplicación en Google Play."
    ),
}


def sdk_label(sdk: int | str | None) -> str:
    if sdk is None or sdk == "":
        return "—"
    try:
        num = int(str(sdk).strip())
    except ValueError:
        return str(sdk)
    return SDK_VERSIONS.get(num, f"API {num}")


def describe_permission(name: str, package_name: str = "") -> dict[str, str]:
    if name in PERMISSION_CATALOG:
        risk, category, desc = PERMISSION_CATALOG[name]
        return {"name": name, "risk": risk, "category": category, "description": desc}
    if name.endswith(".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"):
        return {
            "name": name,
            "risk": "normal",
            "category": "Interno AndroidX",
            "description": "Permiso interno generado por AndroidX para aislar BroadcastReceivers no exportados.",
        }
    if package_name and name.startswith(package_name + "."):
        return {
            "name": name,
            "risk": "custom",
            "category": "Personalizado",
            "description": "Permiso definido por la propia aplicación.",
        }
    if name.startswith("android.permission."):
        return {
            "name": name,
            "risk": "normal",
            "category": "Sistema Android",
            "description": "Permiso estándar de Android (consulta la documentación del API).",
        }
    return {
        "name": name,
        "risk": "custom",
        "category": "Personalizado / Terceros",
        "description": "Permiso de terceros o personalizado definido por un SDK o aplicación.",
    }
