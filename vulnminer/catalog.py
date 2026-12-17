"""Catálogos OWASP y metadatos de remediación para las etiquetas evaluadas."""

WEB = {
    "A01:2025": "Broken Access Control",
    "A02:2025": "Security Misconfiguration",
    "A03:2025": "Software Supply Chain Failures",
    "A04:2025": "Cryptographic Failures",
    "A05:2025": "Injection",
    "A06:2025": "Insecure Design",
    "A07:2025": "Authentication Failures",
    "A08:2025": "Software or Data Integrity Failures",
    "A09:2025": "Security Logging and Alerting Failures",
    "A10:2025": "Mishandling of Exceptional Conditions",
}
API = {
    "API1:2023": "Broken Object Level Authorization",
    "API2:2023": "Broken Authentication",
    "API3:2023": "Broken Object Property Level Authorization",
    "API4:2023": "Unrestricted Resource Consumption",
    "API5:2023": "Broken Function Level Authorization",
    "API6:2023": "Unrestricted Access to Sensitive Business Flows",
    "API7:2023": "Server Side Request Forgery",
    "API8:2023": "Security Misconfiguration",
    "API9:2023": "Improper Inventory Management",
    "API10:2023": "Unsafe Consumption of APIs",
}
STANDARDS = {"owasp2025": WEB, "api2023": API}
CATALOG = WEB | API

# Estos metadatos enriquecen etiquetas que ya predijo el modelo.
REMEDIATION = {
    ("A01:2025", "API1:2023"): (
        "CWE-639", "Alta", "Podrían leerse datos de otra cuenta si la operación es accesible.",
        "Verificar propiedad y permisos del objeto en el servidor en cada acceso.",
    ),
    ("A02:2025", "API8:2023"): (
        "CWE-489", "Media", "El modo de depuración podría exponer detalles internos.",
        "Deshabilitar la depuración en despliegues y comprobar la configuración efectiva.",
    ),
    ("A04:2025", "API10:2023"): (
        "CWE-295", "Alta", "Un cliente saliente podría aceptar un certificado no confiable.",
        "Habilitar la validación del certificado y del nombre del servidor. Configurar una CA confiable.",
    ),
    ("A05:2025",): (
        "CWE-89", "Alta", "Una entrada que llega a la consulta podría alterar su interpretación.",
        "Usar consultas parametrizadas y verificar el flujo de las entradas hasta la base de datos.",
    ),
    ("A07:2025", "API2:2023"): (
        "CWE-347", "Alta", "La identidad podría depender de un token sin firma validada.",
        "Validar la firma, el algoritmo permitido, el emisor, la audiencia y el vencimiento.",
    ),
    ("A10:2025",): (
        "CWE-390", "Media", "Ignorar errores puede ocultar fallos y devolver un resultado incoherente.",
        "Manejar el error explícitamente y devolver un estado seguro o propagarlo de forma controlada.",
    ),
    ("API4:2023",): (
        "CWE-770", "Media", "Una operación podría consumir más recursos de los previstos.",
        "Aplicar límites máximos en el servidor y presupuestos de tiempo y consumo.",
    ),
}
BY_LABEL = {label: values for labels, values in REMEDIATION.items() for label in labels}

# Debilidades concretas que distingue el modelo: CWE → (severidad, riesgo, recomendación).
# Las de memoria (120, 125, 134 y 416) no tienen una categoría propia en OWASP Top 10
# y se reportan como A06:2025, la categoría general de diseño que usa el proyecto.
WEAKNESSES = {
    values[0]: values[1:] for values in REMEDIATION.values()
} | {
    "CWE-22": ("Alta", "Una ruta recibida podría salir del directorio previsto.",
               "Resolver la ruta final y comprobar que siga dentro del directorio permitido."),
    "CWE-78": ("Alta", "Un dato externo podría ejecutarse como parte de un comando.",
               "Pasar los datos como argumentos o variables de entorno, sin unirlos al comando."),
    "CWE-79": ("Alta", "Un dato externo podría ejecutarse como código en el navegador.",
               "Codificar la salida según su contexto o asignarla como texto."),
    "CWE-120": ("Alta", "La copia podría superar el tamaño del búfer.",
                "Usar funciones con límite y validar la longitud de la entrada."),
    "CWE-125": ("Media", "Un índice no comprobado podría leer fuera del arreglo.",
                "Comprobar el índice contra el tamaño antes de leer."),
    "CWE-134": ("Alta", "Un dato externo podría interpretarse como formato.",
                "Usar una cadena de formato fija y pasar el dato como argumento."),
    "CWE-250": ("Alta", "El proceso tendría más privilegios de los necesarios.",
                "Ejecutar con un usuario sin privilegios y sin acceso al anfitrión."),
    "CWE-256": ("Alta", "La contraseña quedaría legible para quien acceda a los datos.",
                "Guardar solo un resumen con Argon2, bcrypt o scrypt."),
    "CWE-284": ("Alta", "El servicio aceptaría conexiones desde cualquier origen.",
                "Limitar la entrada a las redes necesarias."),
    "CWE-311": ("Media", "Los datos almacenados quedarían sin cifrar.",
                "Activar el cifrado en reposo con una clave administrada."),
    "CWE-319": ("Alta", "La información viajaría sin cifrar por la red.",
                "Exigir TLS en la conexión y redirigir HTTP a HTTPS."),
    "CWE-327": ("Alta", "Se admite un protocolo o cifrado obsoleto.",
                "Permitir solo TLS 1.2 o superior y algoritmos vigentes."),
    "CWE-328": ("Alta", "Un resumen débil facilita recuperar contraseñas.",
                "Usar Argon2, bcrypt o scrypt con sal."),
    "CWE-330": ("Media", "Un valor de seguridad podría ser predecible.",
                "Usar un generador criptográfico del lenguaje o del sistema."),
    "CWE-416": ("Alta", "Se usaría memoria que ya fue liberada.",
                "Terminar de usar el objeto antes de liberarlo o emplear punteros inteligentes."),
    "CWE-502": ("Alta", "Datos externos podrían construir objetos o ejecutar código.",
                "Usar un formato de datos simple o un cargador seguro."),
    "CWE-548": ("Media", "Cualquiera podría ver la lista de archivos del servidor.",
                "Desactivar el listado de directorios."),
    "CWE-614": ("Media", "La cookie podría viajar por una conexión sin cifrar.",
                "Activar el atributo Secure en las cookies de sesión."),
    "CWE-732": ("Alta", "Un recurso tendría permisos más amplios de lo necesario.",
                "Conceder solo los permisos indispensables."),
    "CWE-798": ("Alta", "Una credencial escrita en el código puede filtrarse.",
                "Rotar la credencial y leerla desde un gestor de secretos o el entorno."),
    "CWE-829": ("Media", "Se ejecutaría código externo que puede cambiar sin aviso.",
                "Fijar la dependencia a un SHA completo o verificar su suma."),
}
SEVERITY_ORDER = {"Media": 1, "Alta": 2}
